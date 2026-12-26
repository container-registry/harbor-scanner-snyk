// Package redis stores scan jobs and their reports in Redis.
package redis

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/container-registry/harbor-scanner-snyk/pkg/etc"
	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
	"github.com/container-registry/harbor-scanner-snyk/pkg/job"
	"github.com/container-registry/harbor-scanner-snyk/pkg/persistence"
)

// The scripts check the lease and write in one step, so that a worker which has
// lost its job cannot overwrite the work of the next one. Jobs and reports have
// no expiry until the delivery is acknowledged.
//
// The keys of the update scripts are the job, its report and the lock of the
// lease. The arguments are the new value and the token of the lease.
var (
	updateJobScript = redis.NewScript(`
		if redis.call('GET', KEYS[3]) ~= ARGV[2] then return -1 end
		if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
		redis.call('SET', KEYS[1], ARGV[1])
		redis.call('PERSIST', KEYS[2])
		return 1`)

	updateReportScript = redis.NewScript(`
		if redis.call('GET', KEYS[3]) ~= ARGV[2] then return -1 end
		if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
		redis.call('SET', KEYS[2], ARGV[1])
		redis.call('PERSIST', KEYS[1])
		return 1`)

	// The keys are the stream and then the jobs. The arguments are the job and
	// the payload of each. A rejected write takes back all writes before it.
	enqueueScript = redis.NewScript(`
		for i = 2, #KEYS do
			if redis.call('EXISTS', KEYS[i]) == 1 then return 0 end
		end
		local deliveries = {}
		for i = 2, #KEYS do
			local result = redis.pcall('XADD', KEYS[1], '*', 'job', ARGV[2 * i - 2])
			if type(result) ~= 'table' then
				table.insert(deliveries, result)
				result = redis.pcall('SET', KEYS[i], ARGV[2 * i - 3])
			end
			if type(result) == 'table' and result.err then
				for _, delivery in ipairs(deliveries) do redis.call('XDEL', KEYS[1], delivery) end
				for j = 2, i - 1 do redis.call('DEL', KEYS[j]) end
				return redis.error_reply(result.err)
			end
		end
		return 1`)

	// The keys are the job, its report, the stream and the lock of the lease.
	// The arguments are the token of the lease, the consumer group, the
	// delivery and the retention period in milliseconds.
	acknowledgeScript = redis.NewScript(`
		if redis.call('GET', KEYS[4]) ~= ARGV[1] then return 0 end
		if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
		redis.call('XACK', KEYS[3], ARGV[2], ARGV[3])
		redis.call('XDEL', KEYS[3], ARGV[3])
		local ttl = tonumber(ARGV[4])
		if ttl > 0 then
			redis.call('PEXPIRE', KEYS[1], ttl)
			redis.call('PEXPIRE', KEYS[2], ttl)
		end
		redis.call('DEL', KEYS[4])
		return 1`)
)

// Store keeps each job and its report under separate keys, so that a status
// change does not rewrite the report. The values are gzipped JSON.
type Store struct {
	cfg etc.RedisStore
	rdb *redis.Client
}

var _ persistence.Store = (*Store)(nil)

// NewStore returns a store that keeps its keys in the namespace of cfg.
func NewStore(cfg etc.RedisStore, rdb *redis.Client) *Store {
	return &Store{cfg: cfg, rdb: rdb}
}

// Enqueue stores the queued jobs and adds their deliveries to the stream, all of
// them or none. It does nothing if one of the jobs already exists. A payload can
// hold registry credentials, so neither a log nor an error may include it.
func (s *Store) Enqueue(ctx context.Context, stream string, jobs ...persistence.QueuedJob) error {
	keys, values := []string{stream}, []any{}
	for _, queued := range jobs {
		slog.Debug("Enqueuing scan job", slog.String("scan_job", queued.Job.ID()))
		data, err := encode(queued.Job)
		if err != nil {
			return fmt.Errorf("enqueuing scan job: %w", err)
		}
		keys = append(keys, s.keyForScanJob(queued.Job.Key))
		values = append(values, data, queued.Payload)
	}

	applied, err := enqueueScript.Run(ctx, s.rdb, keys, values...).Int()
	if err != nil {
		return fmt.Errorf("enqueuing scan job: %w", err)
	}
	if applied == 0 {
		slog.Debug("Scan job is already enqueued", slog.String("stream", stream))
	}
	return nil
}

// Acknowledge retires the delivery of a finished or failed job, starts the
// retention period of the job and its report, and releases the lease. The
// retention starts only here, so that a delivery recovered after a crash still
// finds the finished job and does not repeat the scan.
func (s *Store) Acknowledge(ctx context.Context, key job.ScanJobKey, stream, group, deliveryID string) error {
	scanJob, err := s.getJob(ctx, key)
	if err != nil {
		return err
	}
	if scanJob == nil {
		return missingJob(key)
	}
	if scanJob.Status != job.Finished && scanJob.Status != job.Failed {
		return fmt.Errorf("cannot acknowledge scan job (%s) with status %s", key, scanJob.Status)
	}
	lease := persistence.JobLease(ctx)
	if lease.Key == "" || lease.Token == "" {
		return errNoLease
	}

	applied, err := acknowledgeScript.Run(ctx, s.rdb,
		[]string{s.keyForScanJob(key), s.keyForScanReport(key), stream, lease.Key},
		lease.Token, group, deliveryID, s.ttlMillis()).Int()
	if err != nil {
		return fmt.Errorf("acknowledging scan job: %w", err)
	}
	if applied == 0 {
		return errLeaseLost
	}
	return nil
}

// ttlMillis returns the retention period for the Lua script, where zero means
// no expiry. A shorter period than a millisecond is therefore rounded up.
func (s *Store) ttlMillis() int64 {
	if s.cfg.ScanJobTTL > 0 {
		return max(1, s.cfg.ScanJobTTL.Milliseconds())
	}
	return 0
}

// Get returns the job with its report, or nil if there is no such job.
func (s *Store) Get(ctx context.Context, key job.ScanJobKey) (*job.ScanJob, error) {
	scanJob, err := s.getJob(ctx, key)
	if scanJob == nil || err != nil {
		return nil, err
	}

	var report harbor.ScanReport
	found, err := s.read(ctx, s.keyForScanReport(key), &report)
	if err != nil {
		return nil, fmt.Errorf("reading scan report: %w", err)
	}
	if found {
		scanJob.Report = report
	}
	return scanJob, nil
}

// getJob returns the job without its report, or nil if there is no such job.
func (s *Store) getJob(ctx context.Context, key job.ScanJobKey) (*job.ScanJob, error) {
	var scanJob job.ScanJob
	found, err := s.read(ctx, s.keyForScanJob(key), &scanJob)
	if err != nil {
		return nil, fmt.Errorf("reading scan job: %w", err)
	}
	if !found {
		return nil, nil
	}
	return &scanJob, nil
}

// read decodes the value of a key into target and reports whether it exists.
func (s *Store) read(ctx context.Context, key string, target any) (bool, error) {
	value, err := s.rdb.Get(ctx, key).Bytes()
	if errors.Is(err, redis.Nil) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, decode(value, target)
}

// UpdateStatus sets the job status and replaces the job error with the first
// message, if any. A change to Pending counts as an attempt. If the job is Pending
// already, the attempt before was interrupted.
func (s *Store) UpdateStatus(ctx context.Context, key job.ScanJobKey, newStatus job.ScanJobStatus, messages ...string) error {
	slog.Debug("Updating scan job status", slog.String("scan_job", key.String()),
		slog.String("new_status", newStatus.String()))

	scanJob, err := s.getJob(ctx, key)
	if err != nil {
		return err
	}
	if scanJob == nil {
		return missingJob(key)
	}

	if newStatus == job.Pending && scanJob.Status == job.Pending {
		scanJob.Interrupted++
	}
	scanJob.Status = newStatus
	scanJob.Error = ""
	if len(messages) > 0 {
		scanJob.Error = messages[0]
	}
	switch newStatus {
	case job.Pending:
		scanJob.Attempts++
	case job.Finished:
		scanJob.FinishedAt = time.Now()
	}

	if err := s.update(ctx, updateJobScript, key, scanJob); err != nil {
		return fmt.Errorf("updating scan job: %w", err)
	}
	return nil
}

// UpdateReport stores the report of an existing job.
func (s *Store) UpdateReport(ctx context.Context, key job.ScanJobKey, report harbor.ScanReport) error {
	slog.Debug("Updating scan report", slog.String("scan_job", key.String()))

	if err := s.update(ctx, updateReportScript, key, report); err != nil {
		return fmt.Errorf("updating scan report: %w", err)
	}
	return nil
}

// update writes value with one of the update scripts.
func (s *Store) update(ctx context.Context, script *redis.Script, key job.ScanJobKey, value any) error {
	lease := persistence.JobLease(ctx)
	if lease.Key == "" || lease.Token == "" {
		return errNoLease
	}
	data, err := encode(value)
	if err != nil {
		return err
	}

	applied, err := script.Run(ctx, s.rdb,
		[]string{s.keyForScanJob(key), s.keyForScanReport(key), lease.Key}, data, lease.Token).Int()
	if err != nil {
		return err
	}
	switch applied {
	case 1:
		return nil
	case 0:
		return missingJob(key)
	default:
		return errLeaseLost
	}
}

var (
	errNoLease   = errors.New("the context carries no scan job lease")
	errLeaseLost = errors.New("scan job lease lost")
)

func missingJob(key job.ScanJobKey) error {
	return fmt.Errorf("scan job (%s) not found", key)
}

func (s *Store) keyForScanJob(key job.ScanJobKey) string {
	return fmt.Sprintf("%s:scan-job:%s", s.cfg.Namespace, key)
}

func (s *Store) keyForScanReport(key job.ScanJobKey) string {
	return fmt.Sprintf("%s:scan-report:%s", s.cfg.Namespace, key)
}
