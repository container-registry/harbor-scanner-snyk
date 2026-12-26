package queue

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/container-registry/harbor-scanner-snyk/pkg/etc"
	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
	"github.com/container-registry/harbor-scanner-snyk/pkg/job"
	"github.com/container-registry/harbor-scanner-snyk/pkg/persistence"
	"github.com/container-registry/harbor-scanner-snyk/pkg/registry"
)

const (
	workerGroup = "scanner"
	maxAttempts = 3
)

// The job errors that Harbor shows to the user.
const (
	errorUnreadableCredential = "scan credential could not be read; start the scan again"
	errorRegistryNotAllowed   = "registry is not allowed"
	errorInternal             = "the scan failed inside the adapter, see the adapter log"
)

// Scanner runs one scan job.
type Scanner interface {
	// Scan stores the report of the job and sets its status to Finished, or to
	// Failed if a retry cannot help. The job is Pending when Scan is called,
	// and ctx carries the lease that the store requires.
	//
	// After an error the job is tried again, up to maxAttempts times in all. An
	// error with a Retryable method that returns false fails the job at once.
	// Harbor shows the reason of the last error to the user if it is a UserError,
	// and otherwise a fixed text. All errors are logged, so none of them may
	// contain the registry authorization of the request.
	Scan(ctx context.Context, key job.ScanJobKey, request harbor.ScanRequest) error
}

// UserError is an error of a Scanner with a reason that is made for the users of
// Harbor. The reason must not contain a credential or internals of the adapter.
type UserError interface {
	error
	UserReason() string
}

// retryableError is an error of a Scanner that knows if another attempt can help.
type retryableError interface {
	error
	Retryable() bool
}

// consumer processes one delivery at a time.
type consumer struct {
	stream, name  string
	rdb           *redis.Client
	store         persistence.Store
	scanner       Scanner
	registries    etc.Registry
	encryptionKey [32]byte
	leaseDuration time.Duration
	// groupError is the last error of recoverMissingGroup.
	groupError string
	heartbeat  atomic.Pointer[time.Time]
}

// process handles one delivery under a lease. After an error the delivery stays
// pending, and a consumer claims it once it has been idle for a lease duration.
func (c *consumer) process(ctx context.Context, msg redis.XMessage) error {
	payload, _ := msg.Values["job"].(string)
	d, err := decodeDelivery(payload)
	if err != nil {
		return c.quarantine(ctx, msg.ID, quarantinedDelivery{Reason: err.Error()})
	}

	ctx, release, err := c.acquireLease(ctx, msg.ID)
	if errors.Is(err, errLeaseTaken) {
		return nil
	}
	if err != nil {
		return err
	}
	defer release()

	scanJob, err := c.store.Get(ctx, d.Key)
	if err != nil {
		return err
	}
	if scanJob == nil {
		// A queued job has no expiry, so its key was evicted or deleted.
		return c.quarantine(ctx, msg.ID, quarantinedDelivery{
			Reason: "no job for scan " + d.Key.ID, Scan: &d.Key, Artifact: &d.Request.Artifact,
		})
	}
	// A job that is already done only lacks its acknowledgement.
	if !isDone(scanJob) {
		if err := c.scan(ctx, d, scanJob); err != nil {
			return err
		}
	}
	return c.store.Acknowledge(ctx, d.Key, c.stream, workerGroup, msg.ID)
}

func isDone(scanJob *job.ScanJob) bool {
	return scanJob.Status == job.Finished || scanJob.Status == job.Failed
}

// scan runs the scanner, or fails a job that must not run.
func (c *consumer) scan(ctx context.Context, d *delivery, scanJob *job.ScanJob) error {
	if scanJob.Attempts >= maxAttempts {
		// The last attempt was interrupted, so the reason is from an earlier one.
		reason := gaveUp(withInterruptions(scanJob.Error, scanJob.Interrupted+1), scanJob.Attempts)
		slog.Error("Scan failed", slog.String("scan_job", d.Key.String()), slog.String("reason", reason))
		return c.store.UpdateStatus(ctx, d.Key, job.Failed, reason)
	}
	request, err := d.openRequest(c.encryptionKey)
	if err != nil {
		slog.Error("Reading scan credential", slog.String("scan_job", d.Key.String()), slog.Any("error", err))
		return c.store.UpdateStatus(ctx, d.Key, job.Failed, errorUnreadableCredential)
	}
	// The API checked this too, but the list can have changed since, and nothing
	// may get the credential that the current list does not allow.
	err = registry.Check(request.Registry.URL, c.registries.AllowedURLs, c.registries.InsecureAllowAny)
	if err != nil {
		slog.Error("Refusing scan", slog.String("scan_job", d.Key.String()), slog.Any("error", err))
		return c.store.UpdateStatus(ctx, d.Key, job.Failed, errorRegistryNotAllowed)
	}
	// This counts the attempt before the scan, so that a scan which crashes the
	// adapter also reaches the limit. The reason of the attempt before is kept.
	if err := c.store.UpdateStatus(ctx, d.Key, job.Pending, scanJob.Error); err != nil {
		return err
	}
	if err := c.scanner.Scan(ctx, d.Key, request); err != nil {
		return c.recordFailure(ctx, d.Key, err)
	}
	return ctx.Err()
}

// recordFailure stores why an attempt failed. It returns an error if the job
// must be tried again, and nil if the job is now Failed.
func (c *consumer) recordFailure(ctx context.Context, key job.ScanJobKey, scanErr error) error {
	retry := fmt.Errorf("scanning: %w", scanErr)
	if ctx.Err() != nil {
		return retry // The attempt was interrupted, so its error is no reason.
	}
	scanJob, err := c.store.Get(ctx, key)
	if err != nil {
		return errors.Join(retry, err)
	}
	if scanJob == nil || isDone(scanJob) {
		return retry // The next try quarantines or acknowledges the job.
	}

	reason := userReason(scanErr)
	if known, ok := errors.AsType[retryableError](scanErr); !ok || known.Retryable() {
		if scanJob.Attempts < maxAttempts {
			return errors.Join(retry, c.store.UpdateStatus(ctx, key, job.Queued, reason))
		}
		reason = gaveUp(withInterruptions(reason, scanJob.Interrupted), scanJob.Attempts)
	} else {
		reason = withInterruptions(reason, scanJob.Interrupted)
	}
	slog.Error("Scan failed", slog.String("scan_job", key.String()), slog.String("reason", reason),
		slog.Any("error", scanErr))
	return c.store.UpdateStatus(ctx, key, job.Failed, reason)
}

// userReason returns what the user may know about err.
func userReason(err error) string {
	if userErr, ok := errors.AsType[UserError](err); ok && userErr.UserReason() != "" {
		return userErr.UserReason()
	}
	return errorInternal
}

// withInterruptions adds to the reason, which can be empty, how often the adapter
// stopped during an attempt. The queue cannot tell a restart from a kill for memory
// use, so the text names both.
func withInterruptions(reason string, interrupted int) string {
	if interrupted == 0 {
		return reason
	}
	times := "once"
	if interrupted > 1 {
		times = fmt.Sprintf("%d times", interrupted)
	}
	hint := fmt.Sprintf("the adapter stopped during the scan %s; it was restarted or ran out of memory", times)
	if reason == "" {
		return hint
	}
	return hint + "; another attempt failed: " + reason
}

func gaveUp(reason string, attempts int) string {
	return fmt.Sprintf("%s (gave up after %d attempts)", reason, attempts)
}
