package redis

import (
	"bytes"
	"compress/gzip"
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-snyk/pkg/etc"
	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
	"github.com/container-registry/harbor-scanner-snyk/pkg/job"
	"github.com/container-registry/harbor-scanner-snyk/pkg/persistence"
)

// The keys are spelled out because a change to them loses the stored jobs.
const (
	jobKey    = "test:store:scan-job:123:application/vnd.security.vulnerability.report; version=1.1"
	reportKey = "test:store:scan-report:123:application/vnd.security.vulnerability.report; version=1.1"
	lockKey   = "test:lock"
)

var (
	scanJobKey = job.ScanJobKey{ID: "123", MIMEType: harbor.MimeTypeSecurityVulnerabilityReport}
	scanReport = harbor.ScanReport{
		Severity:        harbor.SevHigh,
		Vulnerabilities: []harbor.VulnerabilityItem{{ID: "CVE-2013-1400", Severity: harbor.SevHigh}},
	}
)

func newTestStore(t *testing.T) (*Store, *miniredis.Miniredis) {
	t.Helper()
	backend := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: backend.Addr(), MaxRetries: -1})
	t.Cleanup(func() { _ = client.Close() })
	return NewStore(etc.RedisStore{Namespace: "test:store", ScanJobTTL: time.Minute}, client), backend
}

func setValue(t *testing.T, backend *miniredis.Miniredis, key string, value any) {
	t.Helper()
	data, err := encode(value)
	require.NoError(t, err)
	require.NoError(t, backend.Set(key, string(data)))
}

func TestStore_Get(t *testing.T) {
	store, backend := newTestStore(t)

	scanJob, err := store.Get(t.Context(), scanJobKey)
	require.NoError(t, err)
	assert.Nil(t, scanJob)

	queued := job.ScanJob{Key: scanJobKey, Status: job.Queued}
	setValue(t, backend, jobKey, queued)
	scanJob, err = store.Get(t.Context(), scanJobKey)
	require.NoError(t, err)
	assert.Equal(t, &queued, scanJob)

	setValue(t, backend, reportKey, scanReport)
	scanJob, err = store.Get(t.Context(), scanJobKey)
	require.NoError(t, err)
	assert.Equal(t, &job.ScanJob{Key: scanJobKey, Status: job.Queued, Report: scanReport}, scanJob)
}

func TestStore_GetInvalidValue(t *testing.T) {
	var bomb bytes.Buffer
	gw := gzip.NewWriter(&bomb)
	_, err := gw.Write(make([]byte, maxDecompressedSize+1))
	require.NoError(t, err)
	require.NoError(t, gw.Close())

	store, backend := newTestStore(t)
	for value, expected := range map[string]string{
		bomb.String(): "exceeds",
		"{}":          "decompressing value",
	} {
		setValue(t, backend, jobKey, job.ScanJob{Key: scanJobKey})
		require.NoError(t, backend.Set(reportKey, value))
		_, err := store.Get(t.Context(), scanJobKey)
		require.ErrorContains(t, err, "reading scan report: ")
		require.ErrorContains(t, err, expected)

		require.NoError(t, backend.Set(jobKey, value))
		_, err = store.Get(t.Context(), scanJobKey)
		require.ErrorContains(t, err, "reading scan job: ")
		require.ErrorContains(t, err, expected)
	}

	backend.SetError("LOADING")
	_, err = store.Get(t.Context(), scanJobKey)
	require.ErrorContains(t, err, "LOADING")
}

// addJob stores a queued job and returns the context of the worker that owns it.
func addJob(t *testing.T, backend *miniredis.Miniredis) context.Context {
	t.Helper()
	setValue(t, backend, jobKey, job.ScanJob{Key: scanJobKey, Status: job.Queued})
	require.NoError(t, backend.Set(lockKey, "owner"))
	return persistence.WithLease(t.Context(), lockKey, "owner")
}

func TestStore_Update(t *testing.T) {
	store, backend := newTestStore(t)
	ctx := addJob(t, backend)

	get := func() *job.ScanJob {
		t.Helper()
		scanJob, err := store.Get(ctx, scanJobKey)
		require.NoError(t, err)
		require.NotNil(t, scanJob)
		return scanJob
	}
	assert.Equal(t, &job.ScanJob{Key: scanJobKey, Status: job.Queued}, get())

	require.NoError(t, store.UpdateStatus(ctx, scanJobKey, job.Pending))
	require.NoError(t, store.UpdateStatus(ctx, scanJobKey, job.Failed, "no space left"))
	assert.Equal(t, &job.ScanJob{Key: scanJobKey, Status: job.Failed, Attempts: 1, Error: "no space left"}, get())

	require.NoError(t, store.UpdateStatus(ctx, scanJobKey, job.Pending))
	require.NoError(t, store.UpdateReport(ctx, scanJobKey, scanReport))
	assert.Equal(t, &job.ScanJob{Key: scanJobKey, Status: job.Pending, Attempts: 2, Report: scanReport}, get())

	require.NoError(t, store.UpdateStatus(ctx, scanJobKey, job.Finished))
	finished := get()
	assert.Equal(t, job.Finished, finished.Status)
	assert.WithinDuration(t, time.Now(), finished.FinishedAt, time.Minute)
	assert.Equal(t, scanReport, finished.Report)
}

// An unfinished job must not expire, even if a key has been given an expiry.
func TestStore_UpdateRemovesExpiry(t *testing.T) {
	store, backend := newTestStore(t)
	ctx := addJob(t, backend)
	require.NoError(t, store.UpdateReport(ctx, scanJobKey, scanReport))
	stored, err := backend.Get(reportKey)
	require.NoError(t, err)

	for name, update := range map[string]func() error{
		"status": func() error { return store.UpdateStatus(ctx, scanJobKey, job.Pending) },
		"report": func() error { return store.UpdateReport(ctx, scanJobKey, scanReport) },
	} {
		backend.SetTTL(jobKey, time.Second)
		backend.SetTTL(reportKey, time.Second)
		require.NoError(t, update(), name)
		assert.Zero(t, backend.TTL(jobKey), name)
		assert.Zero(t, backend.TTL(reportKey), name)
		backend.CheckGet(t, reportKey, stored)
	}
}

func TestStore_UpdateRequiresLease(t *testing.T) {
	store, backend := newTestStore(t)
	owner := addJob(t, backend)
	before, err := backend.Get(jobKey)
	require.NoError(t, err)

	reject := func(ctx context.Context, expected error) {
		t.Helper()
		require.ErrorIs(t, store.UpdateStatus(ctx, scanJobKey, job.Finished), expected)
		require.ErrorIs(t, store.UpdateReport(ctx, scanJobKey, scanReport), expected)
		backend.CheckGet(t, jobKey, before)
		assert.False(t, backend.Exists(reportKey))
	}
	reject(t.Context(), errNoLease)
	reject(persistence.WithLease(t.Context(), lockKey, ""), errNoLease)
	reject(persistence.WithLease(t.Context(), lockKey, "other"), errLeaseLost)
	backend.Del(lockKey)
	reject(owner, errLeaseLost)
}

func TestStore_MissingJob(t *testing.T) {
	store, backend := newTestStore(t)
	ctx := addJob(t, backend)
	backend.Del(jobKey)

	require.ErrorContains(t, store.UpdateStatus(ctx, scanJobKey, job.Pending), "not found")
	require.ErrorContains(t, store.UpdateReport(ctx, scanJobKey, scanReport), "not found")
	assert.False(t, backend.Exists(jobKey))
	assert.False(t, backend.Exists(reportKey))
}
