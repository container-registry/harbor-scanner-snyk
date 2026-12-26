package queue

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-snyk/pkg/etc"
	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
	"github.com/container-registry/harbor-scanner-snyk/pkg/job"
)

// testRegistries allows the registry of the test request.
var testRegistries = etc.Registry{AllowedURLs: []string{"https://core.harbor.domain:443"}}

type scanFunc func(context.Context, job.ScanJobKey, harbor.ScanRequest) error

func (f scanFunc) Scan(ctx context.Context, key job.ScanJobKey, request harbor.ScanRequest) error {
	return f(ctx, key, request)
}

func (q testQueue) requireJob(t *testing.T, key job.ScanJobKey, status job.ScanJobStatus, message string) {
	t.Helper()
	scanJob, err := q.store.Get(t.Context(), key)
	require.NoError(t, err)
	require.NotNil(t, scanJob)
	require.Equal(t, status, scanJob.Status)
	require.Equal(t, message, scanJob.Error)
}

func TestConsumer_ScansAndAcknowledges(t *testing.T) {
	logs := captureLogs(t)
	q := newTestQueue(t)
	key := q.enqueue(t)
	c := q.consumer()
	c.scanner = scanFunc(func(ctx context.Context, scanned job.ScanJobKey, request harbor.ScanRequest) error {
		assert.Equal(t, key, scanned)
		assert.Equal(t, testRequest(), request)
		q.requireJob(t, key, job.Pending, "")
		return q.store.UpdateStatus(ctx, key, job.Finished)
	})

	require.NoError(t, c.process(t.Context(), q.receive(t, c)))
	q.requireJob(t, key, job.Finished, "")
	q.requirePending(t, 0)
	assert.NotContains(t, logs.String(), credential)
}

// None of these jobs may run, so the consumer has no scanner and would panic.
func TestConsumer_FailsWithoutScanning(t *testing.T) {
	const unreadable = "scan credential could not be read; start the scan again"
	anyRegistry := etc.Registry{InsecureAllowAny: true}
	tests := map[string]struct {
		key        [32]byte
		registries etc.Registry
		from, to   string // A change of the entry in Redis.
		expected   string
	}{
		"wrong key":            {key: [32]byte{9}, registries: anyRegistry, expected: unreadable},
		"changed registry":     {testKey, anyRegistry, "core.harbor.domain", "attacker.example.com", unreadable},
		"changed repository":   {testKey, anyRegistry, "library/mongo", "library/redis", unreadable},
		"changed digest":       {testKey, anyRegistry, "sha256:917f5b7f", "sha256:917f5b7e", unreadable},
		"registry not allowed": {key: testKey, registries: etc.Registry{AllowedURLs: []string{"https://new.harbor.domain:443"}}, expected: "registry is not allowed"},
		"no allowed registry":  {key: testKey, expected: "registry is not allowed"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			logs := captureLogs(t)
			q := newTestQueue(t)
			key := q.enqueue(t)
			if tt.from != "" {
				q.changeEntry(t, tt.from, tt.to)
			}
			c := q.consumer()
			c.encryptionKey, c.registries = tt.key, tt.registries

			require.NoError(t, c.process(t.Context(), q.receive(t, c)))
			q.requireJob(t, key, job.Failed, tt.expected)
			q.requirePending(t, 0)
			assert.Contains(t, logs.String(), "level=ERROR")
			assert.NotContains(t, logs.String(), credential)
		})
	}
}

// changeEntry replaces text in the only entry of the stream.
func (q testQueue) changeEntry(t *testing.T, from, to string) {
	t.Helper()
	entries, err := q.backend.Stream(testStream)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	payload := entries[0].Values[1]
	require.Equal(t, 1, strings.Count(payload, from))
	require.NoError(t, q.rdb.XDel(t.Context(), testStream, entries[0].ID).Err())
	require.NoError(t, q.rdb.XAdd(t.Context(), &redis.XAddArgs{
		Stream: testStream, Values: []string{"job", strings.Replace(payload, from, to, 1)},
	}).Err())
}

func TestConsumer_KeepsTheLastReasonAfterThreeAttempts(t *testing.T) {
	logs := captureLogs(t)
	q := newTestQueue(t)
	key := q.enqueue(t)
	reasons := []string{"registry unreachable", "rate limited", "registry timed out"}
	calls := 0
	c := q.consumer()
	c.scanner = scanFunc(func(context.Context, job.ScanJobKey, harbor.ScanRequest) error {
		calls++
		return scanError{reason: reasons[calls-1], retryable: true}
	})
	msg := q.receive(t, c)
	for _, reason := range reasons[:2] {
		require.ErrorContains(t, c.process(t.Context(), msg), reason)
		q.requireJob(t, key, job.Queued, reason)
		q.requirePending(t, 1)
	}
	require.NoError(t, c.process(t.Context(), msg))
	assert.Equal(t, 3, calls)
	q.requireJob(t, key, job.Failed, "registry timed out (gave up after 3 attempts)")
	q.requirePending(t, 0)
	assert.Contains(t, logs.String(), "registry timed out")
	assert.NotContains(t, logs.String(), credential)
}

// An attempt that was cut off has no reason, so the one before it counts.
func TestConsumer_KeepsTheReasonBeforeAnInterruptedAttempt(t *testing.T) {
	q := newTestQueue(t)
	key := q.enqueue(t)
	c := q.consumer()
	msg := q.receive(t, c)
	c.scanner = scanFunc(func(context.Context, job.ScanJobKey, harbor.ScanRequest) error {
		return scanError{reason: "registry unreachable", retryable: true}
	})
	require.Error(t, c.process(t.Context(), msg))

	for range 2 {
		ctx, cancel := context.WithCancel(t.Context())
		c.scanner = scanFunc(func(ctx context.Context, _ job.ScanJobKey, _ harbor.ScanRequest) error {
			cancel()
			<-ctx.Done()
			return scanError{reason: "killed"}
		})
		require.Error(t, c.process(ctx, msg))
		q.requireJob(t, key, job.Pending, "registry unreachable")
		q.requirePending(t, 1)
	}
	c.scanner = nil
	require.NoError(t, c.process(t.Context(), msg))
	q.requireJob(t, key, job.Failed, "the adapter stopped during the scan 2 times; it was restarted or ran out of memory; "+
		"another attempt failed: registry unreachable (gave up after 3 attempts)")
	q.requirePending(t, 0)
}

func TestConsumer_GivesUpWithoutAReason(t *testing.T) {
	q := newTestQueue(t)
	key := q.enqueue(t)
	calls := 0
	c := q.consumer()
	c.scanner = scanFunc(func(context.Context, job.ScanJobKey, harbor.ScanRequest) error {
		calls++
		return nil // The job has no final status.
	})
	msg := q.receive(t, c)
	for range 3 {
		require.Error(t, c.process(t.Context(), msg))
		q.requireJob(t, key, job.Pending, "")
		q.requirePending(t, 1)
	}
	require.NoError(t, c.process(t.Context(), msg))
	assert.Equal(t, 3, calls)
	q.requireJob(t, key, job.Failed, "the adapter stopped during the scan 3 times; it was restarted or ran out of memory (gave up after 3 attempts)")
	q.requirePending(t, 0)
}

// The adapter dies in the first attempts, and the last one has another result.
func TestConsumer_KeepsTheMemoryHint(t *testing.T) {
	const hint = "the adapter stopped during the scan "
	for name, tt := range map[string]struct {
		interrupted int
		err         error
		expected    string
	}{
		"permanent error": {
			1,
			scanError{reason: "unauthorized"},
			hint + "once; it was restarted or ran out of memory; another attempt failed: unauthorized",
		},
		"last attempt": {
			2,
			scanError{reason: "rate limited", retryable: true},
			hint + "2 times; it was restarted or ran out of memory; another attempt failed: rate limited (gave up after 3 attempts)",
		},
		"success": {2, nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			q := newTestQueue(t)
			key := q.enqueue(t)
			c := q.consumer()
			msg := q.receive(t, c)
			c.scanner = scanFunc(func(context.Context, job.ScanJobKey, harbor.ScanRequest) error { panic("killed") })
			for range tt.interrupted {
				// The panic skips what comes after the scan, except the release of the lease.
				require.Panics(t, func() { _ = c.process(t.Context(), msg) })
				q.requireJob(t, key, job.Pending, "")
			}
			c.scanner = scanFunc(func(ctx context.Context, key job.ScanJobKey, _ harbor.ScanRequest) error {
				if tt.err != nil {
					return tt.err
				}
				return q.store.UpdateStatus(ctx, key, job.Finished)
			})
			require.NoError(t, c.process(t.Context(), msg))
			status := job.Failed
			if tt.err == nil {
				status = job.Finished
			}
			q.requireJob(t, key, status, tt.expected)
			q.requirePending(t, 0)
		})
	}
}

type scanError struct {
	reason    string
	retryable bool
}

func (e scanError) Error() string      { return "internal detail: " + e.reason }
func (e scanError) UserReason() string { return e.reason }
func (e scanError) Retryable() bool    { return e.retryable }

// permanentError has no reason for the user.
type permanentError struct{ error }

func (permanentError) Retryable() bool { return false }

func TestConsumer_DoesNotRetryAPermanentError(t *testing.T) {
	notFound := scanError{reason: "image not found"}
	for name, tt := range map[string]struct {
		err      error
		expected string
	}{
		"with a reason": {notFound, "image not found"},
		"wrapped":       {fmt.Errorf("redis://10.0.0.1: %w", notFound), "image not found"},
		"internal":      {permanentError{errors.New("redis://10.0.0.1")}, errorInternal},
	} {
		t.Run(name, func(t *testing.T) {
			q := newTestQueue(t)
			key := q.enqueue(t)
			calls := 0
			c := q.consumer()
			c.scanner = scanFunc(func(context.Context, job.ScanJobKey, harbor.ScanRequest) error {
				calls++
				return tt.err
			})
			require.NoError(t, c.process(t.Context(), q.receive(t, c)))
			assert.Equal(t, 1, calls)
			q.requireJob(t, key, job.Failed, tt.expected)
			q.requirePending(t, 0)
		})
	}
}

// The user gets a fixed text, and the log has the error.
func TestConsumer_HidesInternalErrorsFromTheUser(t *testing.T) {
	const internal = "the scan failed inside the adapter, see the adapter log"
	for name, err := range map[string]error{
		"no reason":    errors.New("dial tcp 10.0.0.1:6379: connection refused"),
		"empty reason": fmt.Errorf("dial tcp 10.0.0.1:6379: %w", scanError{retryable: true}),
	} {
		t.Run(name, func(t *testing.T) {
			q := newTestQueue(t)
			key := q.enqueue(t)
			c := q.consumer()
			c.scanner = scanFunc(func(context.Context, job.ScanJobKey, harbor.ScanRequest) error { return err })
			msg := q.receive(t, c)
			for range 2 {
				require.ErrorContains(t, c.process(t.Context(), msg), "10.0.0.1", "the worker logs this error")
				q.requireJob(t, key, job.Queued, internal)
			}
			logs := captureLogs(t)
			require.NoError(t, c.process(t.Context(), msg))
			q.requireJob(t, key, job.Failed, internal+" (gave up after 3 attempts)")
			assert.Contains(t, logs.String(), "10.0.0.1")
		})
	}
}

func TestConsumer_DoesNotRepeatAFinishedScan(t *testing.T) {
	q := newTestQueue(t)
	key := q.enqueue(t)
	c := q.consumer()
	c.scanner = scanFunc(func(ctx context.Context, key job.ScanJobKey, _ harbor.ScanRequest) error {
		require.NoError(t, q.store.UpdateStatus(ctx, key, job.Finished))
		return errors.New("stopped before the acknowledgement")
	})
	msg := q.receive(t, c)
	require.Error(t, c.process(t.Context(), msg))
	q.requirePending(t, 1)

	c.scanner = nil
	require.NoError(t, c.process(t.Context(), msg))
	q.requireJob(t, key, job.Finished, "")
	q.requirePending(t, 0)
}

func TestConsumer_LeavesTheDeliveryOfAnotherConsumer(t *testing.T) {
	q := newTestQueue(t)
	key := q.enqueue(t)
	c := q.consumer()
	msg := q.receive(t, c)
	_, release, err := q.consumer().acquireLease(t.Context(), msg.ID)
	require.NoError(t, err)
	defer release()

	require.NoError(t, c.process(t.Context(), msg))
	q.requireJob(t, key, job.Queued, "")
	q.requirePending(t, 1)
}

func TestConsumer_QuarantinesWhatItCannotProcess(t *testing.T) {
	q := newTestQueue(t)
	c := q.consumer()
	require.NoError(t, q.rdb.XAdd(t.Context(), &redis.XAddArgs{
		Stream: testStream, Values: []string{"job", "broken"},
	}).Err())
	broken := q.receive(t, c)
	key := q.enqueue(t)
	q.backend.Del("test:store:scan-job:" + key.String())
	orphan := q.receive(t, c)

	for _, tt := range []struct {
		msg    redis.XMessage
		reason string
	}{{broken, "undecodable payload"}, {orphan, "no job for scan " + key.ID}} {
		require.NoError(t, c.process(t.Context(), tt.msg))
		value := q.backend.HGet(testQuarantine, tt.msg.ID)
		var record quarantinedDelivery
		require.NoError(t, json.Unmarshal([]byte(value), &record))
		assert.Equal(t, tt.reason, record.Reason)
		assert.NotContains(t, value, credential)
	}
	q.requirePending(t, 0)
}
