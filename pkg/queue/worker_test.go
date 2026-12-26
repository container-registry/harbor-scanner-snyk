package queue

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-snyk/pkg/etc"
	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
	"github.com/container-registry/harbor-scanner-snyk/pkg/job"
)

const testLease = 150 * time.Millisecond

// start runs a worker with a short lease until the end of the test.
func (q testQueue) start(t *testing.T, concurrency int, scan scanFunc) *Worker {
	t.Helper()
	config := etc.JobQueue{Namespace: testConfig.Namespace, WorkerConcurrency: concurrency}
	w := NewWorker(config, testRegistries, q.rdb, q.store, scan, testKey)
	for _, c := range w.consumers {
		c.leaseDuration = testLease
	}
	w.Start(t.Context())
	t.Cleanup(w.Stop)
	return w
}

// blockingScan reports each scan that starts, and finishes it after release is
// closed.
func (q testQueue) blockingScan() (scan scanFunc, started chan job.ScanJobKey, release chan struct{}) {
	started, release = make(chan job.ScanJobKey, 10), make(chan struct{})
	return func(ctx context.Context, key job.ScanJobKey, _ harbor.ScanRequest) error {
		started <- key
		select {
		case <-release:
			return q.store.UpdateStatus(ctx, key, job.Finished)
		case <-ctx.Done():
			return ctx.Err()
		}
	}, started, release
}

func receiveKey(t *testing.T, started chan job.ScanJobKey) job.ScanJobKey {
	t.Helper()
	select {
	case key := <-started:
		return key
	case <-time.After(10 * time.Second):
		t.Fatal("no scan started")
		return job.ScanJobKey{}
	}
}

func (q testQueue) requireDrained(t *testing.T) {
	t.Helper()
	require.Eventually(t, func() bool {
		return q.rdb.XLen(t.Context(), testStream).Val() == 0
	}, 10*time.Second, 10*time.Millisecond)
}

func TestWorker_LimitsConcurrentScans(t *testing.T) {
	q := newTestQueue(t)
	for range 3 {
		q.enqueue(t)
	}
	scan, started, release := q.blockingScan()
	q.start(t, 2, scan)

	first, second := receiveKey(t, started), receiveKey(t, started)
	assert.NotEqual(t, first.ID, second.ID)
	// Longer than several leases and a read of the stream: the third scan waits,
	// and no scan starts twice.
	time.Sleep(1500 * time.Millisecond)
	assert.Empty(t, started)

	close(release)
	receiveKey(t, started)
	q.requireDrained(t)
	assert.Empty(t, started)
}

func TestWorker_StopLeavesTheScanForAnotherWorker(t *testing.T) {
	q := newTestQueue(t)
	scan, started, release := q.blockingScan()
	w := q.start(t, 1, scan)
	key := q.enqueue(t)
	receiveKey(t, started)
	w.Stop()
	q.requireJob(t, key, job.Pending, "")
	q.requirePending(t, 1)

	close(release)
	other := q.start(t, 1, scan)
	assert.Equal(t, key, receiveKey(t, started))
	q.requireDrained(t)
	q.requireJob(t, key, job.Finished, "")

	// A stopped consumer is deleted, unless it had a pending delivery. The idle
	// limit is not tested, because miniredis does not report the idle time.
	other.Stop()
	consumers := q.rdb.XInfoConsumers(t.Context(), testStream, workerGroup).Val()
	require.Len(t, consumers, 1)
	assert.Equal(t, w.consumers[0].name, consumers[0].Name)
}

func TestWorker_RecoversALostConsumerGroup(t *testing.T) {
	logs := captureLogs(t)
	q := newTestQueue(t)
	scan, started, release := q.blockingScan()
	close(release)
	w := q.start(t, 2, scan)
	q.enqueue(t)
	receiveKey(t, started)
	q.requireDrained(t)

	require.NoError(t, q.rdb.XGroupDestroy(t.Context(), testStream, workerGroup).Err())
	q.enqueue(t)
	receiveKey(t, started)
	q.requireDrained(t)
	w.Stop()
	assert.Equal(t, 1, strings.Count(logs.String(), "Recreated scan consumer group"), logs)
}

func TestConsumer_LogsAFailedRecoveryOnce(t *testing.T) {
	logs := captureLogs(t)
	q := newTestQueue(t)
	c := q.consumer()
	require.False(t, c.recoverMissingGroup(t.Context(), errors.New("i/o timeout")))

	require.NoError(t, q.rdb.XAdd(t.Context(), &redis.XAddArgs{Stream: testStream, Values: []string{"job", "fixture"}}).Err())
	lost := q.rdb.XInfoConsumers(t.Context(), testStream, workerGroup).Err()
	require.Error(t, lost)
	for i, message := range []string{"MISCONF disk", "READONLY replica"} {
		q.backend.SetError(message)
		for range 3 {
			require.True(t, c.recoverMissingGroup(t.Context(), lost))
		}
		assert.Equal(t, i+1, strings.Count(logs.String(), "Recreating scan consumer group"))
	}
	q.backend.SetError("")
	require.True(t, c.recoverMissingGroup(t.Context(), lost))
	require.True(t, c.recoverMissingGroup(t.Context(), lost))
	assert.Equal(t, 1, strings.Count(logs.String(), "Recreated scan consumer group"))
}
