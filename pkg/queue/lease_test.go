package queue

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2/server"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-snyk/pkg/job"
)

func (q testQueue) consumer() *consumer {
	return &consumer{
		stream: testStream, name: newID(), rdb: q.rdb, store: q.store,
		registries: testRegistries, encryptionKey: testKey, leaseDuration: time.Minute,
	}
}

// receive reads the next delivery as the consumer would.
func (q testQueue) receive(t *testing.T, c *consumer) redis.XMessage {
	t.Helper()
	_ = q.rdb.XGroupCreateMkStream(t.Context(), testStream, workerGroup, "0").Err()
	streams, err := q.rdb.XReadGroup(t.Context(), &redis.XReadGroupArgs{
		Group: workerGroup, Consumer: c.name, Streams: []string{testStream, ">"}, Count: 1,
	}).Result()
	require.NoError(t, err)
	return streams[0].Messages[0]
}

// requirePending checks how many deliveries are left in the queue.
func (q testQueue) requirePending(t *testing.T, count int64) {
	t.Helper()
	require.Equal(t, count, q.rdb.XLen(t.Context(), testStream).Val())
	require.Equal(t, count, q.rdb.XPending(t.Context(), testStream, workerGroup).Val().Count)
}

func TestLease_HasOneOwnerWhoCanWrite(t *testing.T) {
	q := newTestQueue(t)
	key := q.enqueue(t)
	first, second := q.consumer(), q.consumer()
	msg := q.receive(t, first)

	ctx, release, err := first.acquireLease(t.Context(), msg.ID)
	require.NoError(t, err)
	require.NoError(t, q.store.UpdateStatus(ctx, key, job.Pending))
	_, _, err = second.acquireLease(t.Context(), msg.ID)
	require.ErrorIs(t, err, errLeaseTaken)

	release()
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	_, release, err = second.acquireLease(t.Context(), msg.ID)
	require.NoError(t, err)
	release()
}

func TestLease_IsRenewed(t *testing.T) {
	q := newTestQueue(t)
	q.enqueue(t)
	c := q.consumer()
	c.leaseDuration = 300 * time.Millisecond
	msg := q.receive(t, c)
	ctx, release, err := c.acquireLease(t.Context(), msg.ID)
	require.NoError(t, err)
	defer release()

	// The server clock only moves with FastForward. Each step is shorter than
	// the lease, but together they are longer.
	key := testStream + ":lease:" + msg.ID
	for range 3 {
		q.backend.FastForward(200 * time.Millisecond)
		require.Eventually(t, func() bool { return q.backend.TTL(key) == c.leaseDuration }, 5*time.Second, time.Millisecond)
	}
	require.NoError(t, ctx.Err())
}

// Other consumers claim a delivery that has been idle for a lease duration.
func TestLease_RenewalKeepsTheDelivery(t *testing.T) {
	q := newTestQueue(t)
	q.enqueue(t)
	c := q.consumer()
	msg := q.receive(t, c)
	q.backend.SetTime(time.Now().Add(time.Hour)) // The clock of the idle time.
	c.leaseDuration = 30 * time.Millisecond
	_, release, err := c.acquireLease(t.Context(), msg.ID)
	require.NoError(t, err)
	defer release()

	require.Eventually(t, func() bool {
		pending, err := q.rdb.XPendingExt(t.Context(), &redis.XPendingExtArgs{
			Stream: testStream, Group: workerGroup, Start: "-", End: "+", Count: 1,
		}).Result()
		return err == nil && len(pending) == 1 && pending[0].Consumer == c.name && pending[0].Idle == 0
	}, 5*time.Second, time.Millisecond)
	claimed, _, err := q.rdb.XAutoClaim(t.Context(), &redis.XAutoClaimArgs{
		Stream: testStream, Group: workerGroup, Consumer: "other", MinIdle: time.Minute, Start: "0-0",
	}).Result()
	require.NoError(t, err)
	assert.Empty(t, claimed)
}

func TestLease_CancelsTheWorkWhenLost(t *testing.T) {
	logs := captureLogs(t)
	q := newTestQueue(t)
	q.enqueue(t)
	c := q.consumer()
	c.leaseDuration = 30 * time.Millisecond
	msg := q.receive(t, c)
	ctx, release, err := c.acquireLease(t.Context(), msg.ID)
	require.NoError(t, err)

	key := testStream + ":lease:" + msg.ID
	require.NoError(t, q.backend.Set(key, "other"))
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the lost lease did not cancel the context")
	}
	release()
	assert.Contains(t, logs.String(), "Lost scan lease")
	assert.Equal(t, "other", q.rdb.Get(t.Context(), key).Val(), "the lease of another consumer is not released")
}

// Redis sets the lease, but its answer does not arrive.
func TestLease_IsReleasedWhenTheAnswerIsLost(t *testing.T) {
	const deliveryID = "1-0"
	key := testStream + ":lease:" + deliveryID
	for name, tt := range map[string]struct {
		cancel   bool
		expected error
	}{
		"canceled":   {true, context.Canceled},
		"second try": {false, errLeaseTaken},
	} {
		t.Run(name, func(t *testing.T) {
			q := newTestQueue(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var lost atomic.Bool
			q.backend.Server().SetPreHook(func(peer *server.Peer, cmd string, args ...string) bool {
				if cmd != "SET" || !lost.CompareAndSwap(false, true) {
					return false
				}
				assert.NoError(t, q.backend.Set(key, args[1]))
				if tt.cancel {
					cancel()
				}
				peer.Close()
				return true
			})

			_, _, err := q.consumer().acquireLease(ctx, deliveryID)
			require.ErrorIs(t, err, tt.expected)
			assert.True(t, lost.Load())
			assert.False(t, q.backend.Exists(key))
		})
	}
}

func TestLease_ReportsAnUnreachableServer(t *testing.T) {
	q := newTestQueue(t)
	q.backend.SetError("LOADING dataset")
	_, _, err := q.consumer().acquireLease(t.Context(), "1-0")
	require.ErrorContains(t, err, "acquiring lease: LOADING")
}
