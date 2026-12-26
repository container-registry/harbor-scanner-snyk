package queue

import (
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2/server"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckBackend(t *testing.T) {
	for reply, expected := range map[string]string{
		"": "",
		"ERR unknown command 'XAUTOCLAIM', with args beginning with: ":        "needs the XAUTOCLAIM command",
		"NOPERM this user has no permissions to run the 'xautoclaim' command": "checking the XAUTOCLAIM command of the Redis server: NOPERM",
	} {
		t.Run(expected, func(t *testing.T) {
			q := newTestQueue(t)
			q.enqueue(t)
			c := q.consumer()
			q.receive(t, c)
			q.backend.Server().SetPreHook(func(peer *server.Peer, cmd string, args ...string) bool {
				if cmd != "XAUTOCLAIM" {
					return false
				}
				assert.Equal(t, testStream, args[0])
				if reply == "" {
					return false
				}
				peer.WriteError(reply)
				return true
			})

			err := CheckBackend(t.Context(), testConfig, q.rdb)
			if expected == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, expected)
			}
			q.requirePending(t, 1)
			consumers := q.rdb.XInfoConsumers(t.Context(), testStream, workerGroup).Val()
			require.Len(t, consumers, 1)
			assert.Equal(t, c.name, consumers[0].Name)
		})
	}
}

// The first start finds no stream.
func TestCheckBackend_EmptyServer(t *testing.T) {
	q := newTestQueue(t)
	require.NoError(t, CheckBackend(t.Context(), testConfig, q.rdb))
	assert.Empty(t, q.backend.Keys())

	q.backend.SetError("LOADING dataset")
	require.ErrorContains(t, CheckBackend(t.Context(), testConfig, q.rdb), "LOADING")
}

func TestWorker_Healthy(t *testing.T) {
	q := newTestQueue(t)
	w := NewWorker(testConfig, testRegistries, q.rdb, q.store, nil, testKey)
	require.ErrorContains(t, w.Healthy(t.Context()), "reading consumer groups")

	require.NoError(t, q.rdb.XAdd(t.Context(), &redis.XAddArgs{Stream: testStream, Values: []string{"job", "fixture"}}).Err())
	require.ErrorContains(t, w.Healthy(t.Context()), "has no consumer group scanner")
	_, err := w.consumers[0].ensureGroup(t.Context())
	require.NoError(t, err)
	require.NoError(t, w.Healthy(t.Context()))

	q.backend.SetError("LOADING dataset")
	require.ErrorContains(t, w.Healthy(t.Context()), "LOADING")
}

func TestWorker_Active(t *testing.T) {
	q := newTestQueue(t)
	config := testConfig
	config.WorkerConcurrency = 2
	w := NewWorker(config, testRegistries, q.rdb, q.store, nil, testKey)
	w.consumers[0].beat()
	require.ErrorContains(t, w.Active(), "has not reached the queue")
	w.consumers[1].beat()
	require.NoError(t, w.Active())

	for age, expected := range map[time.Duration]bool{2 * time.Minute: true, 4 * time.Minute: false} {
		last := time.Now().Add(-age)
		w.consumers[1].heartbeat.Store(&last)
		assert.Equal(t, expected, w.Active() == nil, age)
	}
}

// A scan that is longer than three leases keeps the worker active.
func TestWorker_IsActiveAndHealthyDuringAScan(t *testing.T) {
	q := newTestQueue(t)
	scan, started, release := q.blockingScan()
	w := q.start(t, 1, scan)
	q.enqueue(t)
	receiveKey(t, started)
	time.Sleep(5 * testLease)
	require.NoError(t, w.Active())
	require.NoError(t, w.Healthy(t.Context()))
	close(release)
	q.requireDrained(t)

	w.Stop()
	time.Sleep(4 * testLease)
	require.ErrorContains(t, w.Active(), "last reached the queue")
}
