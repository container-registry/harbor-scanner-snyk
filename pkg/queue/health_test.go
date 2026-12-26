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
	q := newTestQueue(t)
	tests := map[string]struct {
		reply    func(*server.Peer)
		expected string
	}{
		"supported":   {func(p *server.Peer) { p.WriteLen(1); p.WriteLen(1); p.WriteBulk("xautoclaim") }, ""},
		"unsupported": {func(p *server.Peer) { p.WriteLen(1); p.WriteNull() }, "needs the XAUTOCLAIM command"},
		"error":       {func(p *server.Peer) { p.WriteError("NOPERM no permissions") }, "NOPERM"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			q.backend.Server().SetPreHook(func(peer *server.Peer, cmd string, args ...string) bool {
				if cmd != "COMMAND" {
					return false
				}
				assert.Equal(t, []string{"INFO", "XAUTOCLAIM"}, args)
				tt.reply(peer)
				return true
			})
			err := CheckBackend(t.Context(), q.rdb)
			if tt.expected == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tt.expected)
			}
		})
	}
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
