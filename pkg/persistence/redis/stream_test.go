package redis

import (
	"bytes"
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/alicebob/miniredis/v2/server"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-snyk/pkg/job"
	"github.com/container-registry/harbor-scanner-snyk/pkg/persistence"
)

const (
	stream = "test:stream"
	group  = "workers"
	secret = "cm9ib3Q6czNjcmV0"
)

var (
	payload   = []byte(`{"registry":{"authorization":"Basic ` + secret + `"}}`)
	queuedJob = persistence.QueuedJob{Job: job.ScanJob{Key: scanJobKey, Status: job.Queued}, Payload: payload}
)

// deliver enqueues the job and reads its delivery as a worker would. It returns
// the context of that worker and the ID of the delivery.
func deliver(t *testing.T, store *Store, backend *miniredis.Miniredis) (context.Context, string) {
	t.Helper()
	require.NoError(t, store.rdb.XGroupCreateMkStream(t.Context(), stream, group, "0").Err())
	require.NoError(t, store.Enqueue(t.Context(), stream, queuedJob))
	streams, err := store.rdb.XReadGroup(t.Context(), &redis.XReadGroupArgs{
		Group: group, Consumer: "worker", Streams: []string{stream, ">"},
	}).Result()
	require.NoError(t, err)
	require.Len(t, streams[0].Messages, 1)
	assert.Equal(t, map[string]any{"job": string(payload)}, streams[0].Messages[0].Values)
	require.NoError(t, backend.Set(lockKey, "owner"))
	return persistence.WithLease(t.Context(), lockKey, "owner"), streams[0].Messages[0].ID
}

func TestStore_Enqueue(t *testing.T) {
	store, backend := newTestStore(t)
	require.NoError(t, store.Enqueue(t.Context(), stream, queuedJob))
	require.NoError(t, store.Enqueue(t.Context(), stream, persistence.QueuedJob{Job: job.ScanJob{Key: scanJobKey, Status: job.Failed}, Payload: payload}))

	scanJob, err := store.Get(t.Context(), scanJobKey)
	require.NoError(t, err)
	assert.Equal(t, &queuedJob.Job, scanJob)
	assert.Zero(t, backend.TTL(jobKey))
	entries, err := backend.Stream(stream)
	require.NoError(t, err)
	assert.Len(t, entries, 1)
}

func TestStore_Acknowledge(t *testing.T) {
	for ttl, expected := range map[time.Duration]time.Duration{
		time.Minute:     time.Minute,
		time.Nanosecond: time.Millisecond,
		0:               0,
	} {
		store, backend := newTestStore(t)
		store.cfg.ScanJobTTL = ttl
		ctx, delivery := deliver(t, store, backend)
		require.NoError(t, store.UpdateReport(ctx, scanJobKey, scanReport))
		require.ErrorContains(t, store.Acknowledge(ctx, scanJobKey, stream, group, delivery), "status Queued")
		require.NoError(t, store.UpdateStatus(ctx, scanJobKey, job.Finished))

		require.ErrorIs(t, store.Acknowledge(t.Context(), scanJobKey, stream, group, delivery), errNoLease)
		other := persistence.WithLease(t.Context(), lockKey, "other")
		require.ErrorIs(t, store.Acknowledge(other, scanJobKey, stream, group, delivery), errLeaseLost)
		assert.EqualValues(t, 1, store.rdb.XPending(ctx, stream, group).Val().Count)
		assert.Zero(t, backend.TTL(jobKey))

		require.NoError(t, store.Acknowledge(ctx, scanJobKey, stream, group, delivery))
		assert.Zero(t, store.rdb.XPending(ctx, stream, group).Val().Count)
		assert.Zero(t, store.rdb.XLen(ctx, stream).Val())
		assert.False(t, backend.Exists(lockKey))
		assert.Equal(t, expected, backend.TTL(jobKey))
		assert.Equal(t, expected, backend.TTL(reportKey))

		backend.Del(jobKey)
		require.ErrorContains(t, store.Acknowledge(ctx, scanJobKey, stream, group, delivery), "not found")
	}
}

// The payload holds the registry credentials of the scan request.
func TestStore_EnqueueKeepsCredentialsPrivate(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))

	store, backend := newTestStore(t)
	fail := func(ctx context.Context, expected string) {
		t.Helper()
		err := store.Enqueue(ctx, stream, queuedJob)
		require.ErrorContains(t, err, expected)
		assert.NotContains(t, err.Error(), secret)
		assert.False(t, backend.Exists(jobKey))
	}

	require.NoError(t, backend.Set(stream, "not a stream"))
	fail(t.Context(), "WRONGTYPE")
	backend.Del(stream)

	// A rejected job must not leave its delivery behind.
	backend.Server().SetPreHook(func(peer *server.Peer, cmd string, _ ...string) bool {
		if cmd == "SET" {
			peer.WriteError("OOM command not allowed")
		}
		return cmd == "SET"
	})
	fail(t.Context(), "OOM")
	assert.Zero(t, store.rdb.XLen(t.Context(), stream).Val())
	backend.Server().SetPreHook(nil)

	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	fail(canceled, "canceled")

	require.NoError(t, store.Enqueue(t.Context(), stream, queuedJob))
	require.NoError(t, store.Enqueue(t.Context(), stream, queuedJob))
	backend.Close()
	require.Error(t, store.Enqueue(t.Context(), stream, queuedJob))

	assert.Contains(t, logs.String(), "already enqueued")
	assert.NotContains(t, logs.String(), secret)
}
