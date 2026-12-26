package queue

import (
	"bytes"
	"log/slog"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/alicebob/miniredis/v2/server"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-snyk/pkg/etc"
	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
	v1 "github.com/container-registry/harbor-scanner-snyk/pkg/http/api/v1"
	"github.com/container-registry/harbor-scanner-snyk/pkg/job"
	redisstore "github.com/container-registry/harbor-scanner-snyk/pkg/persistence/redis"
)

const testStream = "test:queue:stream:v1:scan_artifact"

var testConfig = etc.JobQueue{Namespace: "test:queue", WorkerConcurrency: 1}

var _ v1.Enqueuer = (*Enqueuer)(nil)

// testQueue is a queue on an in-memory Redis server.
type testQueue struct {
	backend *miniredis.Miniredis
	rdb     *redis.Client
	store   *redisstore.Store
}

func newTestQueue(t *testing.T) testQueue {
	t.Helper()
	backend := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: backend.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	config := etc.RedisStore{Namespace: "test:store", ScanJobTTL: time.Minute}
	return testQueue{backend: backend, rdb: rdb, store: redisstore.NewStore(config, rdb)}
}

// enqueue queues the test request and returns the key of its job.
func (q testQueue) enqueue(t *testing.T) job.ScanJobKey {
	t.Helper()
	id, err := NewEnqueuer(testConfig, q.store, testKey).Enqueue(t.Context(), testRequest())
	require.NoError(t, err)
	return job.ScanJobKey{ID: id, MIMEType: harbor.MimeTypeSecurityVulnerabilityReport}
}

// captureLogs collects everything that is logged during the test.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	return &logs
}

func TestEnqueuer_QueuesAJobForEachReport(t *testing.T) {
	q := newTestQueue(t)
	request := testRequest()

	id, err := NewEnqueuer(testConfig, q.store, testKey).Enqueue(t.Context(), request)
	require.NoError(t, err)

	entries, err := q.backend.Stream(testStream)
	require.NoError(t, err)
	expected := []job.ScanJobKey{
		{ID: id, MIMEType: harbor.MimeTypeSecurityVulnerabilityReport},
	}
	require.Len(t, entries, len(expected))
	for i, key := range expected {
		d, err := decodeDelivery(entries[i].Values[1])
		require.NoError(t, err)
		assert.Equal(t, key, d.Key)
		opened, err := d.openRequest(testKey)
		require.NoError(t, err)
		assert.Equal(t, request, opened)

		scanJob, err := q.store.Get(t.Context(), key)
		require.NoError(t, err)
		assert.Equal(t, &job.ScanJob{Key: key, Status: job.Queued}, scanJob)
	}
}

func TestEnqueuer_KeepsTheAuthorizationPrivate(t *testing.T) {
	logs := captureLogs(t)
	q := newTestQueue(t)
	key := q.enqueue(t)

	entries, err := q.backend.Stream(testStream)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "job", entries[0].Values[0])
	payload := entries[0].Values[1]
	assert.Contains(t, payload, "library/mongo")
	assert.NotContains(t, payload, credential)

	q.backend.SetError("READONLY replica")
	_, err = NewEnqueuer(testConfig, q.store, testKey).Enqueue(t.Context(), testRequest())
	require.ErrorContains(t, err, "READONLY")
	assert.NotContains(t, err.Error(), credential)
	assert.Contains(t, logs.String(), key.ID)
	assert.NotContains(t, logs.String(), credential)
}

// Harbor gets no ID after an error, so it could not ask for a job that is left.
func TestEnqueuer_QueuesAllJobsOrNone(t *testing.T) {
	for _, rejected := range []string{"XADD", "SET"} {
		t.Run(rejected, func(t *testing.T) {
			q := newTestQueue(t)
			calls := 0
			q.backend.Server().SetPreHook(func(peer *server.Peer, cmd string, _ ...string) bool {
				if cmd == rejected {
					calls++
				}
				if cmd != rejected || calls != 2 {
					return false
				}
				peer.WriteError("OOM command not allowed")
				return true
			})
			request := testRequest()
			request.Capabilities[0].ProducesMIMETypes = append(request.Capabilities[0].ProducesMIMETypes, harbor.MimeTypeScanResponse)

			id, err := NewEnqueuer(testConfig, q.store, testKey).Enqueue(t.Context(), request)
			require.ErrorContains(t, err, "OOM")
			assert.Empty(t, id)
			assert.Equal(t, 2, calls)
			assert.Zero(t, q.rdb.XLen(t.Context(), testStream).Val())
			assert.Equal(t, []string{testStream}, q.backend.Keys(), "no job is left")
		})
	}
}

func TestEnqueuer_RejectsWithoutQueuing(t *testing.T) {
	vulnerability := testRequest().Capabilities[0]
	tests := map[string]struct {
		capabilities []harbor.Capability
		key          [32]byte
		expected     string
	}{
		"no capabilities": {nil, testKey, "no capabilities provided"},
		"no MIME type": {
			[]harbor.Capability{{Type: harbor.CapabilityTypeVulnerability}}, testKey, `"vulnerability" asks for no report`,
		},
		"unknown capability": {
			[]harbor.Capability{vulnerability, {
				Type: "sbom", ProducesMIMETypes: vulnerability.ProducesMIMETypes,
			}}, testKey, `"sbom" asks for no report`,
		},
		"no encryption key": {[]harbor.Capability{vulnerability}, [32]byte{}, "encryption key is not set"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			q := newTestQueue(t)
			request := testRequest()
			request.Capabilities = tt.capabilities
			id, err := NewEnqueuer(testConfig, q.store, tt.key).Enqueue(t.Context(), request)
			require.ErrorContains(t, err, tt.expected)
			assert.Empty(t, id)
			assert.Empty(t, q.backend.Keys())
		})
	}
}
