package queue

import (
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testQuarantine = testStream + ":quarantine"

func TestQuarantine(t *testing.T) {
	logs := captureLogs(t)
	q := newTestQueue(t)
	c := q.consumer()
	require.NoError(t, q.rdb.XAdd(t.Context(), &redis.XAddArgs{
		Stream: testStream, Values: []string{"job", "broken"},
	}).Err())
	msg := q.receive(t, c)
	record := quarantinedDelivery{Reason: "test"}

	// A failed write of the record keeps the delivery.
	require.NoError(t, q.backend.Set(testQuarantine, "not a hash"))
	require.ErrorContains(t, c.quarantine(t.Context(), msg.ID, record), "WRONGTYPE")
	q.requirePending(t, 1)
	q.backend.Del(testQuarantine)

	require.NoError(t, c.quarantine(t.Context(), msg.ID, record))
	q.requirePending(t, 0)
	require.NoError(t, c.quarantine(t.Context(), msg.ID, quarantinedDelivery{Reason: "second call"}))

	assert.JSONEq(t, `{"reason":"test"}`, q.backend.HGet(testQuarantine, msg.ID))
	assert.Contains(t, logs.String(), "reason=test")
	assert.NotContains(t, logs.String(), "broken", "the payload is not logged")
}

func TestQuarantine_KeepsNoCredential(t *testing.T) {
	q := newTestQueue(t)
	c := q.consumer()
	request := testRequest()
	request.Artifact.MimeType = "application/vnd.oci.image.manifest.v1+json"
	_, err := NewEnqueuer(testConfig, q.store, testKey).Enqueue(t.Context(), request)
	require.NoError(t, err)
	msg := q.receive(t, c)
	payload, ok := msg.Values["job"].(string)
	require.True(t, ok)
	d, err := decodeDelivery(payload)
	require.NoError(t, err)
	require.NotEmpty(t, d.SealedAuthorization)
	q.backend.Del("test:store:scan-job:" + d.Key.String())

	require.NoError(t, c.process(t.Context(), msg))
	q.requirePending(t, 0)

	raw := q.backend.HGet(testQuarantine, msg.ID)
	assert.NotContains(t, raw, "sealed_authorization")
	assert.NotContains(t, raw, string(d.SealedAuthorization))
	assert.NotContains(t, raw, base64.StdEncoding.EncodeToString(d.SealedAuthorization))
	assert.NotContains(t, raw, "authorization")
	assert.NotContains(t, raw, credential)

	var record quarantinedDelivery
	require.NoError(t, json.Unmarshal([]byte(raw), &record))
	assert.Equal(t, quarantinedDelivery{
		Reason: "no job for scan " + d.Key.ID, Scan: &d.Key, Artifact: &request.Artifact,
	}, record)
}

func TestQuarantine_DoesNotCopyAnUndecodablePayload(t *testing.T) {
	q := newTestQueue(t)
	c := q.consumer()
	// The payload is cut off, so only the credential in it is complete.
	require.NoError(t, q.rdb.XAdd(t.Context(), &redis.XAddArgs{
		Stream: testStream, Values: []string{"job", `{"sealed_authorization":"` + credential + `"`, "other", credential},
	}).Err())
	msg := q.receive(t, c)

	require.NoError(t, c.process(t.Context(), msg))
	q.requirePending(t, 0)
	assert.JSONEq(t, `{"reason":"undecodable payload"}`, q.backend.HGet(testQuarantine, msg.ID))
}

func TestQuarantine_ExpiresAfterTheLastEntry(t *testing.T) {
	const week = 7 * 24 * time.Hour
	q := newTestQueue(t)
	c := q.consumer()
	quarantineNext := func() {
		require.NoError(t, q.rdb.XAdd(t.Context(), &redis.XAddArgs{
			Stream: testStream, Values: []string{"job", "broken"},
		}).Err())
		require.NoError(t, c.process(t.Context(), q.receive(t, c)))
	}

	quarantineNext()
	assert.Equal(t, week, q.backend.TTL(testQuarantine))
	q.backend.FastForward(week - time.Hour)
	quarantineNext()
	assert.Equal(t, week, q.backend.TTL(testQuarantine))
	assert.Len(t, q.rdb.HGetAll(t.Context(), testQuarantine).Val(), 2)
	q.backend.FastForward(week)
	assert.False(t, q.backend.Exists(testQuarantine))
}
