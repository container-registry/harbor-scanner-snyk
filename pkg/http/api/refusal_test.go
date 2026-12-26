package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-snyk/pkg/etc"
)

func refusedRequest(remoteAddr string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/scan?token=s3cret-query", strings.NewReader("s3cret-body"))
	req.RemoteAddr = remoteAddr
	req.Pattern = "POST /api/v1/scan"
	req.Header.Set("Authorization", "Basic s3cret-authorization")
	req.Header.Set(HeaderAPIKey, "s3cret-key")
	return req
}

func TestRefusalLog_Line(t *testing.T) {
	logs := captureLogs(t)
	NewRefusalLog().Record(refusedRequest("192.0.2.1:1234"), RefusalRegistry)

	assert.Contains(t, logs.String(), `level=WARN msg="Refused request" remote_addr=192.0.2.1 method=POST `+
		`route="POST /api/v1/scan" reason="registry not allowed" suppressed=0`)
	assert.NotContains(t, logs.String(), "s3cret")
}

func TestRefusalLog_LimitsLinesPerSourceAndReason(t *testing.T) {
	logs := captureLogs(t)
	synctest.Test(t, func(t *testing.T) {
		refusals := NewRefusalLog()
		lines := func() int { return strings.Count(logs.String(), "\n") }

		var wg sync.WaitGroup
		for i := range 1000 {
			// Each connection has another port.
			wg.Go(func() { refusals.Record(refusedRequest(fmt.Sprintf("192.0.2.1:%d", 1024+i)), RefusalAPIKey) })
		}
		wg.Wait()
		assert.Equal(t, 1, lines())

		refusals.Record(refusedRequest("192.0.2.1:1"), RefusalRegistry)
		assert.Equal(t, 2, lines(), "another reason has its own line")
		refusals.Record(refusedRequest("[2001:db8::1]:1"), RefusalAPIKey)
		assert.Equal(t, 3, lines(), "another source has its own line")

		time.Sleep(59 * time.Second)
		refusals.Record(refusedRequest("192.0.2.1:1"), RefusalAPIKey)
		assert.Equal(t, 3, lines())
		time.Sleep(time.Second)
		refusals.Record(refusedRequest("192.0.2.1:1"), RefusalAPIKey)
		assert.Equal(t, 4, lines())
		assert.Contains(t, logs.String(), "suppressed=1000\n")

		time.Sleep(time.Minute)
		refusals.Record(refusedRequest("192.0.2.1:1"), RefusalAPIKey)
		assert.True(t, strings.HasSuffix(logs.String(), "suppressed=0\n"), "the count starts again after each line")

		assert.Equal(t, map[RefusalReason]uint64{RefusalAPIKey: 1004, RefusalRegistry: 1}, refusals.Totals())
	})
}

func TestRefusalLog_ForgetsTheOldestSource(t *testing.T) {
	logs := captureLogs(t)
	synctest.Test(t, func(t *testing.T) {
		refusals := NewRefusalLog()
		record := func(i int) {
			refusals.Record(refusedRequest(fmt.Sprintf("10.0.%d.%d:1", i/256, i%256)), RefusalAPIKey)
		}
		for i := range maxRefusalSources {
			record(i)
		}
		// A new line makes source 0 the newest and source 1 the oldest.
		time.Sleep(time.Minute)
		record(0)
		record(maxRefusalSources)

		assert.Len(t, refusals.sources, maxRefusalSources)
		assert.Equal(t, maxRefusalSources, refusals.byAge.Len())
		before := strings.Count(logs.String(), "\n")
		record(0)
		assert.Equal(t, before, strings.Count(logs.String(), "\n"), "source 0 is still known")
		assert.NotContains(t, refusals.sources, refusalSource{"10.0.0.1", RefusalAPIKey})
		assert.Equal(t, uint64(maxRefusalSources+3), refusals.Totals()[RefusalAPIKey])
	})
}

func TestRefusalLog_BoundsTheMethod(t *testing.T) {
	logs := captureLogs(t)
	req := refusedRequest("192.0.2.1:1234")
	req.Method = strings.Repeat("A", 1<<16)
	NewRefusalLog().Record(req, RefusalAPIKey)
	assert.Less(t, len(logs.String()), 300)
}

func TestRequireAPIKey_RecordsRefusals(t *testing.T) {
	logs := captureLogs(t)
	refusals := NewRefusalLog()
	handler, err := RequireAPIKey(etc.APIAuth{APIKey: testAPIKey}, refusals, http.NotFoundHandler())
	require.NoError(t, err)

	handler.ServeHTTP(httptest.NewRecorder(), refusedRequest("192.0.2.1:1234"))
	accepted := refusedRequest("192.0.2.1:1234")
	accepted.Header.Set(HeaderAPIKey, testAPIKey)
	handler.ServeHTTP(httptest.NewRecorder(), accepted)

	assert.Equal(t, map[RefusalReason]uint64{RefusalAPIKey: 1}, refusals.Totals())
	assert.Equal(t, 1, strings.Count(logs.String(), `reason="missing or invalid API key"`))
	assert.NotContains(t, logs.String(), "s3cret")
	assert.NotContains(t, logs.String(), testAPIKey)
}
