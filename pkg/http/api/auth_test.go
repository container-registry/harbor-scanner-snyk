package api

import (
	"bytes"
	"context"
	"log/slog"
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
	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
)

const testAPIKey = "api-key-0123456789-0123456789-01"

// logBuffer can be read while another goroutine logs to it.
type logBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}

// captureLogs sends the default logger to the returned buffer.
func captureLogs(t *testing.T) *logBuffer {
	t.Helper()
	var logs logBuffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &logs
}

func TestRequireAPIKey(t *testing.T) {
	const wrongKey = "wrong-key-0123456789-0123456789-"
	testCases := []struct {
		name     string
		keys     []string
		expected int
	}{
		{"right key", []string{testAPIKey}, http.StatusNoContent},
		{"no key", nil, http.StatusUnauthorized},
		{"empty key", []string{""}, http.StatusUnauthorized},
		{"wrong key of the same length", []string{wrongKey}, http.StatusUnauthorized},
		{"prefix of the key", []string{testAPIKey[:31]}, http.StatusUnauthorized},
		{"key with a suffix", []string{testAPIKey + "x"}, http.StatusUnauthorized},
		{"key in another case", []string{strings.ToUpper(testAPIKey)}, http.StatusUnauthorized},
		{"right key sent twice", []string{testAPIKey, testAPIKey}, http.StatusUnauthorized},
		{"right key and wrong key", []string{testAPIKey, wrongKey}, http.StatusUnauthorized},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLogs(t)
			called := false
			handler, err := RequireAPIKey(etc.APIAuth{APIKey: testAPIKey}, NewRefusalLog(), http.HandlerFunc(func(res http.ResponseWriter, _ *http.Request) {
				called = true
				res.WriteHeader(http.StatusNoContent)
			}))
			require.NoError(t, err)

			req := httptest.NewRequest(http.MethodGet, "/api/v1/metadata", nil)
			for _, key := range tc.keys {
				req.Header.Add("X-ScannerAdapter-API-Key", key)
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, req)

			assert.Equal(t, tc.expected, recorder.Code)
			assert.Equal(t, tc.expected == http.StatusNoContent, called)
			if tc.expected == http.StatusUnauthorized {
				assert.Equal(t, harbor.MimeTypeError.String(), recorder.Header().Get(HeaderContentType))
				assert.JSONEq(t, `{"error":{"message":"missing or invalid X-ScannerAdapter-API-Key header"}}`, recorder.Body.String())
			}
			for _, key := range tc.keys {
				if key != "" {
					assert.NotContains(t, logs.String()+recorder.Body.String(), key)
				}
			}
		})
	}
}

func TestRequireAPIKey_Disabled(t *testing.T) {
	handler, err := RequireAPIKey(etc.APIAuth{InsecureDisabled: true}, NewRefusalLog(), http.NotFoundHandler())
	require.NoError(t, err)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))
	assert.Equal(t, http.StatusNotFound, recorder.Code)
}

func TestRequireAPIKey_RejectsConfig(t *testing.T) {
	for name, config := range map[string]etc.APIAuth{
		"no key and not disabled": {},
		"key and disabled":        {APIKey: testAPIKey, InsecureDisabled: true},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := RequireAPIKey(config, NewRefusalLog(), http.NotFoundHandler())
			require.ErrorContains(t, err, "either an API key or SCANNER_API_AUTH_INSECURE_DISABLED")
		})
	}
}

func TestWarnInsecureSettings(t *testing.T) {
	logs := captureLogs(t)
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		stopped := false
		go func() {
			WarnInsecureSettings(ctx, etc.Config{
				API:      etc.API{Auth: etc.APIAuth{InsecureDisabled: true}},
				Registry: etc.Registry{InsecureAllowAny: true},
			})
			stopped = true
		}()
		warnings := func() int {
			synctest.Wait()
			count := strings.Count(logs.String(), "level=WARN msg=\"API authentication is disabled")
			assert.Equal(t, count, strings.Count(logs.String(), "level=WARN msg=\"Any registry is allowed"))
			return count
		}

		assert.Equal(t, 1, warnings())
		time.Sleep(59 * time.Minute)
		assert.Equal(t, 1, warnings())
		time.Sleep(2 * time.Minute)
		assert.Equal(t, 2, warnings())
		time.Sleep(time.Hour)
		assert.Equal(t, 3, warnings())

		cancel()
		assert.Equal(t, 3, warnings())
		assert.True(t, stopped)
	})
}

func TestWarnInsecureSettings_ReturnsWhenSecure(t *testing.T) {
	logs := captureLogs(t)
	WarnInsecureSettings(t.Context(), etc.Config{API: etc.API{Auth: etc.APIAuth{APIKey: testAPIKey}}})
	assert.Empty(t, logs.String())
}
