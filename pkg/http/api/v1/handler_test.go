package v1

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-snyk/pkg/etc"
	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
	"github.com/container-registry/harbor-scanner-snyk/pkg/http/api"
)

const testAPIKey = "api-key-0123456789-0123456789-01"

func testOptions() Options {
	return Options{
		BuildInfo: etc.BuildInfo{Version: "1.2.3", Commit: "abcdef", Date: "2026-12-01"},
		Scanner:   NewScanner("1.1310.0"),
		Auth:      etc.APIAuth{APIKey: testAPIKey},
		Registry:  etc.Registry{AllowedURLs: []string{"https://harbor.example.com:443"}},
		Refusals:  api.NewRefusalLog(),
		Ready:     func(context.Context) error { return nil },
		Enqueuer:  &stubEnqueuer{id: "job-1"},
		Store:     &stubStore{},
	}
}

// serve sends req to a handler with options.
func serve(t *testing.T, options Options, req *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	handler, err := NewHandler(options)
	require.NoError(t, err)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	return recorder
}

// authorized returns a request with the API key.
func authorized(method, target, body string) *http.Request {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set(api.HeaderAPIKey, testAPIKey)
	return req
}

func TestRoutes_NeedTheAPIKey(t *testing.T) {
	h := &handler{Options: testOptions()}
	var public []string
	for _, route := range append(h.apiRoutes(), h.publicRoutes()...) {
		method, path, ok := strings.Cut(route.pattern, " ")
		if !ok {
			method, path = http.MethodGet, route.pattern+"unknown"
		}
		if !strings.HasPrefix(path, "/api/v1/") {
			public = append(public, route.pattern)
			assert.Equal(t, http.StatusOK, serve(t, testOptions(), httptest.NewRequest(method, path, nil)).Code, route.pattern)
			continue
		}

		options := testOptions()
		assert.Equal(t, http.StatusUnauthorized, serve(t, options, httptest.NewRequest(method, path, nil)).Code, route.pattern)
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set(api.HeaderAPIKey, "wrong-key-0123456789-0123456789-")
		assert.Equal(t, http.StatusUnauthorized, serve(t, options, req).Code, route.pattern)
		assert.Equal(t, uint64(2), options.Refusals.Totals()[api.RefusalAPIKey], route.pattern)
		assert.NotEqual(t, http.StatusUnauthorized, serve(t, options, authorized(method, path, "")).Code, route.pattern)
	}
	assert.Equal(t, []string{"GET /probe/healthy", "GET /probe/ready"}, public)
}

func TestNewHandler_RejectsIncompleteOptions(t *testing.T) {
	for name, remove := range map[string]func(*Options){
		"no scanner name":   func(o *Options) { o.Scanner.Name = "" },
		"no vendor":         func(o *Options) { o.Scanner.Vendor = "" },
		"no version":        func(o *Options) { o.Scanner.Version = "" },
		"no refusal log":    func(o *Options) { o.Refusals = nil },
		"no readiness":      func(o *Options) { o.Ready = nil },
		"no enqueuer":       func(o *Options) { o.Enqueuer = nil },
		"no store":          func(o *Options) { o.Store = nil },
		"no authentication": func(o *Options) { o.Auth = etc.APIAuth{} },
	} {
		t.Run(name, func(t *testing.T) {
			options := testOptions()
			remove(&options)
			_, err := NewHandler(options)
			assert.Error(t, err)
		})
	}
}

func TestGetReady(t *testing.T) {
	options := testOptions()
	options.Ready = func(context.Context) error { return errors.New("redis at 10.0.0.5 is down") }
	recorder := serve(t, options, httptest.NewRequest(http.MethodGet, "/probe/ready", nil))
	assert.Equal(t, http.StatusServiceUnavailable, recorder.Code)
	assert.Empty(t, recorder.Body.String(), "the probe is open, so it must not say why")
}

func TestGetReady_LogLevel(t *testing.T) {
	for level, err := range map[string]error{
		"WARN":  errors.New("no worker"),
		"DEBUG": fmt.Errorf("%w: not checked", ErrStarting),
	} {
		t.Run(level, func(t *testing.T) {
			logs := captureLogs(t)
			options := testOptions()
			options.Ready = func(context.Context) error { return err }
			recorder := serve(t, options, httptest.NewRequest(http.MethodGet, "/probe/ready", nil))
			assert.Equal(t, http.StatusServiceUnavailable, recorder.Code)
			assert.Contains(t, logs.String(), "level="+level+` msg="Readiness check failed"`)
		})
	}
}

func TestGetMetadata(t *testing.T) {
	recorder := serve(t, testOptions(), authorized(http.MethodGet, "/api/v1/metadata", ""))
	require.Equal(t, http.StatusOK, recorder.Code)
	assert.Equal(t, "application/vnd.scanner.adapter.metadata+json; version=1.0", recorder.Header().Get(api.HeaderContentType))
	assert.JSONEq(t, `{
		"scanner": {"name": "Snyk", "vendor": "Snyk", "version": "1.1310.0"},
		"capabilities": [{
			"type": "vulnerability",
			"consumes_mime_types": ["application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"],
			"produces_mime_types": ["application/vnd.security.vulnerability.report; version=1.1"]
		}],
		"properties": {
			"harbor.scanner-adapter/scanner-type": "os-package-vulnerability",
			"harbor.scanner-adapter/registry-authorization-type": "Basic",
			"org.label-schema.version": "1.2.3",
			"org.label-schema.build-date": "2026-12-01",
			"org.label-schema.vcs-ref": "abcdef",
			"org.label-schema.vcs": "https://github.com/container-registry/harbor-scanner-snyk"
		}
	}`, recorder.Body.String())
}

func TestGetMetadata_UnknownVersion(t *testing.T) {
	options := testOptions()
	options.Scanner = NewScanner("")
	recorder := serve(t, options, authorized(http.MethodGet, "/api/v1/metadata", ""))
	require.Equal(t, http.StatusOK, recorder.Code)
	var metadata harbor.ScannerAdapterMetadata
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &metadata))
	assert.Equal(t, harbor.Scanner{Name: "Snyk", Vendor: "Snyk", Version: "unknown"}, metadata.Scanner)
}
