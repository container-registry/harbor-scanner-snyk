package fakesnyk

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// probe collects what a helper would have reported on a real test.
type probe struct {
	errors   []string
	cleanups []func()
}

func (p *probe) Helper()                   {}
func (p *probe) Cleanup(f func())          { p.cleanups = append(p.cleanups, f) }
func (p *probe) Errorf(f string, a ...any) { p.errors = append(p.errors, fmt.Sprintf(f, a...)) }

func (p *probe) end() {
	for _, f := range p.cleanups {
		f()
	}
}

func send(t *testing.T, method, url, body string, header ...string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, strings.NewReader(body))
	require.NoError(t, err)
	for i := 0; i < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	got, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(got)
}

func TestModes(t *testing.T) {
	for _, tc := range []struct {
		mode   Mode
		status int
		has    string
		valid  bool
	}{
		{Findings, 200, "CVE-2099-0001", true},
		{Clean, 200, `"issues":[]`, true},
		{Unauthorized, 401, "SNYK-0005", true},
		{Forbidden, 403, "SNYK-0005", true},
		{RateLimit, 429, "SNYK-0001", true},
		{TestLimit, 429, "SNYK-0006", true},
		{ServerError, 500, "SNYK-9999", true},
		{Slow, 200, "CVE-2099-0001", true},
		{BrokenJSON, 200, "issues", false},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			s := New(t, tc.mode)
			s.Delay = 50 * time.Millisecond
			start := time.Now()
			status, body := send(t, http.MethodPost, s.URL+"/v1/test-dependencies", `{}`)
			assert.Equal(t, tc.status, status)
			assert.Contains(t, body, tc.has)
			assert.Equal(t, tc.valid, json.Valid([]byte(body)))
			if tc.mode == Slow {
				assert.GreaterOrEqual(t, time.Since(start), s.Delay)
			}
		})
	}
}

func TestRecord(t *testing.T) {
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	_, err := zw.Write([]byte(`{"scanResult":"MARKER"}`))
	require.NoError(t, err)
	require.NoError(t, zw.Close())

	s := New(t, Findings)
	send(t, http.MethodPost, s.URL+"/v1/test-dependencies?org=a", zipped.String(),
		"Content-Encoding", "gzip", "Authorization", "token "+Token)

	got := s.Requests()
	require.Len(t, got, 1)
	assert.Equal(t, "POST", got[0].Method)
	assert.Equal(t, "/v1/test-dependencies?org=a", got[0].Path)
	assert.Equal(t, "token [token]", got[0].Header.Get("Authorization"))
	assert.JSONEq(t, `{"scanResult":"MARKER"}`, string(got[0].Body))
}

func TestMonitorIsAViolation(t *testing.T) {
	for _, path := range []string{"/v1/monitor-dependencies", "/v1/monitor-dependencies/id", "/v1/monitor/npm"} {
		p := &probe{}
		s := New(p, Findings)
		status, _ := send(t, http.MethodPut, s.URL+path, `{}`)
		assert.Equal(t, http.StatusForbidden, status)
		p.end()
		require.Len(t, p.errors, 1, path)
		assert.Contains(t, p.errors[0], path)
	}
}

func TestAssertNothingPrivate(t *testing.T) {
	for name, tc := range map[string]struct {
		path, body string
		header     []string
		forbidden  string
		fails      bool
	}{
		"body":             {body: `{"a":["x MARKER y"]}`, forbidden: "MARKER", fails: true},
		"key":              {body: `{"MARKER":1}`, forbidden: "MARKER", fails: true},
		"other case":       {body: `{"a":"marker"}`, forbidden: "MARKER", fails: true},
		"escaped":          {body: `{"a":"p\u0026q\/r"}`, forbidden: "p&q/r", fails: true},
		"base64":           {body: `{"a":"eCBNQVJLRVIgeQ=="}`, forbidden: "MARKER", fails: true},
		"second value":     {body: "{}\n{\"a\":\"p\\u0026q\"}", forbidden: "p&q", fails: true},
		"not JSON":         {body: "MARKER", forbidden: "MARKER", fails: true},
		"query":            {path: "?q=a%2Fb", forbidden: "a/b", fails: true},
		"header":           {header: []string{"X-Name", "MARKER"}, forbidden: "MARKER", fails: true},
		"basic auth":       {header: []string{"Authorization", "Basic eCBNQVJLRVIgeQ=="}, forbidden: "MARKER", fails: true},
		"unknown encoding": {header: []string{"Content-Encoding", "br"}, forbidden: "MARKER", fails: true},
		"empty forbidden":  {forbidden: "", fails: true},
		"nothing":          {body: `{"a":"b"}`, forbidden: "MARKER"},
	} {
		t.Run(name, func(t *testing.T) {
			s := New(t, Findings)
			send(t, http.MethodPost, s.URL+"/v1/test-dependencies"+tc.path, tc.body, tc.header...)
			p := &probe{}
			AssertNothingPrivate(p, s.Requests(), tc.forbidden)
			assert.Equal(t, tc.fails, len(p.errors) > 0, p.errors)
		})
	}
	t.Run("scan result", func(t *testing.T) {
		s := New(t, Findings)
		send(t, http.MethodPost, s.URL+"/v1/test-dependencies", `{"scanResult":{"facts":[`+
			`{"type":"imageLabels","data":{"marker.label":"label-value"}},`+
			`{"type":"containerConfig","data":{"env":["MARKER_ENV=env-value"]}},`+
			`{"type":"history","data":[{"createdBy":"RUN echo marker-history"}]}],`+
			`"target":{"image":"docker-image|registry.example/team/repo"}}}`)
		for _, f := range []string{"env-value", "marker.label", "label-value", "marker-history", "registry.example", "team/repo"} {
			p := &probe{}
			AssertNothingPrivate(p, s.Requests(), f)
			assert.Len(t, p.errors, 1, f)
		}
	})
	t.Run("empty record", func(t *testing.T) {
		p := &probe{}
		AssertNothingPrivate(p, nil, "MARKER")
		assert.NotEmpty(t, p.errors)
	})
}
