// Package fakesnyk is a stand-in for the Snyk API, for tests only. The Snyk
// CLI and the adapter can talk to it on the loopback interface. It records
// every request, so that a test can check what would have left the machine.
//
// The endpoints are the ones that Snyk CLI v1.1310.0 calls. All answers are made up.
package fakesnyk

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"
)

// Token is the made-up token that tests give to the CLI.
const Token = "00000000-fa4e-4000-8000-000000000000"

// Mode is how the server answers a container test.
type Mode string

const (
	Findings     Mode = "findings"
	Clean        Mode = "clean"
	Unauthorized Mode = "401"
	Forbidden    Mode = "403"
	RateLimit    Mode = "429-rate-limit"
	TestLimit    Mode = "429-test-limit"
	ServerError  Mode = "500"
	Slow         Mode = "slow"
	BrokenJSON   Mode = "broken-json"
)

const testPath = "/test-dependencies"

//go:embed testdata/find-result.json
var findings []byte

// TB is the part of testing.TB that the helpers use.
type TB interface {
	Helper()
	Errorf(format string, args ...any)
	Cleanup(func())
}

// Server is a running fake. URL is the value for SNYK_API.
type Server struct {
	URL string
	// Delay is how long Slow waits before it answers.
	Delay time.Duration

	mode   Mode
	closed chan struct{}

	mu       sync.Mutex
	requests []Request
}

// New starts a server and stops it when the test ends. The test fails if any
// request asked for an image to be monitored.
func New(t TB, mode Mode) *Server {
	t.Helper()
	s := &Server{mode: mode, Delay: time.Minute, closed: make(chan struct{})}
	srv := httptest.NewServer(http.HandlerFunc(s.handle))
	s.URL = srv.URL
	t.Cleanup(func() {
		close(s.closed)
		srv.Close()
		for _, r := range s.Requests() {
			if r.Monitor() {
				t.Errorf("request to a monitor endpoint: %s %s", r.Method, r.Path)
			}
		}
	})
	return s
}

// Requests returns the record so far, oldest first.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.requests...)
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	rec := record(r)
	s.mu.Lock()
	s.requests = append(s.requests, rec)
	s.mu.Unlock()

	switch path := r.URL.Path; {
	case s.mode == Unauthorized:
		apiError(w, http.StatusUnauthorized, "SNYK-0005", "The token is not valid")
	case rec.Monitor():
		apiError(w, http.StatusForbidden, "FAKE-0001", "Monitoring is not allowed")
	case strings.HasSuffix(path, testPath):
		s.test(w, r)
	case strings.HasSuffix(path, "/rest/self"):
		reply(w, http.StatusOK, `{"jsonapi":{"version":"1.0"},"data":{"type":"user","id":"11111111-2222-4333-8444-555555555555",`+
			`"attributes":{"name":"fake","username":"fake","email":"fake@example.com","default_org_context":"55555555-5555-4555-8555-555555555555"}}}`)
	case strings.HasSuffix(path, "/feature_flags/evaluation"):
		flags(w, rec.Body)
	case strings.Contains(path, "/cli-config/"):
		// App packages are scanned by default.
		reply(w, http.StatusOK, `{"ok":true}`)
	case strings.HasSuffix(path, "/analytics"), strings.HasSuffix(path, "/analytics/cli"):
		reply(w, http.StatusCreated, `{}`)
	default:
		apiError(w, http.StatusNotFound, "FAKE-0002", "The fake server does not know this path")
	}
}

func (s *Server) test(w http.ResponseWriter, r *http.Request) {
	switch s.mode {
	case Clean:
		var body struct {
			Result map[string]any `json:"result"`
			Meta   map[string]any `json:"meta"`
		}
		if err := json.Unmarshal(findings, &body); err != nil {
			panic(err)
		}
		body.Result["issues"], body.Result["issuesData"] = []any{}, map[string]any{}
		clean, err := json.Marshal(body)
		if err != nil {
			panic(err)
		}
		reply(w, http.StatusOK, string(clean))
	case Forbidden:
		apiError(w, http.StatusForbidden, "SNYK-0005", "The token has no access")
	case RateLimit:
		apiError(w, http.StatusTooManyRequests, "SNYK-0001", "Too many requests")
	case TestLimit:
		apiError(w, http.StatusTooManyRequests, "SNYK-0006", "No tests left")
	case ServerError:
		apiError(w, http.StatusInternalServerError, "SNYK-9999", "The server failed")
	case BrokenJSON:
		reply(w, http.StatusOK, string(findings[:len(findings)/2]))
	case Slow:
		select {
		case <-time.After(s.Delay):
		case <-r.Context().Done():
			return
		case <-s.closed:
			return
		}
		fallthrough
	default:
		reply(w, http.StatusOK, string(findings))
	}
}

func flags(w http.ResponseWriter, body []byte) {
	var asked struct {
		Data struct {
			Attributes struct {
				Flags []string `json:"flags"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &asked); err != nil {
		apiError(w, http.StatusBadRequest, "SNYK-0003", err.Error())
		return
	}
	off := make([]string, 0, len(asked.Data.Attributes.Flags))
	for _, f := range asked.Data.Attributes.Flags {
		off = append(off, fmt.Sprintf(`{"key":%q,"value":false,"reason":"disabled"}`, f))
	}
	reply(w, http.StatusOK, `{"jsonapi":{"version":"1.0"},"data":{"type":"feature_flags","attributes":{"evaluations":[`+strings.Join(off, ",")+`]}}}`)
}

// apiError answers in the error format of the Snyk API.
func apiError(w http.ResponseWriter, status int, code, title string) {
	reply(w, status, fmt.Sprintf(`{"jsonapi":{"version":"1.0"},"errors":[{"status":"%d","code":%q,"title":%q,"detail":%q}]}`,
		status, code, title, title))
}

func reply(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}
