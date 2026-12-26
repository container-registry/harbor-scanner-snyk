package v1

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
	"github.com/container-registry/harbor-scanner-snyk/pkg/http/api"
	"github.com/container-registry/harbor-scanner-snyk/pkg/job"
	"github.com/container-registry/harbor-scanner-snyk/pkg/persistence"
)

// stubStore has only Get. The handler must not call anything else.
type stubStore struct {
	persistence.Store
	jobs []job.ScanJob
	err  error
}

func (s *stubStore) Get(_ context.Context, key job.ScanJobKey) (*job.ScanJob, error) {
	if s.err != nil {
		return nil, s.err
	}
	for _, scanJob := range s.jobs {
		if scanJob.Key.String() == key.String() {
			return &scanJob, nil
		}
	}
	return nil, nil
}

const (
	vulnerabilityReport = "application/vnd.security.vulnerability.report; version=1.1"
	sbomReport          = "application/vnd.security.sbom.report+json; version=1.0"
	reportPath          = "/api/v1/scan/job-1/report"
)

func getReport(t *testing.T, store *stubStore, target, accept string) *httptest.ResponseRecorder {
	t.Helper()
	options := testOptions()
	options.Store = store
	req := authorized(http.MethodGet, target, "")
	if accept != "" {
		req.Header.Set(api.HeaderAccept, accept)
	}
	return serve(t, options, req)
}

func vulnerabilityJob(status job.ScanJobStatus) job.ScanJob {
	return job.ScanJob{
		Key:    job.ScanJobKey{ID: "job-1", MIMEType: harbor.MimeTypeSecurityVulnerabilityReport},
		Status: status,
	}
}

func TestGetScanReport_SelectsTheJob(t *testing.T) {
	generatedAt := time.Date(2026, 12, 26, 6, 0, 0, 0, time.UTC)
	vulnerability := vulnerabilityJob(job.Finished)
	vulnerability.Report = harbor.ScanReport{GeneratedAt: generatedAt, Severity: harbor.SevNone}
	store := &stubStore{jobs: []job.ScanJob{vulnerability}}
	for _, tc := range []struct{ name, accept string }{
		{"vulnerability", vulnerabilityReport},
		{"no Accept header", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorder := getReport(t, store, reportPath, tc.accept)
			require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
			assert.Equal(t, vulnerabilityReport, recorder.Header().Get(api.HeaderContentType))
			var report harbor.ScanReport
			require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &report))
			assert.Equal(t, generatedAt, report.GeneratedAt)
		})
	}
}

func TestGetScanReport_NotReady(t *testing.T) {
	for _, status := range []job.ScanJobStatus{job.Queued, job.Pending} {
		t.Run(status.String(), func(t *testing.T) {
			recorder := getReport(t, &stubStore{jobs: []job.ScanJob{vulnerabilityJob(status)}}, reportPath, vulnerabilityReport)
			assert.Equal(t, http.StatusFound, recorder.Code)
			assert.Equal(t, reportPath, recorder.Header().Get("Location"))
			assert.Equal(t, "5", recorder.Header().Get("Refresh-After"))
			assert.Empty(t, recorder.Body.String())
		})
	}
}

// A job without a complete report must never look like an artifact without
// vulnerabilities.
func TestGetScanReport_Errors(t *testing.T) {
	failed := vulnerabilityJob(job.Failed)
	failed.Error = "the distribution of the image is not supported"
	failed.Report.GeneratedAt = time.Now()
	store := func(jobs ...job.ScanJob) *stubStore { return &stubStore{jobs: jobs} }

	for _, tc := range []struct {
		name           string
		store          *stubStore
		target, accept string
		code           int
		expected       string
	}{
		{"failed", store(failed), reportPath, vulnerabilityReport, 500, "the distribution of the image is not supported"},
		{"finished without report", store(vulnerabilityJob(job.Finished)), reportPath, vulnerabilityReport, 500, "report of the finished scan job is missing"},
		{"unknown status", store(vulnerabilityJob(9)), reportPath, vulnerabilityReport, 500, "unexpected status"},
		{"store error", &stubStore{err: errors.New("dial tcp 10.0.0.5:6379")}, reportPath, vulnerabilityReport, 500, "cannot read the scan job"},
		{"unknown ID", store(failed), "/api/v1/scan/other/report", vulnerabilityReport, 404, "cannot find scan job"},
		{"unsupported report type", store(failed), reportPath, "text/html", 501, "unsupported mime type"},
		{"SBOM report", store(failed), reportPath, sbomReport, 501, "unsupported mime type"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			captureLogs(t)
			recorder := getReport(t, tc.store, tc.target, tc.accept)
			assert.Equal(t, tc.code, recorder.Code)
			assert.Equal(t, harbor.MimeTypeError.String(), recorder.Header().Get(api.HeaderContentType))
			assert.Contains(t, recorder.Body.String(), tc.expected)
			assert.NotContains(t, recorder.Body.String(), "10.0.0.5")
			assert.NotContains(t, recorder.Body.String(), "vulnerabilities\"")
		})
	}
}
