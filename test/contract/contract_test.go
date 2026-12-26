// Package contract checks the responses of the adapter against the Harbor
// scanner specification 1.2 and the rules that Harbor applies. MIME types and
// field names are literals here, so that a change of a constant is noticed.
package contract

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-snyk/pkg/etc"
	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
	"github.com/container-registry/harbor-scanner-snyk/pkg/http/api"
	v1 "github.com/container-registry/harbor-scanner-snyk/pkg/http/api/v1"
	"github.com/container-registry/harbor-scanner-snyk/pkg/job"
	"github.com/container-registry/harbor-scanner-snyk/pkg/persistence"
)

// The report schemas of the specification. Status is not part of it, but
// Harbor reads it.
type (
	specArtifact struct {
		Repository string `json:"repository"`
		Digest     string `json:"digest"`
		Tag        string `json:"tag"`
		MimeType   string `json:"mime_type"`
	}
	specVulnerability struct {
		ID            string   `json:"id"`
		Package       string   `json:"package"`
		Version       string   `json:"version"`
		FixVersion    string   `json:"fix_version"`
		Severity      string   `json:"severity"`
		Status        string   `json:"status"`
		Description   string   `json:"description"`
		Links         []string `json:"links"`
		PreferredCVSS struct {
			ScoreV2  *float64 `json:"score_v2"`
			ScoreV3  *float64 `json:"score_v3"`
			VectorV2 string   `json:"vector_v2"`
			VectorV3 string   `json:"vector_v3"`
		} `json:"preferred_cvss"`
		CweIDs           []string       `json:"cwe_ids"`
		VendorAttributes map[string]any `json:"vendor_attributes"`
	}
	specVulnerabilityReport struct {
		GeneratedAt     time.Time           `json:"generated_at"`
		Artifact        specArtifact        `json:"artifact"`
		Scanner         Scanner             `json:"scanner"`
		Severity        string              `json:"severity"`
		Vulnerabilities []specVulnerability `json:"vulnerabilities"`
	}
)

var specSeverities = []string{"Unknown", "Negligible", "Low", "Medium", "High", "Critical"}

type stubEnqueuer struct{}

func (stubEnqueuer) Enqueue(context.Context, harbor.ScanRequest) (string, error) { return "job-1", nil }

type stubStore struct {
	persistence.Store
	report harbor.ScanReport
}

func (s stubStore) Get(_ context.Context, key job.ScanJobKey) (*job.ScanJob, error) {
	return &job.ScanJob{Key: key, Status: job.Finished, Report: s.report}, nil
}

const apiKey = "api-key-0123456789-0123456789-01"

// testScanner has the version that stands in until the CLI can be asked.
var testScanner = v1.NewScanner("")

func newHandler(t *testing.T, report harbor.ScanReport) http.Handler {
	t.Helper()
	handler, err := v1.NewHandler(v1.Options{
		Scanner:  testScanner,
		Auth:     etc.APIAuth{APIKey: apiKey},
		Registry: etc.Registry{AllowedURLs: []string{"https://harbor.example.com:443"}},
		Refusals: api.NewRefusalLog(),
		Ready:    func(context.Context) error { return nil },
		Enqueuer: stubEnqueuer{},
		Store:    stubStore{report: report},
	})
	require.NoError(t, err)
	return handler
}

// get sends a request the way Harbor does and decodes the response into
// target. A field that target does not have is an error.
func get(t *testing.T, report harbor.ScanReport, target, accept string, response any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.Header.Set("X-ScannerAdapter-API-Key", apiKey)
	req.Header.Set("Accept", accept)
	recorder := httptest.NewRecorder()
	newHandler(t, report).ServeHTTP(recorder, req)
	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	assert.Equal(t, accept, recorder.Header().Get("Content-Type"))

	decoder := json.NewDecoder(bytes.NewReader(recorder.Body.Bytes()))
	decoder.DisallowUnknownFields()
	require.NoError(t, decoder.Decode(response))
}

func TestMetadata(t *testing.T) {
	var metadata ScannerAdapterMetadata
	get(t, harbor.ScanReport{}, "/api/v1/metadata", "application/vnd.scanner.adapter.metadata+json; version=1.0", &metadata)
	require.NoError(t, metadata.Validate())

	manifests := []string{"application/vnd.oci.image.manifest.v1+json", MimeTypeDockerArtifact}
	assert.Equal(t, []*ScannerCapability{
		{Type: "vulnerability", ConsumesMimeTypes: manifests, ProducesMimeTypes: []string{MimeTypeGenericVulnerabilityReport}},
	}, metadata.Capabilities)
	assert.Equal(t, &Scanner{Name: "Snyk", Vendor: "Snyk", Version: "unknown"}, metadata.Scanner)

	// The copied rules do find a mistake.
	metadata.Capabilities[0].ConsumesMimeTypes = manifests[:1]
	assert.ErrorContains(t, metadata.Validate(), "missing "+MimeTypeDockerArtifact)
}

func TestVulnerabilityReport(t *testing.T) {
	score := float32(9.8)
	report := harbor.ScanReport{
		GeneratedAt: time.Now(),
		Artifact:    harbor.Artifact{Repository: "library/mongo", Digest: "sha256:abc", MimeType: MimeTypeDockerArtifact},
		Scanner:     testScanner,
		Severity:    harbor.SevCritical,
		Vulnerabilities: []harbor.VulnerabilityItem{{
			ID: "CVE-2019-1111", Pkg: "openssl", Version: "2.0", FixVersion: "2.1", Status: "fixed",
			Severity: harbor.SevCritical, Description: "A flaw.", Links: []string{"https://example.test/CVE-2019-1111"},
			PreferredCVSS: &harbor.CVSSDetails{ScoreV3: &score, VectorV3: "CVSS:3.1/AV:N"},
			CweIDs:        []string{"CWE-476"}, VendorAttributes: map[string]any{"type": "deb"},
		}},
	}
	var got specVulnerabilityReport
	get(t, report, "/api/v1/scan/job-1/report", MimeTypeGenericVulnerabilityReport, &got)

	assert.False(t, got.GeneratedAt.IsZero())
	assert.Equal(t, "library/mongo", got.Artifact.Repository)
	assert.Equal(t, "Snyk", got.Scanner.Name)
	assert.Contains(t, specSeverities, got.Severity)
	require.Len(t, got.Vulnerabilities, 1)
	vulnerability := got.Vulnerabilities[0]
	assert.Equal(t, "CVE-2019-1111", vulnerability.ID)
	assert.Equal(t, "openssl", vulnerability.Package)
	assert.Equal(t, "2.1", vulnerability.FixVersion)
	assert.Contains(t, specSeverities, vulnerability.Severity)
	assert.InDelta(t, 9.8, *vulnerability.PreferredCVSS.ScoreV3, 0.001)
	assert.Equal(t, []string{"CWE-476"}, vulnerability.CweIDs)
	for _, link := range vulnerability.Links {
		_, err := url.ParseRequestURI(link)
		assert.NoError(t, err)
	}
}

func TestErrorResponse(t *testing.T) {
	for name, tc := range map[string]struct {
		apiKey string
		status int
	}{
		"refused by the key check": {"", http.StatusUnauthorized},
		"refused by the handler":   {apiKey, http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/scan", strings.NewReader("{"))
			req.Header.Set("X-ScannerAdapter-API-Key", tc.apiKey)
			recorder := httptest.NewRecorder()
			newHandler(t, harbor.ScanReport{}).ServeHTTP(recorder, req)

			assert.Equal(t, tc.status, recorder.Code)
			assert.Equal(t, "application/vnd.scanner.adapter.error+json; version=1.0", recorder.Header().Get("Content-Type"))
			var response struct {
				Error struct {
					Message string `json:"message"`
				} `json:"error"`
			}
			require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &response))
			assert.NotEmpty(t, response.Error.Message)
		})
	}
}
