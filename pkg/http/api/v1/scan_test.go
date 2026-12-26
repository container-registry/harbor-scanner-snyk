package v1

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
	"github.com/container-registry/harbor-scanner-snyk/pkg/http/api"
)

type stubEnqueuer struct {
	id       string
	err      error
	requests []harbor.ScanRequest
}

func (e *stubEnqueuer) Enqueue(_ context.Context, request harbor.ScanRequest) (string, error) {
	e.requests = append(e.requests, request)
	return e.id, e.err
}

const (
	testDigest = "sha256:6c3c624b58dbbcd3c0dd82b4c53f04194d1247c6eebdaab7c610cf7d66709b3b"
	// The base64 form of robot$scan:s3cret.
	testAuthorization = "Basic cm9ib3Qkc2NhbjpzM2NyZXQ="
	validScanRequest  = `{
		"registry": {"url": "https://harbor.example.com", "authorization": "` + testAuthorization + `", "insecure": false},
		"artifact": {"repository": "library/mongo", "tag": "4", "digest": "` + testDigest + `", "size": 7,
			"mime_type": "application/vnd.oci.image.manifest.v1+json"},
		"enabled_capabilities": [CAPABILITIES]
	}`
)

func scanRequestWith(capabilities string) string {
	return strings.ReplaceAll(validScanRequest, "CAPABILITIES", capabilities)
}

func TestAcceptScanRequest(t *testing.T) {
	vulnerability := harbor.Capability{
		Type:              harbor.CapabilityTypeVulnerability,
		ProducesMIMETypes: []harbor.MIMEType{harbor.MimeTypeSecurityVulnerabilityReport},
	}
	testCases := []struct {
		name, capabilities string
		expected           []harbor.Capability
	}{
		{"no capability", ``, []harbor.Capability{vulnerability}},
		{"vulnerability", `{"type": "vulnerability", "parameters": null,
			"produces_mime_types": ["application/vnd.security.vulnerability.report; version=1.1"]}`, []harbor.Capability{vulnerability}},
		{"no report types", `{"type": "vulnerability"}`, []harbor.Capability{vulnerability}},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			enqueuer := &stubEnqueuer{id: "job-1"}
			options := testOptions()
			options.Enqueuer = enqueuer
			recorder := serve(t, options, authorized(http.MethodPost, "/api/v1/scan", scanRequestWith(tc.capabilities)))

			require.Equal(t, http.StatusAccepted, recorder.Code, recorder.Body.String())
			assert.Equal(t, "application/vnd.scanner.adapter.scan.response+json; version=1.0", recorder.Header().Get(api.HeaderContentType))
			assert.JSONEq(t, `{"id": "job-1"}`, recorder.Body.String())
			assert.Equal(t, []harbor.ScanRequest{{
				Registry:     harbor.Registry{URL: "https://harbor.example.com", Authorization: testAuthorization},
				Artifact:     harbor.Artifact{Repository: "library/mongo", Digest: testDigest, MimeType: "application/vnd.oci.image.manifest.v1+json"},
				Capabilities: tc.expected,
			}}, enqueuer.requests)
		})
	}
}

func TestAcceptScanRequest_Refuses(t *testing.T) {
	valid := scanRequestWith("")
	with := func(old, replacement string) string {
		require.Contains(t, valid, old)
		return strings.Replace(valid, old, replacement, 1)
	}
	testCases := []struct {
		name, body, expected string
		code                 int
		registryRefused      bool
	}{
		{"malformed JSON", `{`, "unmarshaling request body", http.StatusBadRequest, false},
		{"wrong JSON type", `{"artifact": "x"}`, "unmarshaling request body", http.StatusBadRequest, false},
		{"body too large", `{"x": "` + strings.Repeat("a", api.MaxRequestBodySize) + `"}`, "exceeds", http.StatusRequestEntityTooLarge, false},

		{"no registry", `{}`, "registry URL must start with", 422, true},
		{"foreign registry", with("harbor.example.com", "evil.example.net"), "is not in SCANNER_REGISTRY_ALLOWED_URLS", 422, true},
		{"registry with credentials", with("https://", "https://user:s3cret@"), "must not contain credentials", 422, true},

		{"no authorization", with(testAuthorization, ""), "missing registry.authorization", 422, false},
		{"bearer authorization", with("Basic", "Bearer"), "invalid registry.authorization", 422, false},
		{"authorization is not base64", with(testAuthorization, "Basic s3cret"), "invalid registry.authorization", 422, false},
		{"authorization without password", with(testAuthorization, "Basic cm9ib3Q6"), "invalid registry.authorization", 422, false},

		{"no repository", with("library/mongo", ""), "artifact.repository", 422, false},
		{"repository with a tag", with("library/mongo", "library/mongo:4"), "artifact.repository", 422, false},
		{"repository with an option", with("library/mongo", "--config=x"), "artifact.repository", 422, false},
		{"repository with a parent path", with("library/mongo", "library/../mongo"), "artifact.repository", 422, false},
		{"repository too long", with("library/mongo", strings.Repeat("a", 256)), "artifact.repository", 422, false},
		{"no digest", with(testDigest, ""), "artifact.digest", 422, false},
		{"digest of another algorithm", with("sha256:", "sha512:"), "artifact.digest", 422, false},
		{"short digest", with(testDigest, testDigest[:70]), "artifact.digest", 422, false},
		{"digest with a newline", with(testDigest, testDigest+`\n`), "artifact.digest", 422, false},
		{"no artifact type", with("application/vnd.oci.image.manifest.v1+json", ""), "artifact.mime_type", 422, false},
		{"image index", with("image.manifest", "image.index"), "artifact.mime_type", 422, false},

		{"no capability type", scanRequestWith(`{}`), "enabled_capabilities.type", 422, false},
		{"unknown capability", scanRequestWith(`{"type": "license"}`), "enabled_capabilities.type", 422, false},
		{"repeated capability", scanRequestWith(`{"type": "vulnerability"}, {"type": "vulnerability"}`), "repeated", 422, false},
		{"unknown report type", scanRequestWith(`{"type": "vulnerability", "produces_mime_types": ["text/html"]}`), "produces_mime_types", 422, false},
		{"empty report type", scanRequestWith(`{"type": "vulnerability", "produces_mime_types": [""]}`), "produces_mime_types", 422, false},
		{"report type of another capability", scanRequestWith(`{"type": "vulnerability",
			"produces_mime_types": ["application/vnd.security.sbom.report+json; version=1.0"]}`), "produces_mime_types", 422, false},
		{"SBOM", scanRequestWith(`{"type": "sbom", "parameters": {"sbom_media_types": ["application/spdx+json"]},
			"produces_mime_types": ["application/vnd.security.sbom.report+json; version=1.0"]}`), "enabled_capabilities.type", 422, false},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLogs(t)
			enqueuer := &stubEnqueuer{}
			options := testOptions()
			options.Enqueuer = enqueuer
			recorder := serve(t, options, authorized(http.MethodPost, "/api/v1/scan", tc.body))

			assert.Equal(t, tc.code, recorder.Code)
			assert.Equal(t, harbor.MimeTypeError.String(), recorder.Header().Get(api.HeaderContentType))
			assert.Contains(t, recorder.Body.String(), tc.expected)
			assert.Empty(t, enqueuer.requests)
			assert.Equal(t, tc.registryRefused, options.Refusals.Totals()[api.RefusalRegistry] == 1)
			assert.Equal(t, tc.registryRefused, strings.Contains(logs.String(),
				`method=POST route="POST /api/v1/scan" reason="registry not allowed"`))
			assertNoSecrets(t, logs.String()+recorder.Body.String())
		})
	}
}

func TestAcceptScanRequest_EnqueueFailure(t *testing.T) {
	logs := captureLogs(t)
	options := testOptions()
	options.Enqueuer = &stubEnqueuer{err: errors.New("dial tcp 10.0.0.5:6379")}
	recorder := serve(t, options, authorized(http.MethodPost, "/api/v1/scan", scanRequestWith("")))
	assert.Equal(t, http.StatusInternalServerError, recorder.Code)
	assert.JSONEq(t, `{"error": {"message": "cannot enqueue the scan job"}}`, recorder.Body.String())
	assert.Contains(t, logs.String(), "10.0.0.5")
	assertNoSecrets(t, logs.String())
}

func TestAcceptScanRequest_Stopping(t *testing.T) {
	options := testOptions()
	options.Enqueuer = &stubEnqueuer{err: ErrStopping}
	recorder := serve(t, options, authorized(http.MethodPost, "/api/v1/scan", scanRequestWith("")))
	assert.Equal(t, http.StatusServiceUnavailable, recorder.Code)
	assert.Equal(t, harbor.MimeTypeError.String(), recorder.Header().Get(api.HeaderContentType))
	assert.JSONEq(t, `{"error": {"message": "the adapter is stopping, start the scan again later"}}`, recorder.Body.String())
}

// captureLogs sends the default logger to the returned buffer. The handler logs
// only in the goroutine of the test.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &logs
}

func assertNoSecrets(t *testing.T, text string) {
	t.Helper()
	for _, secret := range []string{testAPIKey, strings.TrimPrefix(testAuthorization, "Basic "), "robot$scan", "s3cret"} {
		assert.NotContains(t, text, secret)
	}
}
