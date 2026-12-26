package harbor

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestScanRequest_GetImageRef(t *testing.T) {
	testCases := []struct {
		name, url, expectedImageRef string
		expectedInsecure            bool
	}{
		{"HTTP without port", "http://core.harbor.domain", "core.harbor.domain:80/library/mongo@test:ABC", true},
		{"HTTP with port", "http://harbor-registry:5000", "harbor-registry:5000/library/mongo@test:ABC", true},
		{"HTTPS without port", "https://core.harbor.domain", "core.harbor.domain:443/library/mongo@test:ABC", false},
		{"HTTPS with port", "https://core.harbor.domain:8443", "core.harbor.domain:8443/library/mongo@test:ABC", false},
		{"IPv6 without port", "https://[2001:db8::1]", "[2001:db8::1]:443/library/mongo@test:ABC", false},
		{"IPv6 with port", "http://[2001:DB8:0::1]:5000", "[2001:db8::1]:5000/library/mongo@test:ABC", true},
		{"upper case and trailing slash", "HTTPS://Core.Harbor.Domain/", "core.harbor.domain:443/library/mongo@test:ABC", false},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			request := ScanRequest{
				Registry: Registry{URL: tc.url},
				Artifact: Artifact{Repository: "library/mongo", Digest: "test:ABC"},
			}
			imageRef, insecure, err := request.GetImageRef()
			require.NoError(t, err)
			assert.Equal(t, tc.expectedImageRef, imageRef)
			assert.Equal(t, tc.expectedInsecure, insecure)
		})
	}

	for _, rawURL := range []string{`"http://foo%bar@www.example.com/"`, "https://user:s3cret@core.harbor.domain", "https://core.harbor.domain/v2"} {
		_, _, err := ScanRequest{Registry: Registry{URL: rawURL}}.GetImageRef()
		require.ErrorContains(t, err, "parsing registry URL")
		assert.NotContains(t, err.Error(), "s3cret")
	}
}

func TestSeverity_JSON(t *testing.T) {
	// Ascending order: the report severity is a maximum over these values.
	names := []string{"None", "Unknown", "Negligible", "Low", "Medium", "High", "Critical"}
	severities := []Severity{SevNone, SevUnknown, SevNegligible, SevLow, SevMedium, SevHigh, SevCritical}
	assert.IsIncreasing(t, severities)

	for i, name := range names {
		b, err := json.Marshal(severities[i])
		require.NoError(t, err)
		assert.Equal(t, `"`+name+`"`, string(b))

		var s Severity
		require.NoError(t, json.Unmarshal(b, &s))
		assert.Equal(t, severities[i], s)
	}
}

func TestSeverity_Unrecognized(t *testing.T) {
	for _, s := range []Severity{0, 666} {
		b, err := json.Marshal(s)
		require.NoError(t, err)
		assert.Equal(t, `"Unknown"`, string(b))
	}

	var s Severity
	require.NoError(t, json.Unmarshal([]byte(`"Moderate"`), &s))
	assert.Equal(t, SevUnknown, s)
	assert.Error(t, json.Unmarshal([]byte(`7`), &s))
}

func TestScanReport_JSON(t *testing.T) {
	score := float32(9.8)
	b, err := json.Marshal(ScanReport{
		Severity: SevCritical,
		Vulnerabilities: []VulnerabilityItem{{
			ID: "CVE-2019-1111", Pkg: "openssl", Version: "2.0", FixVersion: "2.1", Severity: SevCritical,
			Links:         []string{"https://example.test/CVE-2019-1111"},
			PreferredCVSS: &CVSSDetails{ScoreV3: &score, VectorV3: "CVSS:3.1/AV:N"},
		}},
	})
	require.NoError(t, err)
	assert.JSONEq(t, `{
		"generated_at": "0001-01-01T00:00:00Z",
		"artifact": {"repository": "", "digest": ""},
		"scanner": {"name": "", "vendor": "", "version": ""},
		"severity": "Critical",
		"vulnerabilities": [{
			"id": "CVE-2019-1111", "package": "openssl", "version": "2.0", "fix_version": "2.1",
			"severity": "Critical", "description": "", "links": ["https://example.test/CVE-2019-1111"],
			"preferred_cvss": {"score_v3": 9.8, "vector_v2": "", "vector_v3": "CVSS:3.1/AV:N"}
		}]
	}`, string(b))

	b, err = json.Marshal(ScanReport{})
	require.NoError(t, err)
	assert.NotContains(t, string(b), "severity")
	assert.NotContains(t, string(b), "vulnerabilities")
}
