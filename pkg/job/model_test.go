package job

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
)

func TestScanJobStatus(t *testing.T) {
	// The numbers are part of the stored format.
	for number, name := range []string{"Queued", "Pending", "Finished", "Failed"} {
		assert.Equal(t, name, ScanJobStatus(number).String())
	}
	assert.Equal(t, "Unknown", ScanJobStatus(-1).String())
	assert.Equal(t, "Unknown", (Failed + 1).String())
}

func TestScanJobKey_String(t *testing.T) {
	testCases := []struct {
		name     string
		key      ScanJobKey
		expected string
	}{
		{
			name:     "vulnerability report",
			key:      ScanJobKey{ID: "job:1", MIMEType: harbor.MimeTypeSecurityVulnerabilityReport},
			expected: "job:1:application/vnd.security.vulnerability.report; version=1.1",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, tc.key.String())
			assert.Equal(t, tc.expected, ScanJob{Key: tc.key}.ID())
		})
	}
}

func TestScanJob_JSON(t *testing.T) {
	expected := ScanJob{
		FinishedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Attempts:   2,
		Key:        ScanJobKey{ID: "1", MIMEType: harbor.MimeTypeSecurityVulnerabilityReport},
		Status:     Failed,
		Error:      "scan failed",
		Report:     harbor.ScanReport{Severity: harbor.SevHigh},
	}
	b, err := json.Marshal(expected)
	require.NoError(t, err)

	var actual ScanJob
	require.NoError(t, json.Unmarshal(b, &actual))
	assert.Equal(t, expected, actual)

	b, err = json.Marshal(ScanJob{Key: expected.Key})
	require.NoError(t, err)
	assert.NotContains(t, string(b), "finished_at")
	assert.NotContains(t, string(b), "attempts")
}
