package queue

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
	"github.com/container-registry/harbor-scanner-snyk/pkg/job"
	"github.com/container-registry/harbor-scanner-snyk/pkg/secret"
)

const (
	credential    = "cm9ib3Q6czNjcmV0"
	authorization = "Basic " + credential
)

var testKey = [32]byte{1, 2, 3}

func testRequest() harbor.ScanRequest {
	return harbor.ScanRequest{
		Registry: harbor.Registry{URL: "https://core.harbor.domain", Authorization: authorization},
		Artifact: harbor.Artifact{Repository: "library/mongo", Digest: "sha256:917f5b7f"},
		Capabilities: []harbor.Capability{{
			Type:              harbor.CapabilityTypeVulnerability,
			ProducesMIMETypes: []harbor.MIMEType{harbor.MimeTypeSecurityVulnerabilityReport},
		}},
	}
}

func TestDelivery(t *testing.T) {
	key := job.ScanJobKey{ID: "b3c1f0a2", MIMEType: harbor.MimeTypeSecurityVulnerabilityReport}
	request := testRequest()
	payload, err := encodeDelivery(testKey, key, request)
	require.NoError(t, err)
	assert.Equal(t, testRequest(), request, "the request of the caller is unchanged")
	assert.NotContains(t, string(payload), credential)

	d, err := decodeDelivery(string(payload))
	require.NoError(t, err)
	assert.Equal(t, key, d.Key)
	assert.NotContains(t, string(d.SealedAuthorization), credential)
	opened, err := d.openRequest(testKey)
	require.NoError(t, err)
	assert.Equal(t, request, opened)
	_, err = d.openRequest([32]byte{9})
	assert.Equal(t, secret.ErrOpen, err)

	for from, to := range map[string]string{
		"b3c1f0a2":                   "b3c1f0a3",
		"https://core.harbor.domain": "https://attacker.example.com",
		"https://":                   "http://",
		"core.harbor.domain":         "core.harbor.domain/path",
		"library/mongo":              "library/redis",
		"sha256:917f5b7f":            "sha256:917f5b7e",
	} {
		changed := strings.Replace(string(payload), from, to, 1)
		require.NotEqual(t, string(payload), changed)
		d, err := decodeDelivery(changed)
		require.NoError(t, err)
		opened, err := d.openRequest(testKey)
		assert.Equal(t, secret.ErrOpen, err, to)
		assert.Empty(t, opened)
	}
}

func TestEncodeDelivery_RejectsAnInvalidRegistry(t *testing.T) {
	request := testRequest()
	request.Registry.URL = "https://robot:s3cret@core.harbor.domain"
	_, err := encodeDelivery(testKey, job.ScanJobKey{ID: "1"}, request)
	require.ErrorContains(t, err, "must not contain credentials")
	assert.NotContains(t, err.Error(), "s3cret")
}

func TestAdditionalData_IsUnambiguous(t *testing.T) {
	request := testRequest()
	first, err := additionalData("1", request)
	require.NoError(t, err)
	request.Artifact = harbor.Artifact{Repository: "library/mongosha256:", Digest: "917f5b7f"}
	second, err := additionalData("1", request)
	require.NoError(t, err)
	assert.NotEqual(t, first, second)
}

func TestDecodeDelivery_RejectsBrokenPayloads(t *testing.T) {
	for _, payload := range []string{"", "{", "null", "{}", `{"key":{"id":"123"}}`, `{"request":"` + credential + `"}`} {
		_, err := decodeDelivery(payload)
		assert.Equal(t, errUndecodable, err, payload)
	}
}
