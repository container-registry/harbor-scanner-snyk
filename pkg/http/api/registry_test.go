package api

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-snyk/pkg/etc"
)

func TestCheckRegistry(t *testing.T) {
	const notAllowed = "is not in SCANNER_REGISTRY_ALLOWED_URLS"
	// The form that GetConfig returns.
	config := etc.Registry{AllowedURLs: []string{
		"https://harbor.example.com:443", "http://core:80", "https://[2001:db8::1]:8443",
	}}
	testCases := []struct{ name, rawURL, expected string }{
		{"exact", "https://harbor.example.com:443", ""},
		{"default https port", "https://harbor.example.com", ""},
		{"default http port", "http://core", ""},
		{"trailing slash", "http://core:80/", ""},
		{"other case", "HTTPS://Harbor.EXAMPLE.com", ""},
		{"IPv6 literal", "https://[2001:db8::1]:8443", ""},
		{"long form of the IPv6 literal", "https://[2001:0DB8:0:0::1]:8443", ""},

		{"other port", "https://harbor.example.com:8443", notAllowed},
		{"other scheme", "http://harbor.example.com:443", notAllowed},
		{"other IPv6 literal", "https://[2001:db8::2]:8443", notAllowed},
		{"allowed host as prefix", "https://harbor.example.com.evil.net", notAllowed},
		{"allowed host as suffix", "https://evilharbor.example.com", notAllowed},
		{"subdomain", "https://a.harbor.example.com", notAllowed},
		{"parent domain", "https://example.com", notAllowed},
		{"metadata service", "http://169.254.169.254", notAllowed},

		{"allowed host as user", "https://harbor.example.com@evil.net", "must not contain credentials"},
		{"credentials", "https://user:s3cret@harbor.example.com", "must not contain credentials"},
		{"allowed host before a backslash", `https://evil.net\@harbor.example.com`, "malformed"},
		{"path", "https://harbor.example.com/v2", "must not contain a path"},
		{"other protocol", "file:///etc/passwd", "must start with http"},
		{"no scheme", "harbor.example.com", "must start with http"},
		{"empty host", "https://", "invalid host"},
		{"empty", "", "must start with http"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckRegistry(config, tc.rawURL)
			if tc.expected == "" {
				assert.Nil(t, err)
				return
			}
			require.NotNil(t, err)
			assert.Equal(t, http.StatusUnprocessableEntity, err.HTTPCode)
			assert.Contains(t, err.Message, tc.expected)
			assert.NotContains(t, err.Message, "s3cret")
		})
	}
}

func TestCheckRegistry_AllowAny(t *testing.T) {
	config := etc.Registry{InsecureAllowAny: true}
	assert.Nil(t, CheckRegistry(config, "https://other.example.com"))

	err := CheckRegistry(config, "https://user:s3cret@other.example.com")
	require.NotNil(t, err)
	assert.Equal(t, "registry URL must not contain credentials", err.Message)
}

func TestCheckRegistry_EmptyConfigAllowsNothing(t *testing.T) {
	assert.NotNil(t, CheckRegistry(etc.Registry{}, "https://harbor.example.com"))
}
