package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNormalizeURL(t *testing.T) {
	for rawURL, expected := range map[string]string{
		"https://harbor.example.com":       "https://harbor.example.com:443",
		"http://harbor.example.com":        "http://harbor.example.com:80",
		"HTTPS://Harbor.Example.COM:8443/": "https://harbor.example.com:8443",
		"http://core:0080":                 "http://core:80",
		"http://10.0.0.1:5000":             "http://10.0.0.1:5000",
		"https://[2001:DB8:0::1]":          "https://[2001:db8::1]:443",
	} {
		t.Run(rawURL, func(t *testing.T) {
			got, err := NormalizeURL(rawURL)
			require.NoError(t, err)
			assert.Equal(t, expected, got)
		})
	}
}

func TestNormalizeURL_Errors(t *testing.T) {
	for rawURL, expected := range map[string]string{
		"":                           "must start with http",
		"harbor.example.com":         "must start with http",
		"ftp://harbor.example.com":   "must start with http",
		"https://user:s3cret@harbor": "must not contain credentials",
		"https://@harbor":            "must not contain credentials",
		"https://s3cret:p%zz@harbor": "malformed",
		"https://harbor/v2":          "must not contain a path",
		"https://harbor//":           "must not contain a path",
		"https://harbor?":            "must not contain a path",
		"https://harbor/#":           "must not contain a path",
		"https:///":                  "invalid host",
		"https:harbor":               "invalid host",
		"https://*.example.com":      "invalid host",
		"https://harbor.":            "invalid host",
		"https://hárbor":             "invalid host",
		"https://har\u212Aor":        "invalid host",
		"https://[fe80::1%25eth0]":   "invalid IPv6",
		"https://harbor:":            "invalid port",
		"https://harbor:0":           "invalid port",
		"https://harbor:65536":       "invalid port",
		" https://harbor":            "malformed",
	} {
		t.Run(rawURL, func(t *testing.T) {
			_, err := NormalizeURL(rawURL)
			require.ErrorContains(t, err, expected)
			assert.NotContains(t, err.Error(), "s3cret")
		})
	}
}

func TestCheck(t *testing.T) {
	allowed := []string{"https://core.harbor.domain:443"}
	tests := map[string]struct {
		rawURL   string
		allowed  []string
		allowAny bool
		expected string
	}{
		"allowed":                    {"https://Core.harbor.domain/", allowed, false, ""},
		"other host":                 {"https://attacker.example.com", allowed, false, "registry https://attacker.example.com:443 is not in SCANNER_REGISTRY_ALLOWED_URLS"},
		"other scheme":               {"http://core.harbor.domain", allowed, false, "is not in SCANNER_REGISTRY_ALLOWED_URLS"},
		"empty list":                 {"https://core.harbor.domain", nil, false, "is not in SCANNER_REGISTRY_ALLOWED_URLS"},
		"any":                        {"https://attacker.example.com", nil, true, ""},
		"any, but not with userinfo": {"https://robot:s3cret@core.harbor.domain", nil, true, "must not contain credentials"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			err := Check(tt.rawURL, tt.allowed, tt.allowAny)
			if tt.expected == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.expected)
			assert.NotContains(t, err.Error(), "s3cret")
		})
	}
}
