package etc

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testAPIKey              = "api-key-0123456789-0123456789-01"
	testEncryptionKey       = "encryption-key-0123456789-012345"
	testEncryptionKeyBase64 = "ZW5jcnlwdGlvbi1rZXktMDEyMzQ1Njc4OS0wMTIzNDU="
)

func writeFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "key")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func TestGetConfig_InsecureSwitches(t *testing.T) {
	setRequired(t)
	setEnvs(t, envs{
		"SCANNER_API_AUTH_API_KEY_FILE": "", "SCANNER_API_AUTH_INSECURE_DISABLED": "true",
		"SCANNER_REGISTRY_ALLOWED_URLS": "", "SCANNER_REGISTRY_INSECURE_ALLOW_ANY": "true",
	})
	cfg, err := GetConfig()
	require.NoError(t, err)
	assert.Equal(t, APIAuth{InsecureDisabled: true}, cfg.API.Auth)
	assert.Equal(t, Registry{InsecureAllowAny: true}, cfg.Registry)
}

func TestGetConfig_SecurityErrors(t *testing.T) {
	const (
		apiKey        = "SCANNER_API_AUTH_API_KEY"
		apiKeyFile    = "SCANNER_API_AUTH_API_KEY_FILE"
		authDisabled  = "SCANNER_API_AUTH_INSECURE_DISABLED"
		allowedURLs   = "SCANNER_REGISTRY_ALLOWED_URLS"
		allowAny      = "SCANNER_REGISTRY_INSECURE_ALLOW_ANY"
		encryptionKey = "SCANNER_STORE_ENCRYPTION_KEY_FILE"
	)
	file := func(content string) string { return writeFile(t, content) }
	testCases := []struct {
		name     string
		envs     envs
		expected string
	}{
		{"no API key", envs{apiKeyFile: ""}, "set SCANNER_API_AUTH_API_KEY or SCANNER_API_AUTH_API_KEY_FILE"},
		{"API key and file", envs{apiKey: testAPIKey}, "set only one of SCANNER_API_AUTH_API_KEY and SCANNER_API_AUTH_API_KEY_FILE"},
		{"disabled with file", envs{authDisabled: "true"}, "SCANNER_API_AUTH_INSECURE_DISABLED cannot be combined with"},
		{"disabled with API key", envs{authDisabled: "true", apiKeyFile: "", apiKey: testAPIKey}, "SCANNER_API_AUTH_INSECURE_DISABLED cannot be combined with"},
		{"disabled is not a boolean", envs{authDisabled: "maybe"}, "SCANNER_API_AUTH_INSECURE_DISABLED: "},
		{"short API key", envs{apiKeyFile: "", apiKey: testAPIKey[1:]}, "SCANNER_API_AUTH_API_KEY must hold at least 32 characters, got 31"},
		{"short API key in file", envs{apiKeyFile: file(testAPIKey[1:] + "\n")}, "SCANNER_API_AUTH_API_KEY_FILE must hold at least 32 characters, got 31"},
		{"empty API key file", envs{apiKeyFile: file("")}, "SCANNER_API_AUTH_API_KEY_FILE must hold at least 32 characters, got 0"},
		{"API key file with two newlines", envs{apiKeyFile: file(testAPIKey + "\n\n")}, "SCANNER_API_AUTH_API_KEY_FILE must hold only printable ASCII"},
		{"API key file with CRLF", envs{apiKeyFile: file(testAPIKey + "\r\n")}, "SCANNER_API_AUTH_API_KEY_FILE must hold only printable ASCII"},
		{"API key with a space", envs{apiKeyFile: "", apiKey: testAPIKey + " x"}, "SCANNER_API_AUTH_API_KEY must hold only printable ASCII"},
		{"API key given as the path", envs{apiKeyFile: testAPIKey}, "reading the file named by SCANNER_API_AUTH_API_KEY_FILE: no such file"},

		{"no registry", envs{allowedURLs: ""}, "set SCANNER_REGISTRY_ALLOWED_URLS"},
		{"registries and allow any", envs{allowAny: "true"}, "SCANNER_REGISTRY_INSECURE_ALLOW_ANY cannot be combined with SCANNER_REGISTRY_ALLOWED_URLS"},
		{"bad registry", envs{allowedURLs: "https://a,https://user:s3cret@b"}, "SCANNER_REGISTRY_ALLOWED_URLS entry 2: "},
		{"empty registry entry", envs{allowedURLs: "https://a,"}, "SCANNER_REGISTRY_ALLOWED_URLS entry 2: "},

		{"no encryption key", envs{encryptionKey: ""}, "set SCANNER_STORE_ENCRYPTION_KEY_FILE"},
		{"missing encryption key file", envs{encryptionKey: "/does/not/exist"}, "reading the file named by SCANNER_STORE_ENCRYPTION_KEY_FILE: no such file"},
		{"encryption key is not base64", envs{encryptionKey: file(testEncryptionKey)}, "SCANNER_STORE_ENCRYPTION_KEY_FILE must hold the base64 form of exactly 32 bytes"},
		{"encryption key of 31 bytes", envs{encryptionKey: file("ZW5jcnlwdGlvbi1rZXktMDEyMzQ1Njc4OS0wMTIzNA==")}, "exactly 32 bytes"},
		{"encryption key of zero bytes", envs{encryptionKey: file(strings.Repeat("A", 43) + "=")}, "SCANNER_STORE_ENCRYPTION_KEY_FILE holds only zero bytes"},
		{"encryption key with two newlines", envs{encryptionKey: file(testEncryptionKeyBase64 + "\n\n")}, "exactly 32 bytes"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			setRequired(t)
			setEnvs(t, tc.envs)
			_, err := GetConfig()
			require.ErrorContains(t, err, tc.expected)
			for _, secret := range []string{testAPIKey[1:], testEncryptionKey, "s3cret"} {
				assert.NotContains(t, err.Error(), secret)
			}
		})
	}
}

func TestConfig_NeverPrintsSecrets(t *testing.T) {
	setRequired(t)
	t.Setenv("SCANNER_REDIS_URL", "redis://harbor:s3cret@redis:6379")
	cfg, err := GetConfig()
	require.NoError(t, err)

	var out bytes.Buffer
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		fmt.Fprintf(&out, verb+"\n", cfg)
		fmt.Fprintf(&out, verb+"\n", &cfg)
		fmt.Fprintf(&out, verb+"\n", cfg.API.Auth.APIKey)
	}
	for _, handler := range []slog.Handler{slog.NewTextHandler(&out, nil), slog.NewJSONHandler(&out, nil)} {
		slog.New(handler).Info("config", slog.Any("config", cfg), slog.Any("key", cfg.API.Auth.APIKey))
	}
	encoded, err := json.Marshal(cfg)
	require.NoError(t, err)
	out.Write(encoded)
	out.WriteString(cfg.API.Auth.APIKey.String())

	for _, secret := range []string{testAPIKey, testEncryptionKey, testEncryptionKeyBase64, "s3cret"} {
		assert.NotContains(t, out.String(), secret)
		assert.NotContains(t, out.String(), fmt.Sprintf("%x", secret))
	}
	assert.Equal(t, 3, strings.Count(string(encoded), `"[redacted]"`))
}

func TestSnykToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "marker")
	for content, expected := range map[string]string{
		"token\n": "", "\n": "is empty", "two words": "printable ASCII", "token\n\n": "printable ASCII",
	} {
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		token, err := Snyk{TokenFile: path}.Token()
		if expected == "" {
			require.NoError(t, err)
			assert.Equal(t, "token", string(token))
			continue
		}
		require.ErrorContains(t, err, expected)
	}
	_, err := Snyk{TokenFile: path + "-missing"}.Token()
	require.ErrorContains(t, err, "SCANNER_SNYK_TOKEN_FILE")
	assert.NotContains(t, err.Error(), "marker")
	_, err = Snyk{}.Token()
	require.ErrorContains(t, err, "set SCANNER_SNYK_TOKEN_FILE")
}
