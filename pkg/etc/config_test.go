package etc

import (
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type envs map[string]string

func setEnvs(t *testing.T, vars envs) {
	t.Helper()
	for k, v := range vars {
		t.Setenv(k, v)
	}
}

// setRequired sets the variables that have no default, and returns the key files.
func setRequired(t *testing.T) (apiKeyFile, encryptionKeyFile string) {
	t.Helper()
	apiKeyFile = writeFile(t, testAPIKey+"\n")
	encryptionKeyFile = writeFile(t, testEncryptionKeyBase64+"\n")
	setEnvs(t, envs{
		"SCANNER_API_AUTH_API_KEY_FILE":     apiKeyFile,
		"SCANNER_REGISTRY_ALLOWED_URLS":     "https://harbor.example.com",
		"SCANNER_STORE_ENCRYPTION_KEY_FILE": encryptionKeyFile,
	})
	return apiKeyFile, encryptionKeyFile
}

func defaultConfig(apiKeyFile, encryptionKeyFile string) Config {
	return Config{
		API: API{
			Addr:           ":8080",
			ReadTimeout:    15 * time.Second,
			WriteTimeout:   15 * time.Second,
			IdleTimeout:    time.Minute,
			MetricsEnabled: true,
			Auth:           APIAuth{APIKey: testAPIKey, APIKeyFile: apiKeyFile},
		},
		Registry: Registry{AllowedURLs: []string{"https://harbor.example.com:443"}},
		Snyk:     Snyk{Timeout: 5 * time.Minute, MaxImageSize: 10 << 30, CLI: "snyk"},
		RedisStore: RedisStore{
			Namespace:  "harbor.scanner.snyk:data-store",
			ScanJobTTL: 10*time.Minute + 3*time.Second,
		},
		StoreEncryption: StoreEncryption{KeyFile: encryptionKeyFile, Key: testEncryptionKey},
		JobQueue: JobQueue{
			Namespace:         "harbor.scanner.snyk:job-queue",
			WorkerConcurrency: 1,
		},
		RedisPool: RedisPool{
			URL:               "redis://localhost:6379",
			MaxActive:         5,
			MaxIdle:           5,
			IdleTimeout:       5 * time.Minute,
			ConnectionTimeout: time.Second,
			ReadTimeout:       time.Second,
			WriteTimeout:      time.Second,
		},
	}
}

func TestLogLevel(t *testing.T) {
	for value, expected := range map[string]slog.Level{
		"":        slog.LevelInfo,
		"unknown": slog.LevelInfo,
		"info":    slog.LevelInfo,
		"error":   slog.LevelError,
		"warn":    slog.LevelWarn,
		"warning": slog.LevelWarn,
		"DEBUG":   slog.LevelDebug,
		"trace":   slog.LevelDebug,
	} {
		t.Run("level "+value, func(t *testing.T) {
			t.Setenv("SCANNER_LOG_LEVEL", value)
			assert.Equal(t, expected, LogLevel())
		})
	}
}

func TestGetConfig_Defaults(t *testing.T) {
	apiKeyFile, encryptionKeyFile := setRequired(t)
	cfg, err := GetConfig()
	require.NoError(t, err)
	assert.Equal(t, defaultConfig(apiKeyFile, encryptionKeyFile), cfg)
	assert.False(t, cfg.API.IsTLSEnabled())
}

func TestGetConfig_OverridesEveryOption(t *testing.T) {
	_, encryptionKeyFile := setRequired(t)
	setEnvs(t, envs{
		"SCANNER_API_SERVER_ADDR":            ":4200",
		"SCANNER_API_SERVER_TLS_CERTIFICATE": "/certs/tls.crt",
		"SCANNER_API_SERVER_TLS_KEY":         "/certs/tls.key",
		"SCANNER_API_SERVER_CLIENT_CAS":      "/certs/ca1.crt,/certs/ca2.crt",
		"SCANNER_API_SERVER_READ_TIMEOUT":    "1h",
		"SCANNER_API_SERVER_WRITE_TIMEOUT":   "2m",
		"SCANNER_API_SERVER_IDLE_TIMEOUT":    "3m10s",
		"SCANNER_API_SERVER_METRICS_ENABLED": "false",

		"SCANNER_API_AUTH_API_KEY":      testAPIKey,
		"SCANNER_API_AUTH_API_KEY_FILE": "",
		"SCANNER_REGISTRY_ALLOWED_URLS": "http://core:8080,https://harbor.example.com",

		"SCANNER_SNYK_TIMEOUT":        "15m30s",
		"SCANNER_SNYK_MAX_IMAGE_SIZE": "5368709120",
		"SCANNER_SNYK_CLI":            "/opt/snyk",
		"SCANNER_SNYK_TOKEN_FILE":     "/run/snyk-token",
		"SCANNER_SNYK_API_URL":        "https://api.eu.snyk.io",

		"SCANNER_STORE_REDIS_NAMESPACE":        "store.ns",
		"SCANNER_STORE_REDIS_SCAN_JOB_TTL":     "2h45m15s",
		"SCANNER_JOB_QUEUE_REDIS_NAMESPACE":    "job-queue.ns",
		"SCANNER_JOB_QUEUE_WORKER_CONCURRENCY": "4",

		"SCANNER_REDIS_URL":                     "redis://harbor-redis:6379",
		"SCANNER_REDIS_POOL_MAX_ACTIVE":         "3",
		"SCANNER_REDIS_POOL_MAX_IDLE":           "7",
		"SCANNER_REDIS_POOL_IDLE_TIMEOUT":       "3m",
		"SCANNER_REDIS_POOL_CONNECTION_TIMEOUT": "2s",
		"SCANNER_REDIS_POOL_READ_TIMEOUT":       "4s",
		"SCANNER_REDIS_POOL_WRITE_TIMEOUT":      "5s",
	})

	cfg, err := GetConfig()
	require.NoError(t, err)
	assert.True(t, cfg.API.IsTLSEnabled())
	assert.Equal(t, Config{
		API: API{
			Addr:           ":4200",
			TLSCertificate: "/certs/tls.crt",
			TLSKey:         "/certs/tls.key",
			ClientCAs:      []string{"/certs/ca1.crt", "/certs/ca2.crt"},
			ReadTimeout:    time.Hour,
			WriteTimeout:   2 * time.Minute,
			IdleTimeout:    3*time.Minute + 10*time.Second,
			Auth:           APIAuth{APIKey: testAPIKey},
		},
		Registry: Registry{AllowedURLs: []string{"http://core:8080", "https://harbor.example.com:443"}},
		Snyk: Snyk{
			Timeout: 15*time.Minute + 30*time.Second, MaxImageSize: 5 << 30,
			CLI: "/opt/snyk", TokenFile: "/run/snyk-token", APIURL: "https://api.eu.snyk.io",
		},
		RedisStore:      RedisStore{Namespace: "store.ns", ScanJobTTL: 2*time.Hour + 45*time.Minute + 15*time.Second},
		StoreEncryption: StoreEncryption{KeyFile: encryptionKeyFile, Key: testEncryptionKey},
		JobQueue:        JobQueue{Namespace: "job-queue.ns", WorkerConcurrency: 4},
		RedisPool: RedisPool{
			URL:               "redis://harbor-redis:6379",
			MaxActive:         3,
			MaxIdle:           7,
			IdleTimeout:       3 * time.Minute,
			ConnectionTimeout: 2 * time.Second,
			ReadTimeout:       4 * time.Second,
			WriteTimeout:      5 * time.Second,
		},
	}, cfg)
}

func TestGetConfig_DerivedValues(t *testing.T) {
	testCases := []struct {
		name        string
		envs        envs
		expectedTTL time.Duration
	}{
		{"TTL follows the timeout", envs{"SCANNER_SNYK_TIMEOUT": "10m"}, 1203 * time.Second},
		{"explicit TTL wins", envs{"SCANNER_SNYK_TIMEOUT": "10m", "SCANNER_STORE_REDIS_SCAN_JOB_TTL": "1h"}, time.Hour},
		{"zero TTL is derived", envs{"SCANNER_STORE_REDIS_SCAN_JOB_TTL": "0"}, 603 * time.Second},
		{"negative TTL is derived", envs{"SCANNER_STORE_REDIS_SCAN_JOB_TTL": "-5m"}, 603 * time.Second},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			setRequired(t)
			setEnvs(t, tc.envs)
			cfg, err := GetConfig()
			require.NoError(t, err)
			assert.Equal(t, tc.expectedTTL, cfg.RedisStore.ScanJobTTL)
		})
	}
}

func TestGetConfig_Errors(t *testing.T) {
	testCases := []struct{ name, key, value, expected string }{
		{"zero timeout", "SCANNER_SNYK_TIMEOUT", "0", "SCANNER_SNYK_TIMEOUT must be in (0, 24h0m0s], got 0s"},
		{"negative timeout", "SCANNER_SNYK_TIMEOUT", "-2s", "SCANNER_SNYK_TIMEOUT must be in (0, 24h0m0s], got -2s"},
		{"timeout over the limit", "SCANNER_SNYK_TIMEOUT", "25h", "SCANNER_SNYK_TIMEOUT must be in (0, 24h0m0s], got 25h0m0s"},
		{"timeout without unit", "SCANNER_SNYK_TIMEOUT", "300", `SCANNER_SNYK_TIMEOUT: unable to parse duration: time: missing unit in duration "300"`},
		{"zero image size", "SCANNER_SNYK_MAX_IMAGE_SIZE", "0", "SCANNER_SNYK_MAX_IMAGE_SIZE must be at least 1, got 0"},
		{"API without TLS", "SCANNER_SNYK_API_URL", "http://api.example.com", "SCANNER_SNYK_API_URL must start with https://"},
		{"API without scheme", "SCANNER_SNYK_API_URL", "api.example.com", "SCANNER_SNYK_API_URL must be a URL"},
		{"API without host", "SCANNER_SNYK_API_URL", "https://:443", "SCANNER_SNYK_API_URL must be a URL"},
		{"API with credentials", "SCANNER_SNYK_API_URL", "https://a:b@api.example.com", "SCANNER_SNYK_API_URL must be a URL"},
		{"zero concurrency", "SCANNER_JOB_QUEUE_WORKER_CONCURRENCY", "0", "SCANNER_JOB_QUEUE_WORKER_CONCURRENCY must be at least 1, got 0"},
		{"negative concurrency", "SCANNER_JOB_QUEUE_WORKER_CONCURRENCY", "-1", "SCANNER_JOB_QUEUE_WORKER_CONCURRENCY must be at least 1, got -1"},
		{"concurrency is not a number", "SCANNER_JOB_QUEUE_WORKER_CONCURRENCY", "many", "SCANNER_JOB_QUEUE_WORKER_CONCURRENCY: "},
		{"metrics is not a boolean", "SCANNER_API_SERVER_METRICS_ENABLED", "maybe", "SCANNER_API_SERVER_METRICS_ENABLED: "},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			setRequired(t)
			t.Setenv(tc.key, tc.value)
			_, err := GetConfig()
			require.ErrorContains(t, err, tc.expected)
		})
	}
}

func TestGetConfig_NamesEveryUnreadableVariable(t *testing.T) {
	setRequired(t)
	setEnvs(t, envs{"SCANNER_REDIS_POOL_IDLE_TIMEOUT": "5", "SCANNER_API_SERVER_IDLE_TIMEOUT": "soon"})
	_, err := GetConfig()
	require.EqualError(t, err, `SCANNER_API_SERVER_IDLE_TIMEOUT: unable to parse duration: time: invalid duration "soon"
SCANNER_REDIS_POOL_IDLE_TIMEOUT: unable to parse duration: time: missing unit in duration "5"`)
}
