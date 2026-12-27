// Package etc reads the adapter configuration from environment variables.
package etc

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/caarlos0/env/v11"
)

// maxSnykTimeout bounds SCANNER_SNYK_TIMEOUT beyond any real scan. It also
// keeps the TTL derivation from overflowing.
const maxSnykTimeout = 24 * time.Hour

// BuildInfo describes the adapter binary.
type BuildInfo struct {
	Version string
	Commit  string
	Date    string
}

// Config is the complete adapter configuration.
type Config struct {
	API             API
	Registry        Registry
	Snyk            Snyk
	RedisStore      RedisStore
	StoreEncryption StoreEncryption
	JobQueue        JobQueue
	RedisPool       RedisPool
}

// Snyk configures how the adapter runs the Snyk CLI.
type Snyk struct {
	// Timeout is the limit for one scan.
	Timeout time.Duration `env:"SCANNER_SNYK_TIMEOUT" envDefault:"5m"`
	// MaxImageSize is the limit for an image with unpacked layers, in bytes.
	MaxImageSize int64 `env:"SCANNER_SNYK_MAX_IMAGE_SIZE" envDefault:"10737418240"`
	// CLI is the name of the Snyk CLI in PATH, or its full path.
	CLI string `env:"SCANNER_SNYK_CLI" envDefault:"snyk"`
	// TokenFile has the token for Snyk; see Token.
	TokenFile string `env:"SCANNER_SNYK_TOKEN_FILE"`
	// APIURL is the Snyk API of a region. Without it, the CLI uses its own default.
	APIURL string `env:"SCANNER_SNYK_API_URL"`
}

// API configures the HTTP server.
type API struct {
	Addr           string        `env:"SCANNER_API_SERVER_ADDR" envDefault:":8080"`
	TLSCertificate string        `env:"SCANNER_API_SERVER_TLS_CERTIFICATE"`
	TLSKey         string        `env:"SCANNER_API_SERVER_TLS_KEY"`
	ClientCAs      []string      `env:"SCANNER_API_SERVER_CLIENT_CAS"`
	ReadTimeout    time.Duration `env:"SCANNER_API_SERVER_READ_TIMEOUT" envDefault:"15s"`
	WriteTimeout   time.Duration `env:"SCANNER_API_SERVER_WRITE_TIMEOUT" envDefault:"15s"`
	IdleTimeout    time.Duration `env:"SCANNER_API_SERVER_IDLE_TIMEOUT" envDefault:"60s"`
	MetricsEnabled bool          `env:"SCANNER_API_SERVER_METRICS_ENABLED" envDefault:"true"`
	Auth           APIAuth
}

// IsTLSEnabled reports whether both the certificate and the key are set.
func (c *API) IsTLSEnabled() bool {
	return c.TLSCertificate != "" && c.TLSKey != ""
}

// RedisStore configures where scan jobs and their reports are kept.
type RedisStore struct {
	Namespace string `env:"SCANNER_STORE_REDIS_NAMESPACE" envDefault:"harbor.scanner.snyk:data-store"`
	// ScanJobTTL is derived from the Snyk timeout by default; see deriveScanJobTTL.
	ScanJobTTL time.Duration `env:"SCANNER_STORE_REDIS_SCAN_JOB_TTL"`
}

// JobQueue configures the scan job queue.
type JobQueue struct {
	Namespace         string `env:"SCANNER_JOB_QUEUE_REDIS_NAMESPACE" envDefault:"harbor.scanner.snyk:job-queue"`
	WorkerConcurrency int    `env:"SCANNER_JOB_QUEUE_WORKER_CONCURRENCY" envDefault:"1"`
}

// RedisPool configures the Redis connection pool.
type RedisPool struct {
	URL               Secret        `env:"SCANNER_REDIS_URL" envDefault:"redis://localhost:6379"`
	MaxActive         int           `env:"SCANNER_REDIS_POOL_MAX_ACTIVE" envDefault:"5"`
	MaxIdle           int           `env:"SCANNER_REDIS_POOL_MAX_IDLE" envDefault:"5"`
	IdleTimeout       time.Duration `env:"SCANNER_REDIS_POOL_IDLE_TIMEOUT" envDefault:"5m"`
	ConnectionTimeout time.Duration `env:"SCANNER_REDIS_POOL_CONNECTION_TIMEOUT" envDefault:"1s"`
	ReadTimeout       time.Duration `env:"SCANNER_REDIS_POOL_READ_TIMEOUT" envDefault:"1s"`
	WriteTimeout      time.Duration `env:"SCANNER_REDIS_POOL_WRITE_TIMEOUT" envDefault:"1s"`
}

// LogLevel returns the level named by SCANNER_LOG_LEVEL. An unset or unknown
// value means info.
func LogLevel() slog.Level {
	switch strings.ToLower(os.Getenv("SCANNER_LOG_LEVEL")) {
	case "error":
		return slog.LevelError
	case "warn", "warning":
		return slog.LevelWarn
	case "trace", "debug":
		return slog.LevelDebug
	default:
		return slog.LevelInfo
	}
}

// GetConfig reads and validates the configuration.
func GetConfig() (Config, error) {
	var cfg Config
	if err := env.Parse(&cfg); err != nil {
		return cfg, nameVariables(err)
	}

	if cfg.Snyk.Timeout <= 0 || cfg.Snyk.Timeout > maxSnykTimeout {
		return cfg, fmt.Errorf("SCANNER_SNYK_TIMEOUT must be in (0, %s], got %s", maxSnykTimeout, cfg.Snyk.Timeout)
	}
	if cfg.Snyk.MaxImageSize < 1 {
		return cfg, fmt.Errorf("SCANNER_SNYK_MAX_IMAGE_SIZE must be at least 1, got %d", cfg.Snyk.MaxImageSize)
	}
	if err := cfg.Snyk.checkAPIURL(); err != nil {
		return cfg, err
	}
	if cfg.JobQueue.WorkerConcurrency < 1 {
		return cfg, fmt.Errorf("SCANNER_JOB_QUEUE_WORKER_CONCURRENCY must be at least 1, got %d", cfg.JobQueue.WorkerConcurrency)
	}

	if cfg.RedisStore.ScanJobTTL <= 0 {
		if cfg.RedisStore.ScanJobTTL < 0 {
			slog.Warn("Ignoring negative SCANNER_STORE_REDIS_SCAN_JOB_TTL, deriving from the Snyk timeout",
				slog.Duration("scan_job_ttl", cfg.RedisStore.ScanJobTTL))
		}
		cfg.RedisStore.ScanJobTTL = deriveScanJobTTL(cfg.Snyk.Timeout)
	}

	if err := cfg.API.Auth.load(); err != nil {
		return cfg, err
	}
	if err := cfg.Registry.normalize(); err != nil {
		return cfg, err
	}
	if err := cfg.StoreEncryption.load(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// nameVariables returns an error with the name of each variable that env.Parse
// could not read. The error of env.Parse, the cause, only names struct fields.
func nameVariables(cause error) error {
	params, err := env.GetFieldParams(&Config{})
	if err != nil {
		return cause
	}
	var errs []error
	for _, param := range params {
		only := map[string]string{param.Key: os.Getenv(param.Key)}
		err := env.ParseWithOptions(&Config{}, env.Options{Environment: only})
		if parseErr, ok := errors.AsType[env.ParseError](err); ok {
			errs = append(errs, fmt.Errorf("%s: %w", param.Key, parseErr.Err))
		}
	}
	if len(errs) == 0 {
		return cause
	}
	return errors.Join(errs...)
}

// deriveScanJobTTL keeps a job long enough for Harbor to poll its report.
func deriveScanJobTTL(snykTimeout time.Duration) time.Duration {
	return 2*snykTimeout + 3*time.Second
}
