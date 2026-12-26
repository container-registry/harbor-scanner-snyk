package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/container-registry/harbor-scanner-snyk/pkg/etc"
	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
)

// HeaderAPIKey is the header in which Harbor sends the API key of a scanner.
const HeaderAPIKey = "X-ScannerAdapter-API-Key"

const insecureWarningInterval = time.Hour

// RequireAPIKey wraps next so that it only sees requests with the API key of
// config. Every other request gets a 401 and is recorded in refusals. When
// authentication is disabled in config, it returns next.
func RequireAPIKey(config etc.APIAuth, refusals *RefusalLog, next http.Handler) (http.Handler, error) {
	// An empty key would match a request without a key.
	if (config.APIKey == "") != config.InsecureDisabled {
		return nil, errors.New("API authentication needs either an API key or SCANNER_API_AUTH_INSECURE_DISABLED")
	}
	if config.InsecureDisabled {
		return next, nil
	}

	// Digests have equal lengths, so the comparison does not leak the length
	// of the key.
	expected := sha256.Sum256([]byte(config.APIKey))
	return http.HandlerFunc(func(res http.ResponseWriter, req *http.Request) {
		if keys := req.Header.Values(HeaderAPIKey); len(keys) == 1 {
			presented := sha256.Sum256([]byte(keys[0]))
			if subtle.ConstantTimeCompare(presented[:], expected[:]) == 1 {
				next.ServeHTTP(res, req)
				return
			}
		}
		refusals.Record(req, RefusalAPIKey)
		new(BaseHandler).WriteJSONError(res, harbor.Error{
			HTTPCode: http.StatusUnauthorized,
			Message:  "missing or invalid " + HeaderAPIKey + " header",
		})
	}), nil
}

// WarnInsecureSettings logs a warning for each insecure setting of config, at
// once and then every hour until ctx is done. Without such a setting it returns
// at once.
func WarnInsecureSettings(ctx context.Context, config etc.Config) {
	var warnings []string
	if config.API.Auth.InsecureDisabled {
		warnings = append(warnings, "API authentication is disabled by SCANNER_API_AUTH_INSECURE_DISABLED: anyone who can reach this port can start scans and read reports")
	}
	if config.Registry.InsecureAllowAny {
		warnings = append(warnings, "Any registry is allowed by SCANNER_REGISTRY_INSECURE_ALLOW_ANY: a scan request can make the adapter connect to any host")
	}
	if len(warnings) == 0 {
		return
	}

	ticker := time.NewTicker(insecureWarningInterval)
	defer ticker.Stop()
	for {
		for _, warning := range warnings {
			slog.Warn(warning)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
