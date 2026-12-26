package etc

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"strings"

	"github.com/container-registry/harbor-scanner-snyk/pkg/registry"
)

const (
	minAPIKeyLength = 32
	redacted        = "[redacted]"
)

// Secret is a string that prints, logs and encodes as "[redacted]". Convert it
// to a string to get the value.
type Secret string

func (Secret) String() string               { return redacted }
func (Secret) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (Secret) MarshalJSON() ([]byte, error) { return json.Marshal(redacted) }

// Format covers the verbs that do not use String, such as %#v and %d.
func (Secret) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, redacted) }

// APIAuth configures how callers of the API authenticate.
type APIAuth struct {
	// APIKey holds the key after GetConfig, also when it comes from APIKeyFile.
	APIKey           Secret `env:"SCANNER_API_AUTH_API_KEY"`
	APIKeyFile       string `env:"SCANNER_API_AUTH_API_KEY_FILE"`
	InsecureDisabled bool   `env:"SCANNER_API_AUTH_INSECURE_DISABLED" envDefault:"false"`
}

func (a *APIAuth) load() error {
	if a.InsecureDisabled {
		if a.APIKey != "" || a.APIKeyFile != "" {
			return errors.New("SCANNER_API_AUTH_INSECURE_DISABLED cannot be combined with SCANNER_API_AUTH_API_KEY or SCANNER_API_AUTH_API_KEY_FILE: unset one of them")
		}
		return nil
	}

	source := "SCANNER_API_AUTH_API_KEY"
	switch {
	case a.APIKey == "" && a.APIKeyFile == "":
		return errors.New("no API key: set SCANNER_API_AUTH_API_KEY or SCANNER_API_AUTH_API_KEY_FILE to a key of at least 32 characters")
	case a.APIKey != "" && a.APIKeyFile != "":
		return errors.New("set only one of SCANNER_API_AUTH_API_KEY and SCANNER_API_AUTH_API_KEY_FILE")
	case a.APIKeyFile != "":
		source = "SCANNER_API_AUTH_API_KEY_FILE"
		content, err := readKeyFile(source, a.APIKeyFile)
		if err != nil {
			return err
		}
		a.APIKey = Secret(content)
	}

	// Other characters do not survive the trip in an HTTP header.
	if strings.ContainsFunc(string(a.APIKey), func(r rune) bool { return r <= ' ' || r > '~' }) {
		return fmt.Errorf("%s must hold only printable ASCII characters without spaces", source)
	}
	if len(a.APIKey) < minAPIKeyLength {
		return fmt.Errorf("%s must hold at least %d characters, got %d", source, minAPIKeyLength, len(a.APIKey))
	}
	return nil
}

// Registry configures which registries a scan request may name.
type Registry struct {
	// AllowedURLs is in the form of registry.NormalizeURL after GetConfig.
	AllowedURLs      []string `env:"SCANNER_REGISTRY_ALLOWED_URLS"`
	InsecureAllowAny bool     `env:"SCANNER_REGISTRY_INSECURE_ALLOW_ANY" envDefault:"false"`
}

func (r *Registry) normalize() error {
	if r.InsecureAllowAny {
		if len(r.AllowedURLs) > 0 {
			return errors.New("SCANNER_REGISTRY_INSECURE_ALLOW_ANY cannot be combined with SCANNER_REGISTRY_ALLOWED_URLS: unset one of them")
		}
		return nil
	}
	if len(r.AllowedURLs) == 0 {
		return errors.New("no allowed registry: set SCANNER_REGISTRY_ALLOWED_URLS to the URLs of Harbor, for example https://harbor.example.com")
	}
	for i, rawURL := range r.AllowedURLs {
		normalized, err := registry.NormalizeURL(rawURL)
		if err != nil {
			return fmt.Errorf("SCANNER_REGISTRY_ALLOWED_URLS entry %d: %w", i+1, err)
		}
		r.AllowedURLs[i] = normalized
	}
	return nil
}

// readKeyFile returns the content of path without one trailing newline. The
// error leaves out the path, because it may be a key that was set by mistake.
func readKeyFile(source, path string) (string, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		if pathErr, ok := errors.AsType[*fs.PathError](err); ok {
			err = pathErr.Err
		}
		return "", fmt.Errorf("reading the file named by %s: %w", source, err)
	}
	return strings.TrimSuffix(string(content), "\n"), nil
}
