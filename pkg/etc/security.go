package etc

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"strings"

	"github.com/container-registry/harbor-scanner-snyk/pkg/registry"
)

const (
	minAPIKeyLength     = 32
	encryptionKeyLength = 32
	redacted            = "[redacted]"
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

	if err := checkPrintable(source, string(a.APIKey)); err != nil {
		return err
	}
	if len(a.APIKey) < minAPIKeyLength {
		return fmt.Errorf("%s must hold at least %d characters, got %d", source, minAPIKeyLength, len(a.APIKey))
	}
	return nil
}

// checkPrintable refuses characters that do not survive the trip in an HTTP header.
func checkPrintable(source, value string) error {
	if strings.ContainsFunc(value, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return fmt.Errorf("%s must hold only printable ASCII characters without spaces", source)
	}
	return nil
}

// Token reads the token for Snyk from its file. Call it for each scan, so that a new
// token needs no restart. The error has neither the token nor the path.
func (s Snyk) Token() (Secret, error) {
	const source = "SCANNER_SNYK_TOKEN_FILE"
	if s.TokenFile == "" {
		return "", errors.New("no Snyk token: set " + source + " to a file with the token")
	}
	token, err := readKeyFile(source, s.TokenFile)
	if err != nil {
		return "", err
	}
	if token == "" {
		return "", errors.New("the file named by " + source + " is empty")
	}
	return Secret(token), checkPrintable(source, token)
}

// checkAPIURL accepts plain HTTP only on this machine, because the token is sent to
// the URL. The errors do not quote it.
func (s Snyk) checkAPIURL() error {
	if s.APIURL == "" {
		return nil
	}
	parsed, err := url.Parse(s.APIURL)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || strings.ContainsAny(s.APIURL, "?#") {
		return errors.New("SCANNER_SNYK_API_URL must be a URL without credentials and query, for example https://api.eu.snyk.io")
	}
	if ip, err := netip.ParseAddr(parsed.Hostname()); parsed.Scheme == "https" || parsed.Scheme == "http" && err == nil && ip.IsLoopback() {
		return nil
	}
	return errors.New("SCANNER_SNYK_API_URL must start with https://")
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

// StoreEncryption configures the encryption of registry credentials in Redis.
type StoreEncryption struct {
	KeyFile string `env:"SCANNER_STORE_ENCRYPTION_KEY_FILE"`
	// Key holds the 32 decoded bytes after GetConfig.
	Key Secret
}

func (e *StoreEncryption) load() error {
	const source = "SCANNER_STORE_ENCRYPTION_KEY_FILE"
	if e.KeyFile == "" {
		return errors.New("no encryption key: set " + source + " to a file made with: openssl rand -base64 32")
	}
	content, err := readKeyFile(source, e.KeyFile)
	if err != nil {
		return err
	}
	key, err := base64.StdEncoding.DecodeString(content)
	// The decoder skips newlines, so compare with the canonical form.
	if err != nil || len(key) != encryptionKeyLength || base64.StdEncoding.EncodeToString(key) != content {
		return fmt.Errorf("%s must hold the base64 form of exactly %d bytes, make one with: openssl rand -base64 32", source, encryptionKeyLength)
	}
	// The secret package takes such a key for a missing one and seals nothing.
	if [encryptionKeyLength]byte(key) == [encryptionKeyLength]byte{} {
		return fmt.Errorf("%s holds only zero bytes, make a key with: openssl rand -base64 32", source)
	}
	e.Key = Secret(key)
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
