// Package registry checks the registry URLs that the adapter may contact.
package registry

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// hostPattern allows ASCII only, so that no look-alike letter gets through.
var hostPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)

// NormalizeURL returns rawURL as scheme://host:port with a lower-case host and
// an explicit port. A single trailing slash is dropped. Anything else than
// scheme, host and port is an error. The errors do not quote rawURL, because it
// may hold credentials.
func NormalizeURL(rawURL string) (string, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "", errors.New("registry URL is malformed, want scheme://host[:port]")
	}

	port := parsed.Port()
	switch parsed.Scheme {
	case "http":
		if port == "" {
			port = "80"
		}
	case "https":
		if port == "" {
			port = "443"
		}
	default:
		return "", errors.New("registry URL must start with http:// or https://")
	}

	if parsed.User != nil {
		return "", errors.New("registry URL must not contain credentials")
	}
	// The parser drops an empty query or fragment, so look at the input.
	if strings.TrimSuffix(parsed.Path, "/") != "" || strings.ContainsAny(rawURL, "?#") {
		return "", errors.New("registry URL must not contain a path, query or fragment")
	}

	host, err := normalizeHost(parsed)
	if err != nil {
		return "", err
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 || strings.HasSuffix(parsed.Host, ":") {
		return "", errors.New("registry URL has an invalid port")
	}
	return parsed.Scheme + "://" + net.JoinHostPort(host, strconv.FormatUint(number, 10)), nil
}

// Check returns nil if a scan may contact the registry rawURL. The allowed URLs
// must be in the form of NormalizeURL. A URL that is more than scheme, host and
// port is an error even with allowAny. The errors hold no credentials.
func Check(rawURL string, allowedURLs []string, allowAny bool) error {
	normalized, err := NormalizeURL(rawURL)
	if err != nil {
		return err
	}
	if !allowAny && !slices.Contains(allowedURLs, normalized) {
		return fmt.Errorf("registry %s is not in SCANNER_REGISTRY_ALLOWED_URLS", normalized)
	}
	return nil
}

func normalizeHost(parsed *url.URL) (string, error) {
	host := parsed.Hostname()
	if strings.HasPrefix(parsed.Host, "[") {
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return "", errors.New("registry URL has an invalid IPv6 address")
		}
		return addr.String(), nil
	}
	if !hostPattern.MatchString(host) {
		return "", errors.New("registry URL has an empty or invalid host, wildcards are not supported")
	}
	return strings.ToLower(host), nil
}
