package snyk

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An https registry sends the adapter to another server, by a redirect or as the place to get a token. The other server must never be called over plain
// HTTP, and must not get an Authorization header after a redirect.
func TestPullImageOtherHost(t *testing.T) {
	const missing = "the image could not be read from the registry"
	for name, tc := range map[string]struct {
		plain     bool   // the other server has no TLS
		basic     bool   // the registry takes the credentials itself, without a token
		port      bool   // the other server has the name of the registry and another port
		redirect  string // the part of the paths that the registry redirects
		realm     bool   // the registry names the other server as the place to get a token
		challenge bool   // the other server wants a token too, and gives one to everybody
		reason    string // "" is a pulled image
	}{
		"token over http":                        {plain: true, realm: true, reason: missing},
		"first request to http":                  {plain: true, redirect: "/v2/", challenge: true, reason: missing},
		"manifest over http":                     {plain: true, redirect: "/manifests/", reason: missing},
		"blob over http":                         {plain: true, redirect: "/blobs/", reason: missing},
		"blob over http, registry with Basic":    {plain: true, basic: true, redirect: "/blobs/", reason: missing},
		"manifest over https":                    {redirect: "/manifests/"},
		"blob over https":                        {redirect: "/blobs/"},
		"blob over https, other port":            {port: true, redirect: "/blobs/"},
		"blob over https, registry with Basic":   {basic: true, redirect: "/blobs/"},
		"blob over https, other server asks too": {redirect: "/blobs/", challenge: true},
	} {
		t.Run(name, func(t *testing.T) {
			request := serve(t, testImage(t, testLayer(t, "etc/os-release", "ID=alpine\nVERSION_ID=3.19.1\n")), nil)
			backend, err := url.Parse(request.Registry.URL)
			require.NoError(t, err)
			forward := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
				r.SetURL(backend)
				r.Out.Header.Set("Authorization", "Bearer "+token)
			}}

			const guest = "guest-token"
			var received []string // the Authorization headers that the other server got
			var other *httptest.Server
			otherURL := func() string {
				if tc.port {
					return other.URL
				}
				return strings.Replace(other.URL, "127.0.0.1", "example.com", 1)
			}
			other = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				authorization := r.Header.Get("Authorization")
				received = append(received, authorization)
				switch {
				case r.URL.Path == "/service/token":
					_, _ = io.WriteString(w, `{"token":"`+guest+`"}`)
				case tc.challenge && authorization != "Bearer "+guest:
					w.Header().Set("WWW-Authenticate", `Bearer realm="`+otherURL()+`/service/token"`)
					w.WriteHeader(http.StatusUnauthorized)
				default:
					forward.ServeHTTP(w, r)
				}
			}))
			if tc.plain {
				other.Start()
			} else {
				other.StartTLS()
			}
			defer other.Close()

			front := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				authorization, realm := r.Header.Get("Authorization"), "https://"+r.Host
				if tc.realm {
					realm = otherURL()
				}
				challenge, want := `Bearer realm="`+realm+`/service/token"`, "Bearer "+token
				if tc.basic {
					challenge, want = `Basic realm="test"`, basic
				}
				switch {
				case r.URL.Path == "/service/token" && authorization == basic:
					_, _ = io.WriteString(w, `{"token":"`+token+`"}`)
				case tc.redirect != "" && strings.Contains(r.URL.Path, tc.redirect) && (authorization == want || tc.redirect == "/v2/"):
					http.Redirect(w, r, otherURL()+r.URL.Path, http.StatusTemporaryRedirect)
				case authorization != want:
					w.Header().Set("WWW-Authenticate", challenge)
					w.WriteHeader(http.StatusUnauthorized)
				default:
					forward.ServeHTTP(w, r)
				}
			}))
			front.Config.ErrorLog = log.New(io.Discard, "", 0)
			front.StartTLS()
			defer front.Close()
			trustTestServers(t, front.Certificate(), other.Listener.Addr().String())
			request.Registry.URL = front.URL

			image, err := PullImage(t.Context(), request, maxSize)
			if tc.reason != "" {
				assertScanError(t, err, tc.reason, true)
				assert.Empty(t, received, "a request over plain HTTP")
				return
			}
			require.NoError(t, err)
			image.Remove()
			assert.NotEmpty(t, received)
			for _, authorization := range received {
				assert.Contains(t, []string{"", "Bearer " + guest}, authorization)
			}
		})
	}
}

// trustTestServers lets the adapter trust the certificate of httptest and find
// example.com, for which the certificate is valid too, at the given address.
func trustTestServers(t *testing.T, certificate *x509.Certificate, example string) {
	t.Helper()
	old := remote.DefaultTransport
	t.Cleanup(func() { remote.DefaultTransport = old })
	transport := old.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: x509.NewCertPool()}
	transport.TLSClientConfig.RootCAs.AddCert(certificate)
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if strings.HasPrefix(address, "example.com:") {
			address = example
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	t.Cleanup(transport.CloseIdleConnections)
	remote.DefaultTransport = transport
}
