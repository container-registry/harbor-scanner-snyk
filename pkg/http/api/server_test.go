package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-snyk/pkg/etc"
)

// writeCert writes a self-signed certificate for 127.0.0.1 and its key.
func writeCert(t *testing.T) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		IsCA:        true, BasicConstraintsValid: true,
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	dir := t.TempDir()
	certPath, keyPath = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), 0o600))
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))
	return certPath, keyPath
}

// start serves handler on a free loopback port and returns the address and the
// result of serve.
func start(t *testing.T, config etc.API, handler http.Handler) (*Server, string, <-chan error) {
	t.Helper()
	s, err := NewServer(config, handler)
	require.NoError(t, err)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- s.serve(listener) }()
	t.Cleanup(func() { _ = s.server.Close() })
	return s, listener.Addr().String(), done
}

func get(t *testing.T, url string, tlsConfig *tls.Config) (int, error) {
	t.Helper()
	transport := &http.Transport{TLSClientConfig: tlsConfig}
	defer transport.CloseIdleConnections()
	res, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Get(url)
	if err != nil {
		return 0, err
	}
	return res.StatusCode, res.Body.Close()
}

func TestNewServer_AppliesConfig(t *testing.T) {
	s, err := NewServer(etc.API{Addr: "127.0.0.1:0", ReadTimeout: 1, WriteTimeout: 2, IdleTimeout: 3}, http.NotFoundHandler())
	require.NoError(t, err)
	assert.Equal(t, "127.0.0.1:0", s.server.Addr)
	assert.Equal(t, []time.Duration{1, 2, 3}, []time.Duration{s.server.ReadTimeout, s.server.WriteTimeout, s.server.IdleTimeout})
	assert.Nil(t, s.server.TLSConfig)
}

func TestNewServer_RejectsConfig(t *testing.T) {
	cert, key := writeCert(t)
	testCases := []struct {
		name, expected string
		config         etc.API
	}{
		{"certificate without key", "must be set together", etc.API{TLSCertificate: cert}},
		{"key without certificate", "must be set together", etc.API{TLSKey: key}},
		{"client CAs without TLS", "SCANNER_API_SERVER_CLIENT_CAS requires", etc.API{ClientCAs: []string{cert}}},
		{"missing key file", "SCANNER_API_SERVER_TLS_KEY: open ", etc.API{TLSCertificate: cert, TLSKey: key + ".missing"}},
		{"missing client CA file", "SCANNER_API_SERVER_CLIENT_CAS: open ", etc.API{TLSCertificate: cert, TLSKey: key, ClientCAs: []string{cert + ".missing"}}},
		{"client CA file without certificate", "contains no valid certificate", etc.API{TLSCertificate: cert, TLSKey: key, ClientCAs: []string{key}}},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewServer(tc.config, http.NotFoundHandler())
			require.ErrorContains(t, err, tc.expected)
		})
	}
}

func TestServer_TLS(t *testing.T) {
	serverCert, serverKey := writeCert(t)
	clientCert, clientKey := writeCert(t)
	pair, err := tls.LoadX509KeyPair(clientCert, clientKey)
	require.NoError(t, err)
	serverPEM, err := os.ReadFile(serverCert)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(serverPEM))
	anonymous := &tls.Config{RootCAs: roots}

	config := etc.API{TLSCertificate: serverCert, TLSKey: serverKey}
	_, addr, _ := start(t, config, http.NotFoundHandler())
	code, err := get(t, "https://"+addr, anonymous)
	require.NoError(t, err)
	assert.Equal(t, http.StatusNotFound, code)

	config.ClientCAs = []string{clientCert}
	_, addr, _ = start(t, config, http.NotFoundHandler())
	_, err = get(t, "https://"+addr, anonymous)
	require.ErrorContains(t, err, "certificate required")
	code, err = get(t, "https://"+addr, &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{pair}})
	require.NoError(t, err)
	assert.Equal(t, http.StatusNotFound, code)
}

func TestServer_ShutdownWaitsForActiveRequest(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	s, addr, done := start(t, etc.API{}, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(entered)
		<-release
	}))
	response := make(chan error, 1)
	go func() {
		_, err := get(t, "http://"+addr, nil)
		response <- err
	}()
	<-entered

	expired, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, s.Shutdown(expired), context.Canceled)
	require.NoError(t, <-done)

	close(release)
	require.NoError(t, s.Shutdown(t.Context()))
	require.NoError(t, <-response)
}

func TestServer_ListenAndServe(t *testing.T) {
	s, err := NewServer(etc.API{Addr: "127.0.0.1:0"}, http.NotFoundHandler())
	require.NoError(t, err)
	// SIGTERM can arrive before the server starts.
	require.NoError(t, s.Shutdown(t.Context()))
	require.NoError(t, s.ListenAndServe())

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()
	s, err = NewServer(etc.API{Addr: listener.Addr().String()}, http.NotFoundHandler())
	require.NoError(t, err)
	require.ErrorContains(t, s.ListenAndServe(), "address already in use")
}
