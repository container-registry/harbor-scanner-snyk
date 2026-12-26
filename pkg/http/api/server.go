package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"

	"github.com/container-registry/harbor-scanner-snyk/pkg/etc"
)

// Server serves the adapter API over HTTP or HTTPS.
type Server struct {
	config etc.API
	server *http.Server
}

// NewServer returns a server for handler. It rejects a TLS configuration that
// is only partly set, because the server would otherwise start without TLS.
func NewServer(config etc.API, handler http.Handler) (*Server, error) {
	if (config.TLSCertificate == "") != (config.TLSKey == "") {
		return nil, errors.New("SCANNER_API_SERVER_TLS_CERTIFICATE and SCANNER_API_SERVER_TLS_KEY must be set together")
	}
	if len(config.ClientCAs) > 0 && !config.IsTLSEnabled() {
		return nil, errors.New("SCANNER_API_SERVER_CLIENT_CAS requires SCANNER_API_SERVER_TLS_CERTIFICATE and SCANNER_API_SERVER_TLS_KEY")
	}

	server := &http.Server{
		Handler:      handler,
		Addr:         config.Addr,
		ReadTimeout:  config.ReadTimeout,
		WriteTimeout: config.WriteTimeout,
		IdleTimeout:  config.IdleTimeout,
	}
	if config.IsTLSEnabled() {
		// The server reads the files again when it starts to serve.
		if _, err := tls.LoadX509KeyPair(config.TLSCertificate, config.TLSKey); err != nil {
			return nil, fmt.Errorf("SCANNER_API_SERVER_TLS_CERTIFICATE and SCANNER_API_SERVER_TLS_KEY: %w", err)
		}
		tlsConfig, err := newTLSConfig(config.ClientCAs)
		if err != nil {
			return nil, err
		}
		server.TLSConfig = tlsConfig
	}
	return &Server{config: config, server: server}, nil
}

func newTLSConfig(clientCAs []string) (*tls.Config, error) {
	config := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Curves with assembly implementations, for performance under load.
		CurvePreferences: []tls.CurveID{tls.CurveP256, tls.CurveP384},
		// For TLS 1.2, only suites with forward secrecy and an AEAD cipher.
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
	}
	if len(clientCAs) == 0 {
		return config, nil
	}

	config.ClientCAs = x509.NewCertPool()
	config.ClientAuth = tls.RequireAndVerifyClientCert
	for _, path := range clientCAs {
		pem, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("SCANNER_API_SERVER_CLIENT_CAS: %w", err)
		}
		if !config.ClientCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("SCANNER_API_SERVER_CLIENT_CAS: %s contains no valid certificate", path)
		}
	}
	return config, nil
}

// ListenAndServe serves until Shutdown is called, and then returns nil at once.
// The caller must wait for Shutdown to return before it exits.
func (s *Server) ListenAndServe() error {
	listener, err := net.Listen("tcp", s.config.Addr)
	if err != nil {
		return err
	}
	return s.serve(listener)
}

func (s *Server) serve(listener net.Listener) error {
	// ServeTLS leaves the listener open when it cannot load the key pair.
	defer func() { _ = listener.Close() }()

	var err error
	if s.config.IsTLSEnabled() {
		slog.Debug("Starting API server with TLS",
			slog.String("certificate", s.config.TLSCertificate),
			slog.String("key", s.config.TLSKey),
			slog.String("clientCAs", strings.Join(s.config.ClientCAs, ", ")),
			slog.String("addr", listener.Addr().String()),
		)
		err = s.server.ServeTLS(listener, s.config.TLSCertificate, s.config.TLSKey)
	} else {
		slog.Warn("Starting API server without TLS", slog.String("addr", listener.Addr().String()))
		err = s.server.Serve(listener)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown stops accepting connections and waits for active requests until ctx
// is done.
func (s *Server) Shutdown(ctx context.Context) error {
	slog.Debug("API server shutdown started")
	if err := s.server.Shutdown(ctx); err != nil {
		return fmt.Errorf("shutting down API server: %w", err)
	}
	slog.Debug("API server shutdown completed")
	return nil
}
