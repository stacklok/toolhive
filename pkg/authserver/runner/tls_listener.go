// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

const (
	certificateCheckInterval  = 30 * time.Second
	listenerReadHeaderTimeout = 10 * time.Second
	listenerReadTimeout       = 30 * time.Second
	listenerWriteTimeout      = 30 * time.Second
	listenerIdleTimeout       = 60 * time.Second

	// maxClientCertificates is the longest client chain the listener keeps:
	// the leaf plus three intermediates. It matches
	// maxClientCertificateChainLength in pkg/authserver/server, which the
	// SPIFFE X.509 client-authentication strategy applies to each request;
	// change the two together.
	maxClientCertificates = 4
	// maxClientCertificateBytes bounds the DER size of the whole client chain.
	// SVID chains are a few KiB.
	maxClientCertificateBytes = 32 * 1024
	// maxClientCertURIs is the most URI SANs any certificate in a client
	// chain may carry. crypto/tls parses the SANs of every certificate the
	// client sends, and URI SANs cost the most memory per byte of DER. An
	// X509-SVID carries exactly one, and a SPIRE CA certificate at most one
	// (the trust domain ID).
	maxClientCertURIs = 1
)

type tlsKeyPairCache struct {
	mu            sync.Mutex
	certFile      string
	keyFile       string
	pair          tls.Certificate
	leaf          *x509.Certificate
	loadedHash    string
	failedHash    string
	lastCheck     time.Time
	checkInterval time.Duration
}

type caHintCache struct {
	mu   sync.Mutex
	hash string
	pool *x509.CertPool
}

type tlsListener struct {
	host              string
	port              int
	server            *http.Server
	listener          net.Listener
	keyPair           *tlsKeyPairCache
	caHints           caHintCache
	authorities       func() []*x509.Certificate
	requestClientCert bool
	mu                sync.Mutex
}

func newTLSListenerWithCache(
	host string, cache *tlsKeyPairCache, routes map[string]http.Handler,
	authorities func() []*x509.Certificate, requestClientCert bool,
) *tlsListener {
	mux := http.NewServeMux()
	for pattern, handler := range routes {
		mux.Handle(pattern, handler)
	}
	base := &tlsListener{
		host: host, port: TLSListenerPort, keyPair: cache,
		authorities: authorities, requestClientCert: requestClientCert,
	}
	clientAuth := tls.NoClientCert
	if requestClientCert {
		clientAuth = tls.RequestClientCert
	}
	tlsConfig := &tls.Config{
		MinVersion:     tls.VersionTLS12,
		ClientAuth:     clientAuth,
		GetCertificate: cache.getCertificate,
	}
	if requestClientCert {
		tlsConfig.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			clone := tlsConfig.Clone()
			clone.ClientCAs = base.caPool()
			remoteAddr := ""
			if hello.Conn != nil {
				remoteAddr = hello.Conn.RemoteAddr().String()
			}
			hintCAs := 0
			if base.authorities != nil {
				hintCAs = len(base.authorities())
			}
			// Installed only when client certificates are requested, so a
			// listener that never asks for one does not log a misleading
			// "no certificate". The closures bind the remote address, which
			// the connection state does not carry.
			//
			// A chain outside the limits fails the handshake, so the
			// connection does not keep it. The check runs in
			// VerifyPeerCertificate because crypto/tls calls it as soon as
			// it has parsed the chain, on every TLS version. On TLS 1.2,
			// VerifyConnection runs only after the client's next handshake
			// message arrives, so a client that sent its chain and nothing
			// more would keep it until the handshake timeout. A resumed
			// session skips VerifyPeerCertificate; its chain was checked
			// when the session was first established.
			clone.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if err := checkClientCertificateLimits(rawCerts); err != nil {
					slog.Warn("auth server TLS listener refused client certificate chain",
						"remote_addr", remoteAddr, "error", err)
					return err
				}
				return nil
			}
			clone.VerifyConnection = func(state tls.ConnectionState) error {
				logClientCertificate(state, remoteAddr, hintCAs)
				return nil
			}
			return clone, nil
		}
	}
	base.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: listenerReadHeaderTimeout,
		ReadTimeout:       listenerReadTimeout,
		WriteTimeout:      listenerWriteTimeout,
		IdleTimeout:       listenerIdleTimeout,
		ErrorLog:          slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
		TLSConfig:         tlsConfig,
	}
	return base
}

func (l *tlsListener) start() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.listener != nil {
		return errors.New("auth server TLS listener already started")
	}
	address := net.JoinHostPort(l.host, fmt.Sprintf("%d", l.port))
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return fmt.Errorf("bind auth server TLS listener on %s: %w", address, err)
	}
	l.listener = tls.NewListener(listener, l.server.TLSConfig)
	l.server.Addr = address
	slog.Debug("auth server TLS listener started",
		"address", address, "request_client_certificate", l.requestClientCert)
	go func() {
		if err := l.server.Serve(l.listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("auth server TLS listener stopped unexpectedly", "error", err)
		}
	}()
	return nil
}

func (l *tlsListener) shutdown(ctx context.Context) error {
	l.mu.Lock()
	server, listener := l.server, l.listener
	l.mu.Unlock()
	err := server.Shutdown(ctx)
	if errors.Is(err, context.DeadlineExceeded) {
		slog.Warn("auth server TLS listener graceful shutdown timed out, force-closing connections")
		if closeErr := server.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}
	// Shutdown only closes listeners Serve has already registered; close ours
	// directly so the port is freed even if the serve goroutine has not run yet.
	if listener != nil {
		if closeErr := listener.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			err = errors.Join(err, closeErr)
		}
	}
	return err
}

// checkClientCertificateLimits refuses a client chain with more than
// maxClientCertificates certificates, more than maxClientCertificateBytes of
// DER in total, or a certificate with more than maxClientCertURIs URI SANs.
// No realistic X509-SVID chain is refused.
//
// It takes the DER certificates because VerifyPeerCertificate is not given
// the parsed ones when the listener does not verify the chain. The count and
// size are checked first, so at most maxClientCertificateBytes are parsed
// again for the URI SAN check.
func checkClientCertificateLimits(rawCerts [][]byte) error {
	if len(rawCerts) > maxClientCertificates {
		return fmt.Errorf("client certificate chain has %d certificates, more than %d", len(rawCerts), maxClientCertificates)
	}
	total := 0
	for _, raw := range rawCerts {
		total += len(raw)
	}
	if total > maxClientCertificateBytes {
		return fmt.Errorf("client certificate chain is %d bytes, more than %d", total, maxClientCertificateBytes)
	}
	for _, raw := range rawCerts {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return fmt.Errorf("parse client certificate: %w", err)
		}
		if len(cert.URIs) > maxClientCertURIs {
			return fmt.Errorf("client certificate has %d URI SANs, more than %d", len(cert.URIs), maxClientCertURIs)
		}
	}
	return nil
}

// logClientCertificate records, at debug level, which client certificate (if
// any) a connection presented. The certificate is unverified at this point: it
// never rejects a connection, and verification happens later in the OAuth
// client-authentication strategy. The certificate itself is not logged, only
// its identity fields.
//
// hintCAs is the number of authorities the listener advertised as acceptable
// client-certificate issuers. A client that holds a certificate not chaining to
// one of them sends none, so "no client certificate" with a non-zero hintCAs
// can mean the certificate did not match the hints rather than that the
// client sent nothing.
func logClientCertificate(state tls.ConnectionState, remoteAddr string, hintCAs int) {
	if len(state.PeerCertificates) == 0 {
		slog.Debug("auth server TLS listener: no client certificate presented",
			"remote_addr", remoteAddr,
			"hint_cas", hintCAs,
			"server_name", state.ServerName,
			"tls_version", tls.VersionName(state.Version))
		return
	}
	leaf := state.PeerCertificates[0]
	uris := make([]string, 0, len(leaf.URIs))
	for _, uri := range leaf.URIs {
		uris = append(uris, uri.String())
	}
	slog.Debug("auth server TLS listener: unverified client certificate presented",
		"remote_addr", remoteAddr,
		"uri_sans", uris,
		"issuer", leaf.Issuer.String(),
		"chain_length", len(state.PeerCertificates),
		"not_after", leaf.NotAfter)
}

func (l *tlsListener) caPool() *x509.CertPool {
	if l.authorities == nil {
		return nil
	}
	authorities := l.authorities()
	hash := sha256.New()
	for _, cert := range authorities {
		if cert != nil {
			_, _ = hash.Write(cert.Raw)
		}
	}
	hashValue := hex.EncodeToString(hash.Sum(nil))
	l.caHints.mu.Lock()
	defer l.caHints.mu.Unlock()
	if hashValue == l.caHints.hash {
		return l.caHints.pool
	}
	if len(authorities) == 0 {
		l.caHints.hash, l.caHints.pool = hashValue, nil
		return nil
	}
	pool := x509.NewCertPool()
	for _, cert := range authorities {
		if cert != nil {
			pool.AddCert(cert)
		}
	}
	l.caHints.hash, l.caHints.pool = hashValue, pool
	return pool
}

func newTLSKeyPairCache(certFile, keyFile string) (*tlsKeyPairCache, error) {
	cache := &tlsKeyPairCache{certFile: certFile, keyFile: keyFile, checkInterval: certificateCheckInterval}
	if err := cache.load(); err != nil {
		return nil, err
	}
	return cache, nil
}

func (c *tlsKeyPairCache) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.lastCheck) >= c.checkInterval {
		c.lastCheck = time.Now()
		certBytes, certErr := os.ReadFile(c.certFile)
		keyBytes, keyErr := os.ReadFile(c.keyFile)
		if certErr != nil || keyErr != nil {
			slog.Warn("failed to reload auth server TLS listener certificate", "error", errors.Join(certErr, keyErr))
		} else {
			hash := pairHash(certBytes, keyBytes)
			if hash != c.loadedHash && hash != c.failedHash {
				pair, err := tls.X509KeyPair(certBytes, keyBytes)
				if err != nil {
					c.failedHash = hash
					slog.Warn("failed to reload auth server TLS listener certificate", "error", err)
				} else if err := c.setPair(pair, hash); err != nil {
					c.failedHash = hash
					slog.Warn("failed to parse auth server TLS listener certificate", "error", err)
				}
			}
		}
	}
	pair := c.pair
	return &pair, nil
}

func (c *tlsKeyPairCache) load() error {
	certBytes, err := os.ReadFile(c.certFile)
	if err != nil {
		return fmt.Errorf("read certificate file: %w", err)
	}
	keyBytes, err := os.ReadFile(c.keyFile)
	if err != nil {
		return fmt.Errorf("read key file: %w", err)
	}
	pair, err := tls.X509KeyPair(certBytes, keyBytes)
	if err != nil {
		return err
	}
	return c.setPair(pair, pairHash(certBytes, keyBytes))
}

func (c *tlsKeyPairCache) setPair(pair tls.Certificate, hash string) error {
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	c.pair, c.leaf, c.loadedHash = pair, leaf, hash
	c.failedHash = ""
	return nil
}

func pairHash(certBytes, keyBytes []byte) string {
	h := sha256.New()
	_, _ = h.Write(certBytes)
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(keyBytes)
	return hex.EncodeToString(h.Sum(nil))
}
