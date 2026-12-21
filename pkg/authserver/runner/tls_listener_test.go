// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/authserver"
)

type testCertificate struct {
	cert    *x509.Certificate
	certPEM []byte
	keyPEM  []byte
}

func makeTestCertificate(t *testing.T, commonName string) testCertificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return testCertificate{
		cert:    cert,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}
}

func writeTestCertificate(t *testing.T, dir, name string, pair testCertificate) (string, string) {
	t.Helper()
	certFile := filepath.Join(dir, name+".crt")
	keyFile := filepath.Join(dir, name+".key")
	require.NoError(t, os.WriteFile(certFile, pair.certPEM, 0600))
	require.NoError(t, os.WriteFile(keyFile, pair.keyPEM, 0600))
	return certFile, keyFile
}

func newTestTLSListener(t *testing.T, pair testCertificate, authorities func() []*x509.Certificate, requestClientCert bool) *tlsListener {
	t.Helper()
	dir := t.TempDir()
	certFile, keyFile := writeTestCertificate(t, dir, "server", pair)
	cache, err := newTLSKeyPairCache(certFile, keyFile)
	require.NoError(t, err)
	listener := newTLSListenerWithCache("127.0.0.1", cache, map[string]http.Handler{
		"/test": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "ok")
		}),
	}, authorities, requestClientCert)
	listener.port = 0
	return listener
}

func TestTLSListenerHTTPSAndClientAuth(t *testing.T) {
	t.Parallel()
	pair := makeTestCertificate(t, "server")

	for _, requestClientCert := range []bool{false, true} {
		t.Run(fmt.Sprintf("request_client_cert=%t", requestClientCert), func(t *testing.T) {
			t.Parallel()
			listener := newTestTLSListener(t, pair, nil, requestClientCert)
			if requestClientCert {
				assert.Equal(t, tls.RequestClientCert, listener.server.TLSConfig.ClientAuth)
			} else {
				assert.Equal(t, tls.NoClientCert, listener.server.TLSConfig.ClientAuth)
			}
			require.NoError(t, listener.start())
			t.Cleanup(func() { require.NoError(t, listener.shutdown(context.Background())) })

			roots := x509.NewCertPool()
			require.True(t, roots.AppendCertsFromPEM(pair.certPEM))
			client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}
			resp, err := client.Get("https://" + listener.listener.Addr().String() + "/test")
			require.NoError(t, err)
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			assert.Equal(t, "ok", string(body))
		})
	}
}

func TestTLSListenerBindFailureAndStartTwice(t *testing.T) {
	t.Parallel()
	pair := makeTestCertificate(t, "server")
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = occupied.Close() })
	port := occupied.Addr().(*net.TCPAddr).Port

	listener := newTestTLSListener(t, pair, nil, false)
	listener.port = port
	err = listener.start()
	require.Error(t, err)
	assert.Contains(t, err.Error(), occupied.Addr().String())

	listener.port = 0
	require.NoError(t, listener.start())
	t.Cleanup(func() { require.NoError(t, listener.shutdown(context.Background())) })
	assert.Error(t, listener.start())
}

func TestTLSListenerCAHintCache(t *testing.T) {
	t.Parallel()
	pair := makeTestCertificate(t, "server")
	authorityA := makeTestCertificate(t, "authority-a")
	authorityB := makeTestCertificate(t, "authority-b")
	authorities := []*x509.Certificate{authorityA.cert}
	listener := newTestTLSListener(t, pair, func() []*x509.Certificate { return authorities }, true)
	config, err := listener.server.TLSConfig.GetConfigForClient(&tls.ClientHelloInfo{})
	require.NoError(t, err)
	require.NotNil(t, config.ClientCAs)
	poolA := x509.NewCertPool()
	poolA.AddCert(authorityA.cert)
	assert.True(t, poolA.Equal(config.ClientCAs))
	same, err := listener.server.TLSConfig.GetConfigForClient(&tls.ClientHelloInfo{})
	require.NoError(t, err)
	assert.Same(t, config.ClientCAs, same.ClientCAs)
	authorities = []*x509.Certificate{authorityB.cert}
	changed, err := listener.server.TLSConfig.GetConfigForClient(&tls.ClientHelloInfo{})
	require.NoError(t, err)
	assert.NotSame(t, config.ClientCAs, changed.ClientCAs)
	poolB := x509.NewCertPool()
	poolB.AddCert(authorityB.cert)
	assert.True(t, poolB.Equal(changed.ClientCAs))
}

func TestTLSListenerCertificateRotationKeepsLastGoodPair(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	oldPair := makeTestCertificate(t, "old")
	newPair := makeTestCertificate(t, "new")
	certFile, keyFile := writeTestCertificate(t, dir, "server", oldPair)
	cache, err := newTLSKeyPairCache(certFile, keyFile)
	require.NoError(t, err)
	cache.checkInterval = 0

	cert, err := cache.getCertificate(nil)
	require.NoError(t, err)
	assert.Equal(t, oldPair.cert.Raw, cert.Certificate[0])
	oldCert := cert
	oldKey := cert.PrivateKey
	require.NoError(t, os.WriteFile(certFile, newPair.certPEM, 0600))
	require.NoError(t, os.WriteFile(keyFile, newPair.keyPEM, 0600))
	cert, err = cache.getCertificate(nil)
	require.NoError(t, err)
	assert.Equal(t, newPair.cert.Raw, cert.Certificate[0])
	assert.NotSame(t, oldCert, cert)
	assert.Equal(t, oldPair.cert.Raw, oldCert.Certificate[0])
	assert.Same(t, oldKey, oldCert.PrivateKey)

	// A mismatched pair is retained as the last known-good certificate.
	require.NoError(t, os.WriteFile(certFile, oldPair.certPEM, 0600))
	require.NoError(t, os.WriteFile(keyFile, newPair.keyPEM, 0600))
	cert, err = cache.getCertificate(nil)
	require.NoError(t, err)
	assert.Equal(t, newPair.cert.Raw, cert.Certificate[0])
	require.NoError(t, os.WriteFile(keyFile, oldPair.keyPEM, 0600))
	cert, err = cache.getCertificate(nil)
	require.NoError(t, err)
	assert.Equal(t, oldPair.cert.Raw, cert.Certificate[0])
}

func TestTLSListenerShutdownAndEmbeddedStart(t *testing.T) {
	t.Parallel()
	pair := makeTestCertificate(t, "server")
	listener := newTestTLSListener(t, pair, nil, false)
	embedded := &EmbeddedAuthServer{server: &stubServer{}, tlsListener: listener, listenerHost: listener.host}
	require.NoError(t, embedded.Start())
	address := listener.listener.Addr().String()
	require.NoError(t, embedded.Close())
	require.NoError(t, embedded.Close())
	replacement, err := net.Listen("tcp", address)
	require.NoError(t, err)
	require.NoError(t, replacement.Close())

	assert.NoError(t, (&EmbeddedAuthServer{}).Start())
	missingHost := &EmbeddedAuthServer{tlsListener: newTestTLSListener(t, pair, nil, false)}
	assert.ErrorContains(t, missingHost.Start(), "host")
}

func TestTLSListenerShutdownTimeoutForceClosesActiveRequest(t *testing.T) {
	t.Parallel()
	pair := makeTestCertificate(t, "server")
	listener := newTestTLSListener(t, pair, nil, false)
	entered := make(chan struct{})
	exited := make(chan error, 1)
	listener.server.Handler = http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(entered)
		select {
		case <-r.Context().Done():
		case <-time.After(30 * time.Second):
		}
		exited <- r.Context().Err()
	})

	roots := x509.NewCertPool()
	roots.AddCert(pair.cert)
	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}},
		Timeout:   30 * time.Second,
	}
	require.NoError(t, listener.start())
	requestDone := make(chan struct{})
	t.Cleanup(func() {
		// Close active connections even if shutdown's timeout fallback regresses.
		assert.NoError(t, listener.server.Close())
		assert.NoError(t, listener.shutdown(context.Background()))
		client.CloseIdleConnections()
		select {
		case <-requestDone:
		case <-time.After(5 * time.Second):
			t.Error("HTTP request did not exit after cleanup")
		}
	})
	go func() {
		defer close(requestDone)
		resp, err := client.Get("https://" + listener.listener.Addr().String() + "/test")
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	}()

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not start")
	}
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	t.Cleanup(cancel)
	require.ErrorIs(t, listener.shutdown(ctx), context.DeadlineExceeded)

	select {
	case err := <-exited:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("force-close did not cancel the active request and let its handler exit")
	}
}

func TestValidateTLSListenerIssuer(t *testing.T) {
	t.Parallel()
	pair := makeTestCertificate(t, "server")
	listener := newTestTLSListener(t, pair, nil, true)
	badScheme := &authserver.RunConfig{Issuer: "http://localhost", InboundGrants: &authserver.InboundGrantsRunConfig{SPIFFEClientAuth: []authserver.SPIFFEClientAuthRunConfig{{Methods: []authserver.SPIFFEAuthenticationMethod{authserver.SPIFFEAuthenticationMethodX509}}}}}
	require.ErrorContains(t, validateTLSListenerIssuer(badScheme, listener.keyPair.leaf), "https")
	assert.NoError(t, validateTLSListenerIssuer(&authserver.RunConfig{Issuer: "https://example.com:443", InboundGrants: badScheme.InboundGrants}, listener.keyPair.leaf))
}

func TestTLSKeyPairCacheRejectsInvalidCertificate(t *testing.T) {
	t.Parallel()
	_, err := newTLSKeyPairCache("missing", "missing")
	require.Error(t, err)
}

// clientCertificateDER returns a self-signed DER certificate for key with the
// given URI SANs and, when padding is positive, an unknown extension of that
// many bytes to make it larger.
func clientCertificateDER(t *testing.T, key crypto.Signer, padding int, uris ...string) []byte {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if padding > 0 {
		template.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, Value: make([]byte, padding)}}
	}
	for _, u := range uris {
		parsed, err := url.Parse(u)
		require.NoError(t, err)
		template.URIs = append(template.URIs, parsed)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	return der
}

// clientCertificateOfSize returns a DER certificate of exactly size bytes. key
// must produce signatures of a fixed length, such as Ed25519.
func clientCertificateOfSize(t *testing.T, key ed25519.PrivateKey, size int) []byte {
	t.Helper()
	padding := size
	for range 8 {
		der := clientCertificateDER(t, key, padding)
		if len(der) == size {
			return der
		}
		padding += size - len(der)
	}
	t.Fatalf("no certificate of %d bytes", size)
	return nil
}

func TestCheckClientCertificateLimits(t *testing.T) {
	t.Parallel()

	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	svid := clientCertificateDER(t, key, 0, "spiffe://example.org/workload")
	plain := clientCertificateDER(t, key, 0)
	// A chain of the SVID and a padded certificate, exactly size bytes long.
	chainOfSize := func(size int) [][]byte {
		return [][]byte{svid, clientCertificateOfSize(t, key, size-len(svid))}
	}

	tests := []struct {
		name    string
		chain   [][]byte
		wantErr string
	}{
		{name: "no certificate", chain: nil},
		{name: "SVID leaf", chain: [][]byte{svid}},
		{name: "leaf without URI SANs", chain: [][]byte{plain}},
		{name: "leaf and three intermediates", chain: [][]byte{svid, plain, plain, plain}},
		{name: "five certificates", chain: [][]byte{svid, plain, plain, plain, plain}, wantErr: "5 certificates"},
		// Written out so that an accidental change to the constant fails.
		{name: "chain of 32768 bytes", chain: chainOfSize(32768)},
		{name: "chain of 32769 bytes", chain: chainOfSize(32769), wantErr: "32769 bytes"},
		{name: "leaf with two URI SANs", chain: [][]byte{clientCertificateDER(t, key, 0, "spiffe://example.org/a", "spiffe://example.org/b")}, wantErr: "2 URI SANs"},
		// crypto/tls parses the SANs of every certificate, so the limit
		// applies to intermediates too.
		{name: "intermediate with two URI SANs", chain: [][]byte{svid, clientCertificateDER(t, key, 0, "spiffe://a", "spiffe://b")}, wantErr: "2 URI SANs"},
		{name: "intermediate with one URI SAN", chain: [][]byte{svid, clientCertificateDER(t, key, 0, "spiffe://example.org")}},
		{name: "not a certificate", chain: [][]byte{[]byte("not a certificate")}, wantErr: "parse client certificate"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := checkClientCertificateLimits(tt.chain)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestTLSListenerRefusesOversizedClientChain(t *testing.T) {
	t.Parallel()
	pair := makeTestCertificate(t, "server")
	dir := t.TempDir()
	certFile, keyFile := writeTestCertificate(t, dir, "server", pair)
	cache, err := newTLSKeyPairCache(certFile, keyFile)
	require.NoError(t, err)
	// Records which subtests' requests reached the handler, to show that a
	// refused chain fails the handshake rather than some later step.
	var served sync.Map
	listener := newTLSListenerWithCache("127.0.0.1", cache, map[string]http.Handler{
		"/test": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			served.Store(r.URL.Query().Get("case"), true)
			_, _ = io.WriteString(w, "ok")
		}),
	}, nil, true)
	listener.port = 0
	require.NoError(t, listener.start())
	t.Cleanup(func() { require.NoError(t, listener.shutdown(context.Background())) })
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(pair.certPEM))

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	certificate := func(padding int, uris ...string) []byte {
		return clientCertificateDER(t, key, padding, uris...)
	}
	svid := certificate(0, "spiffe://example.org/workload")
	// Four of these come to more than 32 KiB, each with a single URI SAN.
	large := certificate(9000, "spiffe://example.org/workload")
	require.Greater(t, 4*len(large), maxClientCertificateBytes)

	tests := []struct {
		name    string
		chain   [][]byte
		wantErr bool
	}{
		{name: "SVID with three intermediates", chain: [][]byte{svid, svid, svid, svid}},
		{name: "five certificates", chain: [][]byte{svid, svid, svid, svid, svid}, wantErr: true},
		{name: "four certificates over the size limit", chain: [][]byte{large, large, large, large}, wantErr: true},
		{name: "leaf with two URI SANs", chain: [][]byte{certificate(0, "spiffe://example.org/a", "spiffe://example.org/b")}, wantErr: true},
		{name: "intermediate with two URI SANs", chain: [][]byte{svid, certificate(0, "a:1", "a:2")}, wantErr: true},
	}
	for _, tt := range tests {
		for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
			t.Run(fmt.Sprintf("%s/%s", tt.name, tls.VersionName(version)), func(t *testing.T) {
				t.Parallel()
				client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
					RootCAs:    roots,
					MinVersion: version,
					MaxVersion: version,
					GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
						return &tls.Certificate{Certificate: tt.chain, PrivateKey: key}, nil
					},
				}}}
				resp, err := client.Get("https://" + listener.listener.Addr().String() + "/test?case=" + url.QueryEscape(t.Name()))
				_, reached := served.Load(t.Name())
				if tt.wantErr {
					require.Error(t, err)
					assert.False(t, reached, "a refused chain must not reach the handler")
					return
				}
				assert.True(t, reached)
				require.NoError(t, err)
				_ = resp.Body.Close()
				assert.Equal(t, http.StatusOK, resp.StatusCode)
			})
		}
	}
}

// certificateOnlyConn passes a TLS 1.2 client's records through up to and
// including its Certificate message and drops everything the client writes
// after it, like a client that sends its chain and then stops.
type certificateOnlyConn struct {
	net.Conn
	records   []byte // written bytes not yet split into records
	handshake []byte // handshake bytes not yet split into messages
	stopped   bool
}

const (
	recordTypeHandshake      = 22
	handshakeTypeCertificate = 11
)

func (c *certificateOnlyConn) Write(b []byte) (int, error) {
	c.records = append(c.records, b...)
	for !c.stopped && len(c.records) >= 5 {
		n := int(c.records[3])<<8 | int(c.records[4])
		if len(c.records) < 5+n {
			break
		}
		typ, payload := c.records[0], c.records[5:5+n]
		c.records = c.records[5+n:]
		if typ != recordTypeHandshake {
			if err := c.send(typ, payload); err != nil {
				return 0, err
			}
			continue
		}
		c.handshake = append(c.handshake, payload...)
		for !c.stopped && len(c.handshake) >= 4 {
			n := int(c.handshake[1])<<16 | int(c.handshake[2])<<8 | int(c.handshake[3])
			if len(c.handshake) < 4+n {
				break
			}
			if err := c.send(recordTypeHandshake, c.handshake[:4+n]); err != nil {
				return 0, err
			}
			c.stopped = c.handshake[0] == handshakeTypeCertificate
			c.handshake = c.handshake[4+n:]
		}
	}
	return len(b), nil
}

func (c *certificateOnlyConn) send(typ byte, payload []byte) error {
	for len(payload) > 0 {
		n := min(len(payload), 1<<14)
		record := append([]byte{typ, 3, 3, byte(n >> 8), byte(n)}, payload[:n]...)
		if _, err := c.Conn.Write(record); err != nil {
			return err
		}
		payload = payload[n:]
	}
	return nil
}

// On TLS 1.2, crypto/tls calls VerifyConnection only once the client's next
// handshake message arrives. A chain outside the limits must be refused as soon
// as it is received, not kept until the handshake timeout.
func TestTLSListenerRefusesChainBeforeClientKeyExchange(t *testing.T) {
	t.Parallel()
	pair := makeTestCertificate(t, "server")
	listener := newTestTLSListener(t, pair, nil, true)
	require.NoError(t, listener.start())
	t.Cleanup(func() { require.NoError(t, listener.shutdown(context.Background())) })
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(pair.certPEM))

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	svid := clientCertificateDER(t, key, 0, "spiffe://example.org/workload")
	tests := []struct {
		name  string
		chain [][]byte
	}{
		{name: "five certificates", chain: [][]byte{svid, svid, svid, svid, svid}},
		{name: "intermediate with two URI SANs", chain: [][]byte{svid, clientCertificateDER(t, key, 0, "a:1", "a:2")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			raw, err := net.Dial("tcp", listener.listener.Addr().String())
			require.NoError(t, err)
			t.Cleanup(func() { _ = raw.Close() })
			// Well inside the listener's ten-second handshake timeout, so
			// the test fails if the server waits for the next message.
			require.NoError(t, raw.SetDeadline(time.Now().Add(5*time.Second)))
			client := tls.Client(&certificateOnlyConn{Conn: raw}, &tls.Config{
				RootCAs:    roots,
				ServerName: "localhost",
				MinVersion: tls.VersionTLS12,
				MaxVersion: tls.VersionTLS12,
				GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
					return &tls.Certificate{Certificate: tt.chain, PrivateKey: key}, nil
				},
			})
			require.ErrorContains(t, client.Handshake(), "bad certificate")
		})
	}
}
