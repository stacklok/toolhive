// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"net/http"

	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
)

// UpstreamProviderFactory constructs the OAuth2Provider for one configured
// upstream IDP. Set it on Config.UpstreamFactory to own upstream construction;
// DefaultUpstreamFactory is the built-in implementation and can be delegated to.
type UpstreamProviderFactory func(ctx context.Context, cfg *UpstreamConfig) (upstream.OAuth2Provider, error)

// Server is the OAuth authorization server.
// It provides HTTP handlers that serve all OAuth/OIDC endpoints.
type Server interface {
	// Handler returns an http.Handler that serves all OAuth/OIDC endpoints:
	//   - /.well-known/openid-configuration (OIDC Discovery)
	//   - /.well-known/oauth-authorization-server (RFC 8414 OAuth AS Metadata)
	//   - /.well-known/jwks.json (JSON Web Key Set)
	//   - /oauth/authorize (Authorization endpoint)
	//   - /oauth/token (Token endpoint)
	//   - /oauth/callback, /oauth/callback/{upstream} (Upstream IDP callback)
	//   - /oauth/register (Dynamic Client Registration, RFC 7591)
	//
	// The handler uses internal routing - the consumer doesn't need to know
	// about the endpoint structure. It recovers a panic in any endpoint with
	// pkg/recovery's middleware: HTTP 500 and one ERROR log line, when the
	// handler has not yet written a response (after a write, the status
	// already sent stands). It stores a freshly minted request ID on each
	// request's context with toolhive-core's audit.ContextWithRequestID,
	// keeping an ID the context already carries and ignoring any inbound
	// X-Request-Id. Bodies with a declared Content-Length over 64 KiB are
	// rejected early with HTTP 413. Bodies with unknown or understated lengths
	// are limited to 64 KiB when downstream handlers read them.
	Handler() http.Handler

	// IDPTokenStorage returns storage for upstream IDP tokens.
	// Returns nil if no upstream IDP is configured. With
	// Config.UserKeyedUpstreamStorage set it returns the user-keyed layer, and
	// every call needs the canonical user on the context
	// (identity.WithCanonicalUser).
	IDPTokenStorage() storage.UpstreamTokenStorage

	// UpstreamTokenRefresher returns a refresher that can refresh expired upstream
	// tokens using the upstream provider's refresh token grant.
	// Returns nil if no upstream IDP is configured.
	//
	// With Config.UserKeyedUpstreamStorage set, every call needs the canonical
	// user on the context (identity.WithCanonicalUser). With no canonical user in the
	// context, the refresher acts for the user named by the row it is given,
	// so callers must pass only rows they read for that user.
	UpstreamTokenRefresher() storage.UpstreamTokenRefresher

	// DCRStore returns the persistent DCR credential store the server is wired
	// against. This is the same DCRCredentialStore used by the upstream-DCR
	// resolver at boot, so callers can read RFC 7591 client registrations
	// without bypassing the storage backend the server itself reads from.
	//
	// SECURITY: the returned interface surfaces raw `client_secret` and
	// `registration_access_token` values. Callers MUST NOT log or render the
	// returned values; treat the handle the same way you would treat a
	// secrets manager client. Intended for admin / diagnostic code paths and
	// integration tests, not for general consumers.
	//
	// Lifecycle: this is a borrowed handle. Its lifetime is controlled by the
	// storage owner, not Server.Close.
	DCRStore() storage.DCRCredentialStore

	// Close releases instance-owned resources: upstream idle connections,
	// handler metric callbacks, and SPIFFE bundle and trusted-issuer workers.
	// It never closes borrowed storage. Stop serving and drain requests before
	// calling Close, including when retiring an instance that shares storage.
	// Concurrent and repeated calls return the same joined shutdown errors.
	Close() error
}

// idleConnectionCloser is the capability CloseIdleConnections detects. It is
// deliberately not a method on Server: adding one would be a source-incompatible
// change for out-of-tree implementations and test doubles, and the only in-tree
// consumer needs a single call. Kept unexported so callers go through the
// CloseIdleConnections function rather than asserting themselves — the
// `var _ idleConnectionCloser = (*server)(nil)` check in server_impl.go is what
// keeps the real implementation compile-time guaranteed to satisfy it.
type idleConnectionCloser interface {
	CloseIdleConnections()
}

// spiffeX509AuthorityLister is the capability SPIFFEX509Authorities detects.
// It is deliberately not a method on Server so out-of-tree implementations and
// test doubles are not forced to implement the optional operation.
type spiffeX509AuthorityLister interface {
	SPIFFEX509Authorities() []*x509.Certificate
}

// SPIFFEX509Authorities returns the current X.509 authorities of every trust
// domain that enables spiffe_x509, and whether s supports the operation.
// The result reflects live bundle rotation. It is used only as a TLS
// certificate_authorities hint, never for verification.
func SPIFFEX509Authorities(s Server) ([]*x509.Certificate, bool) {
	lister, ok := s.(spiffeX509AuthorityLister)
	if !ok {
		return nil, false
	}
	return lister.SPIFFEX509Authorities(), true
}

// CloseIdleConnections releases the idle keep-alive connections pooled by s's
// upstream IDP providers, without touching storage, and reports whether s
// supported the operation. Only an implementation of Server that does not come
// from New can report false; the production type is checked at compile time.
//
// Use Close after stopping and draining a superseded server, even when its
// replacement shares storage. This function is only for live-safe pool draining.
//
// Safe to call on a server that is still serving: only idle connections are
// closed and in-flight requests are unaffected. See upstream.IdleConnectionCloser
// for the per-provider capability this delegates to, and for the
// caller-owned-client exemption.
//
// Scope: upstream HTTP pools only. A server configured with TrustedIssuers also
// holds one JWKS refresh worker pool per issuer; those are released by Close,
// not by this function — draining them would stop the background key refresh a
// still-serving server depends on, and this function is safe to call on a live
// server. Runner DCR re-check loops likewise stop only on Close, not here.
func CloseIdleConnections(s Server) bool {
	closer, ok := s.(idleConnectionCloser)
	if ok {
		closer.CloseIdleConnections()
	}
	return ok
}

// UpstreamCredentialsUpdater is the optional capability of a Server to
// replace an upstream provider's client registration while it serves. The
// Server returned by New implements it; see UpdateUpstreamClientCredentials.
type UpstreamCredentialsUpdater interface {
	UpdateUpstreamClientCredentials(name string, creds upstream.ClientCredentials) error
}

// UpdateUpstreamClientCredentials replaces the client registration the named
// upstream provider presents to its upstream, for an embedder that re-checks a
// DCR registration while the server runs. An empty name is the single unnamed
// upstream. It fails when s or the provider lacks the capability or the name
// is unknown; the provider keeps its previous client then.
func UpdateUpstreamClientCredentials(s Server, name string, creds upstream.ClientCredentials) error {
	updater, ok := s.(UpstreamCredentialsUpdater)
	if !ok {
		return errors.New("server cannot replace upstream client registrations")
	}
	return updater.UpdateUpstreamClientCredentials(name, creds)
}

// New creates a new OAuth authorization server and initializes the upstream
// identity-extraction modifiers before constructing providers.
// The storage parameter is required; its unwrapped backend must also implement
// storage.DCRCredentialStore. Use storage.NewMemoryStorage() for single-instance
// deployments or provide a distributed storage backend for production deployments.
//
// Storage is borrowed on both success and failure; the caller must close it
// after all servers and other users have stopped. Construction may already have
// written to storage when it fails; it releases any upstream pools and validator
// workers created by the server. Close releases only instance-owned resources.
// HTTP clients injected into upstream providers remain caller-owned; the caller
// is responsible for their connection pools and networking security policy.
//
// SPIFFE X.509 client authentication reads the client certificate from the TLS
// connection that reaches the handler (http.Request.TLS). The embedder must
// terminate TLS itself and request client certificates. Behind a TLS-terminating
// proxy X.509-SVID authentication is unavailable; use JWT-SVIDs instead.
// Identity is never read from forwarded headers such as X-Forwarded-Client-Cert.
// The authenticated client is whichever peer completes the TLS handshake, so TLS
// must reach the handler end to end from the workload. A proxy or gateway that
// opens its own TLS connection to the handler is authenticated as itself, so
// association principal patterns must not match proxy or gateway identities.
func New(ctx context.Context, cfg Config, stor storage.Storage) (Server, error) {
	upstream.RegisterModifiers()
	slog.Debug("creating new OAuth authorization server", "issuer", cfg.Issuer)
	srv, err := newServer(ctx, cfg, stor)
	if err != nil {
		return nil, err
	}
	return srv, nil
}
