// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package obo implements the proxy-runtime middleware for the on-behalf-of
// (OBO) external auth type.
//
// Per request the middleware takes the OBO subject (assertion) token from the
// authenticated Identity that the authentication middleware placed in the
// request context, exchanges it through a cached Microsoft Entra on-behalf-of
// Exchanger for a backend-scoped token, sets Authorization: Bearer <backend
// token> on the upstream request, and calls the downstream handler. The
// subject comes from one of two Identity sources, selected by
// MiddlewareParameters.SubjectTokenProviderName: the inbound token the client
// presented (Identity.Token, the default) or a named upstream provider's token
// (Identity.UpstreamTokens[name], when an embedded auth server fronts the
// proxy). On a conditional-access or claims challenge it fails fast with a
// generic 403 and an audit record, and the downstream handler is not called.
//
// The package, together with pkg/auth/obo/entra, pkg/auth/obo/cache, and
// pkg/auth/obo/exchange, is kept free of controller-runtime, client-go, and the
// operator API types, because the proxyrunner links it. A test in this package
// enforces that.
package obo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/auth/obo/cache"
	"github.com/stacklok/toolhive/pkg/auth/obo/entra"
	"github.com/stacklok/toolhive/pkg/auth/obo/exchange"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

// MiddlewareType is the type identifier used in MiddlewareConfig.Type for
// OBO middleware. Matches the ExternalAuthType constant value "obo".
const MiddlewareType = "obo"

const (
	// authorizationHeader is the upstream header the exchanged backend token is
	// written to. bearerPrefix is its RFC 6750 scheme.
	authorizationHeader = "Authorization"
	bearerPrefix        = "Bearer "
)

// The handler's response bodies are intentionally generic: they are visible to
// any caller, so they must not disclose the provider error, the claims
// challenge, or any configuration detail.
const (
	// unauthorizedMessage is returned (401) when there is no authenticated
	// identity, no subject token on it, or the IdP rejected the subject token
	// (invalid_grant).
	unauthorizedMessage = "missing or invalid user token"

	// forbiddenMessage is returned (403) on a fail-fast conditional-access or
	// claims challenge.
	forbiddenMessage = "OBO token exchange denied"

	// badGatewayMessage is returned (502) when the proxy could not obtain a
	// backend token for a reason that is not the caller's fault: a
	// confidential-client misconfiguration (invalid_client), a transient IdP
	// failure, or an unclassified error.
	badGatewayMessage = "OBO token exchange unavailable"
)

// auditComponent identifies the OBO proxy middleware as the source component
// of the audit record.
const auditComponent = "toolhive-obo"

// CreateMiddleware is the OBO middleware factory registered in the runner's
// middleware factory map. It parses the MiddlewareParameters contract, reads
// the client secret from the named environment variable, builds the cached
// Entra Exchanger, and installs the middleware under the config's type name.
// It fails loudly at startup (returns an error, installs nothing) on malformed
// parameters or a missing secret rather than deferring the failure to the
// first request.
func CreateMiddleware(config *types.MiddlewareConfig, runner types.MiddlewareRunner) error {
	params, err := parseParameters(config.Parameters)
	if err != nil {
		return err
	}

	// The operator injects the secret value into the pod under this name; only
	// the name travels in the contract. The error names the env var (not its
	// value) so a missing injection is diagnosable.
	secret := os.Getenv(params.ClientSecretEnvVar)
	if secret == "" {
		return fmt.Errorf("obo middleware: client secret env var %q is empty or unset", params.ClientSecretEnvVar)
	}

	exchanger, err := NewCachedExchanger(params.TokenURL, params.ClientID, secret, params.CacheSkewSeconds)
	if err != nil {
		return fmt.Errorf("obo middleware: %w", err)
	}

	auditLogger, auditCloser, auditOn, err := openAudit(runner)
	if err != nil {
		return fmt.Errorf("obo middleware: %w", err)
	}
	mw := newMiddleware(exchanger, params.SubjectTokenProviderName, params.ExchangeTarget(), auditLogger, auditOn,
		withAuditIssuer(entra.IssuerFromTokenURL(params.TokenURL)), withAuditCloser(auditCloser))
	runner.AddMiddleware(config.Type, mw)
	return nil
}

// NewCachedExchanger builds the Entra on-behalf-of Exchanger for tokenURL and
// the confidential client, fronted by the per-user token cache. The proxy
// middleware and the vMCP strategy both build theirs here, so the same
// configuration behaves the same on both paths.
//
// cacheSkewSeconds overrides the cache's default expiry skew only when strictly
// positive; zero (unset, or a sub-second value truncated down) keeps the
// default. Building does no I/O.
func NewCachedExchanger(tokenURL, clientID, clientSecret string, cacheSkewSeconds int) (exchange.Exchanger, error) {
	exchanger, err := entra.NewFromTokenURL(tokenURL, clientID, clientSecret, nil)
	if err != nil {
		return nil, fmt.Errorf("build entra exchanger: %w", err)
	}

	var opts []cache.Option
	if cacheSkewSeconds > 0 {
		opts = append(opts, cache.WithSkew(time.Duration(cacheSkewSeconds)*time.Second))
	}
	return cache.New(exchanger, opts...), nil
}

// middleware exchanges the authenticated user's token for a backend-scoped
// token on every request and presents it upstream as Authorization: Bearer.
type middleware struct {
	exchanger      exchange.Exchanger
	providerName   string
	exchangeTarget string
	auditLogger    *slog.Logger
	auditEnabled   bool
	// auditIssuer is the issuer of the tenant the exchange runs against, which
	// the event requires of an upstream_subject claim before it names the user
	// by it. auditCloser releases the audit log file the event is written to.
	auditIssuer string
	auditCloser io.Closer
	closeOnce   sync.Once
}

// middlewareOption configures a middleware beyond its required arguments.
type middlewareOption func(*middleware)

// withAuditIssuer sets the issuer an upstream_subject claim must carry.
func withAuditIssuer(issuer string) middlewareOption {
	return func(m *middleware) { m.auditIssuer = issuer }
}

// withAuditCloser sets what Close releases.
func withAuditCloser(closer io.Closer) middlewareOption {
	return func(m *middleware) { m.auditCloser = closer }
}

// AuditConfigured is implemented by the runner configuration that reports the
// run's audit configuration, the setting that adds its audit middleware to the
// chain. The runner's configuration type asserts at compile time that it
// implements it, so renaming the method cannot turn the middleware's audit
// event off without a build failure.
type AuditConfigured interface {
	GetAuditConfig() *audit.Config
}

// openAudit resolves where the middleware writes its audit event. The event is
// written when the runner has audit configured and the configuration's event
// filter (EventTypes, ExcludeEventTypes) lets it through, to the destination the
// audit middleware writes to: the configured log file, or stdout. A runner
// configuration that cannot report its audit configuration counts as not
// configured. The returned closer, nil unless a log file is open, releases it.
func openAudit(runner types.MiddlewareRunner) (*slog.Logger, io.Closer, bool, error) {
	reporter, ok := runner.GetConfig().(AuditConfigured)
	if !ok {
		return nil, nil, false, nil
	}
	cfg := reporter.GetAuditConfig()
	if cfg == nil || !cfg.ShouldAuditEvent(AuditEventType) {
		return nil, nil, false, nil
	}
	writer, err := cfg.GetLogWriter()
	if err != nil {
		return nil, nil, false, fmt.Errorf("open audit log: %w", err)
	}
	var closer io.Closer
	if cfg.LogFile != "" {
		closer, _ = writer.(io.Closer)
	}
	return audit.NewAuditLogger(writer), closer, true, nil
}

// newMiddleware constructs the middleware from an already-built Exchanger. An
// empty providerName selects the inbound-token source; a non-empty one selects
// that upstream provider's token. The middleware writes its audit event only
// when auditEnabled is set; a nil auditLogger gets the default JSON audit
// logger.
func newMiddleware(
	exchanger exchange.Exchanger, providerName, exchangeTarget string, auditLogger *slog.Logger, auditEnabled bool,
	opts ...middlewareOption,
) *middleware {
	if auditLogger == nil {
		auditLogger = audit.NewAuditLogger(nil)
	}
	m := &middleware{
		exchanger:      exchanger,
		providerName:   providerName,
		exchangeTarget: exchangeTarget,
		auditLogger:    auditLogger,
		auditEnabled:   auditEnabled,
	}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// Handler returns a MiddlewareFunction that performs the per-request OBO
// exchange. On success it sets Authorization: Bearer <backend token> and calls
// downstream; on failure it short-circuits with a generic 401, 403, or 502 and
// never calls downstream.
func (m *middleware) Handler() types.MiddlewareFunction {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// subjectToken writes the failure response itself when absent.
			userToken, ok := m.subjectToken(w, r)
			if !ok {
				return
			}

			backendToken, err := m.exchanger.Exchange(r.Context(), userToken, m.exchangeTarget)
			if err != nil {
				m.writeExchangeError(w, r, err)
				return
			}

			// Overwrite Authorization with the backend-scoped token so the raw
			// subject token never reaches the backend.
			r.Header.Set(authorizationHeader, bearerPrefix+backendToken)
			next.ServeHTTP(w, r)
		})
	}
}

// Close releases the audit log file, when the event is written to one. Only the
// first call releases it and reports its error; later calls return nil. The
// cache holds no resource that needs releasing (it runs no background goroutine
// beyond the per-exchange flight).
func (m *middleware) Close() error {
	if m.auditCloser == nil {
		return nil
	}
	var err error
	m.closeOnce.Do(func() { err = m.auditCloser.Close() })
	return err
}

// subjectToken resolves the OBO subject (assertion) from the request's
// authenticated Identity. Inbound mode uses Identity.Token; upstream-provider
// mode uses Identity.UpstreamTokens[name]. On failure it writes a 401 (with a
// Bearer challenge, see writeInvalidToken and writeUpstreamAuthRequired) and
// returns ok=false.
func (m *middleware) subjectToken(w http.ResponseWriter, r *http.Request) (string, bool) {
	identity, ok := auth.IdentityFromContext(r.Context())
	if !ok {
		writeInvalidToken(w)
		return "", false
	}

	if m.providerName != "" {
		token, ok := identity.UpstreamTokens[m.providerName]
		if !ok || token == "" {
			writeUpstreamAuthRequired(w)
			return "", false
		}
		return token, true
	}

	if identity.Token == "" {
		writeInvalidToken(w)
		return "", false
	}
	return identity.Token, true
}

// writeInvalidToken writes a 401 with an RFC 6750 WWW-Authenticate Bearer
// invalid_token challenge. RFC 9110 requires a challenge on every 401, and MCP
// clients read it to decide to re-authenticate. The challenge carries no
// resource_metadata parameter: the auth middleware builds that from the
// TokenValidator, which this middleware does not have.
func writeInvalidToken(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	http.Error(w, unauthorizedMessage, http.StatusUnauthorized)
}

// writeUpstreamAuthRequired writes a 401 with an RFC 6750 WWW-Authenticate
// Bearer challenge, signalling that the caller must re-authenticate with the
// upstream IdP so a provider token becomes available.
func writeUpstreamAuthRequired(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate",
		`Bearer error="invalid_token", error_description="upstream token is unavailable; re-authentication required"`)
	http.Error(w, unauthorizedMessage, http.StatusUnauthorized)
}

// writeExchangeError maps an exchange failure onto a generic HTTP response,
// without disclosing the provider error, the claims challenge, or any token or
// secret material. The conditional-access case also emits an audit record.
func (m *middleware) writeExchangeError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, entra.ErrInteractionRequired):
		// Fail fast on a conditional-access or claims challenge: record the
		// decision and return a generic 403. No interactive step-up and no
		// claims passthrough.
		m.auditInteractionRequired(r, err)
		http.Error(w, forbiddenMessage, http.StatusForbidden)

	case errors.Is(err, entra.ErrInvalidGrant):
		// The end-user token was rejected by the IdP (expired, malformed, or
		// not consented for this backend). In upstream-provider mode the
		// recovery is re-authenticating with the embedded auth server so a
		// fresh provider token is issued, the same challenge as a missing one.
		// That cures expiry, the common cause, but not missing consent: a
		// fresh token carries the same consent, so the client re-authenticates
		// and fails again. Entra reports both as invalid_grant, and telling
		// them apart would mean parsing its error description, so both get
		// the re-authentication challenge (documented in docs/middleware.md).
		slog.DebugContext(r.Context(), "obo: subject token rejected by identity provider")
		if m.providerName != "" {
			writeUpstreamAuthRequired(w)
		} else {
			writeInvalidToken(w)
		}

	case r.Context().Err() != nil &&
		(errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)):
		// The client (or its deadline) went away mid-exchange. Write no
		// response: a 502 would be a misleading 5xx for a request nobody is
		// waiting on. A context-shaped error on a request that is still live
		// (e.g. a timeout reaching the token endpoint) falls through to 502.
		slog.DebugContext(r.Context(), "obo: token exchange cancelled before completion")

	default:
		// invalid_client, a transient IdP failure, or an unclassified error.
		// Only *entra.ExchangeError detail is logged: its Error() composes
		// solely non-sensitive fields. Any other error is logged without its
		// message so no implementation can leak credential material here.
		var exErr *entra.ExchangeError
		if errors.As(err, &exErr) {
			slog.WarnContext(r.Context(), "obo: token exchange failed", "error", exErr.Error())
		} else {
			slog.WarnContext(r.Context(), "obo: token exchange failed with an unclassified error")
		}
		http.Error(w, badGatewayMessage, http.StatusBadGateway)
	}
}

// auditInteractionRequired emits the audit record for a fail-fast
// conditional-access or claims challenge, when audit is enabled.
func (m *middleware) auditInteractionRequired(r *http.Request, err error) {
	if !m.auditEnabled {
		return
	}
	identity, _ := auth.IdentityFromContext(r.Context())
	event := NewInteractionRequiredAuditEvent(
		audit.EventSource{Type: audit.SourceTypeNetwork, Value: clientAddr(r)},
		auditComponent, identity, m.exchangeTarget, err, WithExpectedIssuer(m.auditIssuer))
	event.LogTo(r.Context(), m.auditLogger, audit.LevelAudit)
}

// clientAddr returns the client's IP for the audit source, stripping the port
// from RemoteAddr when present.
func clientAddr(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// parseParameters unmarshals and validates the MiddlewareParameters contract.
// Unknown fields are tolerated so the contract can grow additively.
func parseParameters(raw json.RawMessage) (*MiddlewareParameters, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("obo middleware: parameters are required")
	}

	var p MiddlewareParameters
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("obo middleware: invalid parameters: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}
