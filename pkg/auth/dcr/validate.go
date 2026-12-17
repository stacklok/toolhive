// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package dcr

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"github.com/stacklok/toolhive/pkg/networking"
	"github.com/stacklok/toolhive/pkg/oauthproto"
	"github.com/stacklok/toolhive/pkg/oauthproto/oautherr"
)

// registrationProbeTimeout bounds the request that checks a cached
// registration, so an unresponsive upstream delays resolution by at most this
// long before the cached registration is used as-is.
const registrationProbeTimeout = 10 * time.Second

// authorizationProbeBodyLimit caps how much of an authorization endpoint's
// direct error response the probe reads to find an RFC 6749 error code. An
// error object is a few hundred bytes; anything larger is a page, not a
// verdict. The body is never logged.
const authorizationProbeBodyLimit = 16 << 10

// authorizationProbeRejectionCodes are the RFC 6749 error codes a direct
// (non-redirected) authorization response may carry when the server could
// not validate client_id or redirect_uri. invalid_request is included because
// §4.1.2.1 names no code for that case and servers report an unregistered
// redirect_uri that way (a 2026 vendor incident did exactly this), while a
// valid client with a malformed request would be answered by redirect.
var authorizationProbeRejectionCodes = map[string]struct{}{
	"invalid_client":      {},
	"unauthorized_client": {},
	"invalid_request":     {},
}

// authorizationProbeErrorCodePattern bounds what the probe is willing to
// repeat from a server's error code in its own error and logs.
var authorizationProbeErrorCodePattern = regexp.MustCompile(`^[a-z_]{1,40}$`)

// ClientProbeStatus is the upstream authorization server's verdict on an
// OAuth client probed via ProbeClientAuthorizationEndpoint or
// ProbeClientTokenEndpoint.
type ClientProbeStatus int

const (
	// ClientProbeUnverified means the probe was skipped, failed to reach the
	// upstream, or received a response that could not be classified as a
	// definitive verdict.
	ClientProbeUnverified ClientProbeStatus = iota
	// ClientProbeLive means the upstream recognized or authenticated the
	// probed client.
	ClientProbeLive
	// ClientProbeRejected means the upstream explicitly rejected the probed
	// client (for example invalid_client, unauthorized_client, or a direct
	// authorization-endpoint invalid_request).
	ClientProbeRejected
)

// String returns a human-readable name for the probe verdict.
func (s ClientProbeStatus) String() string {
	switch s {
	case ClientProbeUnverified:
		return "unverified"
	case ClientProbeLive:
		return "live"
	case ClientProbeRejected:
		return "rejected"
	default:
		return fmt.Sprintf("ClientProbeStatus(%d)", int(s))
	}
}

// ClientProbeResult holds the structured outcome of probing an upstream OAuth
// authorization or token endpoint for a client.
//
// ErrorCode is populated only when the upstream returned a structured RFC 6749
// error code matching ^[a-z_]{1,40}$; raw response bodies and error_description
// values are never stored in ClientProbeResult or returned errors. HTTPStatus
// is 0 when no HTTP response was received (for example on input validation,
// transport failure, or redirect refusal).
type ClientProbeResult struct {
	Status     ClientProbeStatus
	ErrorCode  string // Sanitized RFC 6749 error code (matching ^[a-z_]{1,40}$), empty if none/invalid
	HTTPStatus int    // Upstream HTTP status code, 0 if no HTTP response was received
}

// AuthorizationProbeRequest configures a standalone authorization-endpoint
// client probe via ProbeClientAuthorizationEndpoint.
type AuthorizationProbeRequest struct {
	// AuthorizationEndpoint is the upstream OAuth authorization endpoint URL.
	// HTTPS is required unless the host is loopback.
	AuthorizationEndpoint string

	// ClientID is the OAuth client identifier to probe. Required.
	ClientID string

	// RedirectURI is the redirect URI registered for the client. Required.
	RedirectURI string

	// Scopes are optional OAuth scopes to include in the authorization request.
	Scopes []string

	// AllowPrivateIPs permits dialing private, loopback, or link-local IP
	// addresses when contacting AuthorizationEndpoint.
	AllowPrivateIPs bool

	// ServerSuppliedEndpoint selects the strict server-supplied SSRF dial
	// policy, under which private, loopback, and link-local addresses are
	// allowed only when AllowPrivateIPs is true.
	//
	// The zero value (false) mirrors Request.ServerSuppliedEndpoints and uses
	// the operator-configured host-scoped policy, which permits loopback hosts
	// and honors INSECURE_DISABLE_URL_VALIDATION. Callers MUST set this to true
	// whenever AuthorizationEndpoint came from discovery metadata, a remote MCP
	// server, or any untrusted/non-operator source.
	ServerSuppliedEndpoint bool

	// ProxyFromEnvironment routes the probe through the forward proxy named by
	// HTTP(S)_PROXY / NO_PROXY. It has no effect when ServerSuppliedEndpoint is
	// true: a proxy resolves the destination itself, so it is never used for
	// an endpoint the operator did not configure.
	ProxyFromEnvironment bool

	// CAFilePath is an optional path to a PEM CA bundle added to system roots.
	CAFilePath string

	// Timeout bounds the probe HTTP request. When zero, defaults to 10s.
	// Negative values are rejected.
	Timeout time.Duration
}

// TokenProbeRequest configures a standalone token-endpoint client probe via
// ProbeClientTokenEndpoint.
type TokenProbeRequest struct {
	// TokenEndpoint is the upstream OAuth token endpoint URL.
	// HTTPS is required unless the host is loopback.
	TokenEndpoint string

	// ClientID is the OAuth client identifier to probe. Required.
	ClientID string

	// ClientSecret is the client secret for confidential clients
	// (client_secret_basic / client_secret_post). Ignored for public clients
	// (TokenEndpointAuthMethod == "none"). Never included in returned errors,
	// results, or logs.
	ClientSecret string

	// RedirectURI is the redirect URI included in the token exchange request.
	RedirectURI string

	// TokenEndpointAuthMethod selects how client credentials are presented:
	// "client_secret_basic", "client_secret_post", or "none". Other methods
	// (such as "private_key_jwt") cannot be probed and return
	// ClientProbeUnverified.
	TokenEndpointAuthMethod string

	// AllowPrivateIPs permits dialing private, loopback, or link-local IP
	// addresses when contacting TokenEndpoint.
	AllowPrivateIPs bool

	// ServerSuppliedEndpoint selects the strict server-supplied SSRF dial
	// policy, under which private, loopback, and link-local addresses are
	// allowed only when AllowPrivateIPs is true.
	//
	// The zero value (false) mirrors Request.ServerSuppliedEndpoints and uses
	// the operator-configured host-scoped policy, which permits loopback hosts
	// and honors INSECURE_DISABLE_URL_VALIDATION. Callers MUST set this to true
	// whenever TokenEndpoint came from discovery metadata, a remote MCP server,
	// or any untrusted/non-operator source.
	ServerSuppliedEndpoint bool

	// ProxyFromEnvironment routes the probe through the forward proxy named by
	// HTTP(S)_PROXY / NO_PROXY. It has no effect when ServerSuppliedEndpoint is
	// true: a proxy resolves the destination itself, so it is never used for
	// an endpoint the operator did not configure.
	ProxyFromEnvironment bool

	// CAFilePath is an optional path to a PEM CA bundle added to system roots.
	CAFilePath string

	// Timeout bounds the probe HTTP request. When zero, defaults to 10s.
	// Negative values are rejected.
	Timeout time.Duration
}

// ProbeClientAuthorizationEndpoint sends an authorization request for
// req.ClientID without following redirects (http.ErrUseLastResponse) and
// without sending any client credentials, reading only the first HTTP response
// hop up to a bounded body limit.
//
// Classification rules (RFC 6749 §4.1.2.1):
//   - 2xx or 3xx: ClientProbeLive (the server recognized the client and
//     redirected or rendered login/consent).
//   - Direct 400, 401, or 403 with a JSON RFC 6749 error object whose "error"
//     code is invalid_client, unauthorized_client, or invalid_request:
//     ClientProbeRejected with ErrorCode and HTTPStatus populated.
//   - Everything else (other 4xx, HTML/non-JSON bodies, other valid RFC 6749
//     error codes, 5xx, 429, transport failures): ClientProbeUnverified. When
//     a direct 400/401/403 carries another valid RFC 6749 error code matching
//     ^[a-z_]{1,40}$, Result.ErrorCode is populated.
//
// Return contract: err is non-nil only when Result.Status is
// ClientProbeUnverified (including input validation, SSRF, and transport
// errors) and is always nil for ClientProbeLive and ClientProbeRejected. Raw
// upstream response bodies and error_description values are never included in
// the returned result, error, or logs.
func ProbeClientAuthorizationEndpoint(ctx context.Context, req *AuthorizationProbeRequest) (ClientProbeResult, error) {
	if req == nil {
		return ClientProbeResult{Status: ClientProbeUnverified}, errors.New("dcr: authorization probe request is required")
	}
	if req.Timeout < 0 {
		return ClientProbeResult{Status: ClientProbeUnverified}, errors.New("dcr: timeout must not be negative")
	}
	if req.ClientID == "" {
		return ClientProbeResult{Status: ClientProbeUnverified}, errors.New("dcr: client_id is required")
	}
	if req.RedirectURI == "" {
		return ClientProbeResult{Status: ClientProbeUnverified}, errors.New("dcr: redirect_uri is required")
	}

	client, err := newProbeHTTPClient(
		req.AuthorizationEndpoint,
		"authorization_endpoint",
		req.AllowPrivateIPs,
		req.ServerSuppliedEndpoint,
		req.ProxyFromEnvironment,
		req.CAFilePath,
	)
	if err != nil {
		return ClientProbeResult{Status: ClientProbeUnverified}, fmt.Errorf("dcr: build authorization endpoint client: %w", err)
	}
	// A redirect is the "known client" answer; read it, do not follow it.
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}

	probeURL, err := authorizationProbeURL(req.AuthorizationEndpoint, req.ClientID, req.RedirectURI, req.Scopes)
	if err != nil {
		return ClientProbeResult{Status: ClientProbeUnverified}, err
	}

	timeout := req.Timeout
	if timeout == 0 {
		timeout = registrationProbeTimeout
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(probeCtx, http.MethodGet, probeURL, nil)
	if err != nil {
		return ClientProbeResult{Status: ClientProbeUnverified}, fmt.Errorf("dcr: authorization endpoint probe: %w", err)
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return ClientProbeResult{Status: ClientProbeUnverified},
			fmt.Errorf("dcr: authorization endpoint probe: %w", sanitizeURLError(err))
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, authorizationProbeBodyLimit))
		_ = resp.Body.Close()
	}()
	body, err := io.ReadAll(io.LimitReader(resp.Body, authorizationProbeBodyLimit))
	if err != nil {
		return ClientProbeResult{
			Status:     ClientProbeUnverified,
			HTTPStatus: resp.StatusCode,
		}, fmt.Errorf("dcr: authorization endpoint probe: read response: %w", sanitizeURLError(err))
	}

	status, errorCode := classifyAuthorizationProbe(resp.StatusCode, body)
	result := ClientProbeResult{
		Status:     status,
		ErrorCode:  errorCode,
		HTTPStatus: resp.StatusCode,
	}
	//nolint:gosec // G706: client_id is public metadata per RFC 7591.
	slog.Debug("dcr: authorization endpoint probe answered",
		"client_id", req.ClientID,
		"status", resp.StatusCode,
		"error_code", errorCode,
		"registration_live", status == ClientProbeLive,
		"registration_rejected", status == ClientProbeRejected,
	)
	if status != ClientProbeUnverified {
		return result, nil
	}
	if errorCode != "" {
		return result, fmt.Errorf("dcr: authorization endpoint answered HTTP %d (error %q)", resp.StatusCode, errorCode)
	}
	return result, fmt.Errorf("dcr: authorization endpoint answered HTTP %d", resp.StatusCode)
}

// ProbeClientTokenEndpoint redeems a random authorization code at
// req.TokenEndpoint using req.ClientID and (for confidential auth methods)
// req.ClientSecret. No token can be issued for the random code; servers that
// authenticate the client before validating the grant answer invalid_client
// when the client is rejected and invalid_grant when it is live.
//
// All HTTP redirects are refused so client credentials are never forwarded to
// another origin, and outbound connections pass through ToolHive's SSRF
// private-IP dial guard.
//
// Classification rules:
//   - invalid_grant (or a 2xx token response): ClientProbeLive.
//   - invalid_client (on a permanent non-5xx, non-429 response):
//     ClientProbeRejected with ErrorCode "invalid_client" and HTTPStatus.
//   - Everything else (other RFC 6749 error codes, 5xx, 429, HTML/non-OAuth
//     bodies, unsupported auth methods such as private_key_jwt, redirects,
//     timeouts, transport/SSRF errors): ClientProbeUnverified. When a permanent
//     response carries another valid RFC 6749 error code matching
//     ^[a-z_]{1,40}$, Result.ErrorCode is populated.
//
// Return contract: err is non-nil only when Result.Status is
// ClientProbeUnverified (including input validation, unsupported auth method,
// SSRF, redirect refusal, and transport errors) and is always nil for
// ClientProbeLive and ClientProbeRejected. Raw upstream response bodies,
// error_description values, and req.ClientSecret are never included in the
// returned result, error, or logs.
func ProbeClientTokenEndpoint(ctx context.Context, req *TokenProbeRequest) (ClientProbeResult, error) {
	if req == nil {
		return ClientProbeResult{Status: ClientProbeUnverified}, errors.New("dcr: token probe request is required")
	}
	if req.Timeout < 0 {
		return ClientProbeResult{Status: ClientProbeUnverified}, errors.New("dcr: timeout must not be negative")
	}
	if req.ClientID == "" {
		return ClientProbeResult{Status: ClientProbeUnverified}, errors.New("dcr: client_id is required")
	}
	authStyle, ok := probeAuthStyle(req.TokenEndpointAuthMethod, req.ClientSecret)
	if !ok {
		return ClientProbeResult{Status: ClientProbeUnverified}, errProbeUnsupportedAuthMethod
	}

	client, err := newProbeHTTPClient(
		req.TokenEndpoint,
		"token_endpoint",
		req.AllowPrivateIPs,
		req.ServerSuppliedEndpoint,
		req.ProxyFromEnvironment,
		req.CAFilePath,
	)
	if err != nil {
		return ClientProbeResult{Status: ClientProbeUnverified}, fmt.Errorf("dcr: build token endpoint client: %w", err)
	}
	// The request carries client credentials; never re-send them to another origin.
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return errProbeRedirectRefused
	}

	clientSecret := req.ClientSecret
	if req.TokenEndpointAuthMethod == oauthproto.TokenEndpointAuthMethodNone {
		clientSecret = ""
	}
	cfg := &oauth2.Config{
		ClientID:     req.ClientID,
		ClientSecret: clientSecret,
		Endpoint:     oauth2.Endpoint{TokenURL: req.TokenEndpoint, AuthStyle: authStyle},
		RedirectURL:  req.RedirectURI,
	}

	timeout := req.Timeout
	if timeout == 0 {
		timeout = registrationProbeTimeout
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	probeCtx = context.WithValue(probeCtx, oauth2.HTTPClient, client)
	_, err = cfg.Exchange(probeCtx, rand.Text(), oauth2.VerifierOption(rand.Text()+rand.Text()))

	result := classifyProbe(err)
	//nolint:gosec // G706: client_id is public metadata per RFC 7591.
	slog.Debug("dcr: token endpoint probe answered",
		"client_id", req.ClientID,
		"status", result.HTTPStatus,
		"error_code", result.ErrorCode,
		"registration_live", result.Status == ClientProbeLive,
		"registration_rejected", result.Status == ClientProbeRejected,
	)
	if result.Status != ClientProbeUnverified {
		return result, nil
	}
	return result, sanitizeTokenProbeError(err, result)
}

// errProbeRedirectRefused stops the token-endpoint probe from following a
// redirect, which would re-send the client credentials to another origin.
var errProbeRedirectRefused = errors.New("dcr: token endpoint returned a redirect; refusing to follow")

// errProbeUnsupportedAuthMethod reports a client whose token endpoint auth
// method the probe cannot authenticate with.
var errProbeUnsupportedAuthMethod = errors.New("dcr: token endpoint auth method cannot be probed")

// errProbeDisabled reports that the caller configured ProbeNone, so the cached
// registration is used without asking the upstream.
var errProbeDisabled = errors.New("dcr: registration probe disabled by configuration")

// verifyCachedRegistration asks the upstream whether it still recognises the
// cached client, using the strategy req.RegistrationProbe selects. An
// upstream can drop a registration that the resolver still caches: RFC 7591
// lets client_secret_expires_at be 0 while the server evicts idle clients
// anyway (a ToolHive auth server does exactly this), or it can lose its
// client storage. The browser is the only party that sees the resulting
// authorize error, so the resolver must ask.
//
// ProbeTokenEndpoint (the default) is verifyViaTokenEndpoint;
// ProbeAuthorizationEndpoint is verifyViaAuthorizationEndpoint. Each returns
// ClientProbeUnverified for every outcome that is not a verdict (transport
// failures, 5xx, rate limiting, shapes the strategy cannot read), and callers
// then keep the cached registration so an unreachable upstream never blocks
// startup. ProbeNone returns ClientProbeUnverified with errProbeDisabled
// without contacting the upstream.
//
// The returned error is non-nil only for an unverified status and says why;
// it never carries the upstream's response body (see probeErrorAttrs).
func verifyCachedRegistration(ctx context.Context, req *Request, cached *Resolution) (ClientProbeResult, error) {
	switch probe := req.RegistrationProbe.effective(); probe {
	case ProbeTokenEndpoint:
		return verifyViaTokenEndpoint(ctx, req, cached)
	case ProbeAuthorizationEndpoint:
		return verifyViaAuthorizationEndpoint(ctx, req, cached)
	case ProbeNone:
		return ClientProbeResult{Status: ClientProbeUnverified}, errProbeDisabled
	default:
		// validateResolveInputs rejects unknown values before resolution starts.
		return ClientProbeResult{Status: ClientProbeUnverified}, fmt.Errorf("dcr: unknown registration probe %q", string(probe))
	}
}

// verifyViaTokenEndpoint delegates to ProbeClientTokenEndpoint for a cached
// registration. The configured token endpoint wins over the cached one,
// mirroring applyExplicitEndpointOverrides, so a tampered cached endpoint
// cannot receive the client secret when the operator configured the endpoint.
func verifyViaTokenEndpoint(ctx context.Context, req *Request, cached *Resolution) (ClientProbeResult, error) {
	tokenEndpoint, operatorSupplied := req.TokenEndpoint, true
	if tokenEndpoint == "" {
		tokenEndpoint = cached.TokenEndpoint
		operatorSupplied = networking.AuthorityMatchesAny(tokenEndpoint, req.DiscoveryURL, req.RegistrationEndpoint)
	}
	return ProbeClientTokenEndpoint(ctx, &TokenProbeRequest{
		TokenEndpoint:           tokenEndpoint,
		ClientID:                cached.ClientID,
		ClientSecret:            cached.ClientSecret,
		RedirectURI:             cached.RedirectURI,
		TokenEndpointAuthMethod: cached.TokenEndpointAuthMethod,
		AllowPrivateIPs:         req.AllowPrivateIPs,
		ServerSuppliedEndpoint:  req.ServerSuppliedEndpoints || !operatorSupplied,
		ProxyFromEnvironment:    req.ProxyFromEnvironment,
		CAFilePath:              req.CAFilePath,
	})
}

// verifyViaAuthorizationEndpoint delegates to ProbeClientAuthorizationEndpoint
// for a cached registration. The configured authorization endpoint wins over
// the cached one, mirroring verifyViaTokenEndpoint.
func verifyViaAuthorizationEndpoint(ctx context.Context, req *Request, cached *Resolution) (ClientProbeResult, error) {
	authzEndpoint, operatorSupplied := req.AuthorizationEndpoint, true
	if authzEndpoint == "" {
		authzEndpoint = cached.AuthorizationEndpoint
		operatorSupplied = networking.AuthorityMatchesAny(authzEndpoint, req.DiscoveryURL, req.RegistrationEndpoint)
	}
	redirectURI := cached.RedirectURI
	if redirectURI == "" {
		var err error
		if redirectURI, err = resolveUpstreamRedirectURI(req.RedirectURI, req.Issuer); err != nil {
			return ClientProbeResult{Status: ClientProbeUnverified}, fmt.Errorf("dcr: authorization endpoint probe: %w", err)
		}
	}
	return ProbeClientAuthorizationEndpoint(ctx, &AuthorizationProbeRequest{
		AuthorizationEndpoint:  authzEndpoint,
		ClientID:               cached.ClientID,
		RedirectURI:            redirectURI,
		Scopes:                 req.Scopes,
		AllowPrivateIPs:        req.AllowPrivateIPs,
		ServerSuppliedEndpoint: req.ServerSuppliedEndpoints || !operatorSupplied,
		ProxyFromEnvironment:   req.ProxyFromEnvironment,
		CAFilePath:             req.CAFilePath,
	})
}

// authorizationProbeURL builds the probe's authorization request URL,
// preserving any query the configured endpoint already carries (some
// providers key tenants that way).
func authorizationProbeURL(endpoint, clientID, redirectURI string, scopes []string) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", fmt.Errorf("dcr: parse authorization endpoint: %w", err)
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("state", rand.Text())
	q.Set("code_challenge", oauth2.S256ChallengeFromVerifier(rand.Text()+rand.Text()))
	q.Set("code_challenge_method", "S256")
	if len(scopes) > 0 {
		q.Set("scope", strings.Join(scopes, " "))
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// sanitizeProbeErrorCode returns code if it matches the safe RFC 6749 error
// code pattern (^[a-z_]{1,40}$), or "" otherwise.
func sanitizeProbeErrorCode(code string) string {
	if !authorizationProbeErrorCodePattern.MatchString(code) {
		return ""
	}
	return code
}

// classifyAuthorizationProbe maps the authorization endpoint's first response
// to a ClientProbeStatus; see ProbeClientAuthorizationEndpoint for the rules.
// The second result is the RFC 6749 error code found in a direct error
// response, filtered through authorizationProbeErrorCodePattern, or "".
func classifyAuthorizationProbe(statusCode int, body []byte) (ClientProbeStatus, string) {
	if statusCode >= http.StatusOK && statusCode < http.StatusBadRequest {
		return ClientProbeLive, ""
	}
	switch statusCode {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden:
	default:
		return ClientProbeUnverified, ""
	}
	var errResp struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &errResp) != nil {
		return ClientProbeUnverified, ""
	}
	errorCode := sanitizeProbeErrorCode(errResp.Error)
	if errorCode == "" {
		return ClientProbeUnverified, ""
	}
	if _, rejected := authorizationProbeRejectionCodes[errorCode]; rejected {
		return ClientProbeRejected, errorCode
	}
	return ClientProbeUnverified, errorCode
}

// probeErrorAttrs renders why a probe was unverified as structured log
// attributes. When the upstream returned an HTTP response (result.HTTPStatus != 0),
// it emits structured "error_code" and "status" attributes without any raw body.
// Otherwise (transport failures, refused redirects, unusable endpoints), it
// passes err through SanitizeErrorForLog, which strips userinfo, query, and
// fragment components from embedded http(s) and redis(s) URLs.
func probeErrorAttrs(result ClientProbeResult, err error) []any {
	if result.HTTPStatus != 0 {
		return []any{"error_code", result.ErrorCode, "status", result.HTTPStatus}
	}
	return []any{"error", SanitizeErrorForLog(err)}
}

// probeAuthStyle maps a token endpoint auth method onto the oauth2 client's
// auth style. It reports false for methods the probe cannot use
// (private_key_jwt needs a signed assertion) and for secret-based methods
// whose secret is missing.
func probeAuthStyle(authMethod, clientSecret string) (oauth2.AuthStyle, bool) {
	switch authMethod {
	case oauthproto.TokenEndpointAuthMethodClientSecretBasic:
		return oauth2.AuthStyleInHeader, clientSecret != ""
	case oauthproto.TokenEndpointAuthMethodClientSecretPost:
		return oauth2.AuthStyleInParams, clientSecret != ""
	case oauthproto.TokenEndpointAuthMethodNone:
		return oauth2.AuthStyleInParams, true
	default:
		return oauth2.AuthStyleAutoDetect, false
	}
}

// newProbeHTTPClient builds the guarded client for a probe against endpoint,
// validated under label. It reuses the resolver's SSRF policy
// (newGuardedDCRClient); callers set CheckRedirect for their strategy.
func newProbeHTTPClient(
	endpoint, label string, allowPrivateIPs, serverSupplied, proxyFromEnvironment bool, caFilePath string,
) (*http.Client, error) {
	if err := validateUpstreamEndpointURL(endpoint, label); err != nil {
		return nil, err
	}
	host, err := hostFromURL(endpoint)
	if err != nil {
		return nil, err
	}
	return newGuardedDCRClient(host, allowPrivateIPs, serverSupplied, proxyFromEnvironment, caFilePath)
}

// classifyProbe turns the token-endpoint probe's exchange error into a
// ClientProbeResult. Only a structured RFC 6749 error code is a verdict;
// transient shapes (5xx, 429, non-OAuth bodies) and transport errors are
// unverified.
func classifyProbe(err error) ClientProbeResult {
	if err == nil {
		// The upstream issued tokens for a random code; the client is
		// authenticated, whatever else is wrong with that server.
		return ClientProbeResult{
			Status:     ClientProbeLive,
			HTTPStatus: http.StatusOK,
		}
	}
	retrieveErr, ok := errors.AsType[*oauth2.RetrieveError](err)
	if !ok {
		return ClientProbeResult{Status: ClientProbeUnverified}
	}
	httpStatus := 0
	if retrieveErr.Response != nil {
		httpStatus = retrieveErr.Response.StatusCode
	}
	if !oautherr.IsPermanentCredentialError(err) {
		return ClientProbeResult{
			Status:     ClientProbeUnverified,
			HTTPStatus: httpStatus,
		}
	}
	errorCode := sanitizeProbeErrorCode(retrieveErr.ErrorCode)
	switch errorCode {
	case "invalid_client":
		return ClientProbeResult{
			Status:     ClientProbeRejected,
			ErrorCode:  errorCode,
			HTTPStatus: httpStatus,
		}
	case "invalid_grant":
		return ClientProbeResult{
			Status:     ClientProbeLive,
			ErrorCode:  errorCode,
			HTTPStatus: httpStatus,
		}
	default:
		return ClientProbeResult{
			Status:     ClientProbeUnverified,
			ErrorCode:  errorCode,
			HTTPStatus: httpStatus,
		}
	}
}

// sanitizeTokenProbeError produces a safe error for an unverified token-endpoint
// probe without leaking raw upstream response bodies, error_description values,
// redirect target URLs, URL query/userinfo/fragment components, or client
// secrets, while preserving errors.Is / errors.As on underlying transport causes.
func sanitizeTokenProbeError(err error, result ClientProbeResult) error {
	if _, ok := errors.AsType[*oauth2.RetrieveError](err); ok {
		if result.ErrorCode != "" {
			return fmt.Errorf("dcr: token endpoint answered HTTP %d (error %q)", result.HTTPStatus, result.ErrorCode)
		}
		return fmt.Errorf("dcr: token endpoint answered HTTP %d", result.HTTPStatus)
	}
	if errors.Is(err, errProbeRedirectRefused) {
		return errProbeRedirectRefused
	}
	if oautherr.IsParseError(err) {
		return errors.New("dcr: token endpoint returned an unparsable response")
	}
	return fmt.Errorf("dcr: token endpoint probe: %w", sanitizeURLError(err))
}

// sanitizeURLError strips userinfo, query, and fragment components from a
// *url.Error's embedded URL while preserving the underlying Err for errors.Is
// and errors.As checks (for example context.DeadlineExceeded).
func sanitizeURLError(err error) error {
	urlErr, ok := errors.AsType[*url.Error](err)
	if !ok {
		return err
	}
	u, parseErr := url.Parse(urlErr.URL)
	if parseErr != nil {
		return &url.Error{Op: urlErr.Op, URL: "<redacted>", Err: urlErr.Err}
	}
	if u.User == nil && u.RawQuery == "" && u.Fragment == "" {
		return err
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return &url.Error{Op: urlErr.Op, URL: u.String(), Err: urlErr.Err}
}
