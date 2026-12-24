// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package discovery provides authentication discovery utilities for detecting
// authentication requirements from remote servers.
//
// Supported Authentication Types:
// - OAuth 2.0 with PKCE (Proof Key for Code Exchange)
// - OIDC (OpenID Connect) discovery
// - Manual OAuth endpoint configuration
// - RFC 9728 Protected Resource Metadata
package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/oauth2"

	"github.com/stacklok/toolhive/pkg/auth/dcr"
	"github.com/stacklok/toolhive/pkg/auth/oauth"
	"github.com/stacklok/toolhive/pkg/networking"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// Default timeout constants for authentication operations
const (
	DefaultOAuthTimeout      = 5 * time.Minute
	DefaultHTTPTimeout       = 30 * time.Second
	DefaultAuthDetectTimeout = 10 * time.Second
	MaxRetryAttempts         = 3
	RetryBaseDelay           = 2 * time.Second
	MaxResponseBodyDrain     = 1 * 1024 * 1024 // 1 MB - limit response body draining to prevent resource exhaustion
)

// ErrResourceMismatch is returned by FetchResourceMetadata when the document's
// "resource" field is missing or does not match the expected protected resource
// identifier (RFC 9728 §3.3). Callers must treat this as a hard error rather
// than silently falling back to another discovery mechanism.
var ErrResourceMismatch = errors.New("resource metadata 'resource' does not match expected resource")

// ErrMissingResource wraps ErrResourceMismatch for the specific case where a
// protected resource metadata document omits the required "resource" field.
var ErrMissingResource = fmt.Errorf("%w: metadata missing required 'resource' field", ErrResourceMismatch)

// AuthInfo contains authentication information extracted from WWW-Authenticate header
type AuthInfo struct {
	Realm            string
	Type             string
	ResourceMetadata string
	Scope            string
	Error            string
	ErrorDescription string

	// ReachedPublicAddress reports that a connection made while detecting
	// these requirements went to an address that is not private, loopback or
	// link-local. Only DetectAuthenticationFromServer sets it. Callers that
	// relax the private-IP guard because networking.TargetIsPrivate classified
	// the configured host as internal must refuse to when this is true: that
	// classification comes from a separate DNS lookup whose answer the owner of
	// the name can change between the two lookups.
	ReachedPublicAddress bool
}

// AuthServerInfo contains information about a validated authorization server
type AuthServerInfo struct {
	Issuer                            string
	AuthorizationURL                  string
	TokenURL                          string
	RegistrationEndpoint              string
	ClientIDMetadataDocumentSupported bool
	ScopesSupported                   []string
	GrantTypesSupported               []string

	// ResponseIssuer is the issuer that authorization responses from
	// AuthorizationURL must name in their RFC 9207 iss parameter. It is Issuer
	// whenever this document may speak for Issuer (see responseIssuer), and
	// otherwise the URL the document was fetched from.
	ResponseIssuer string

	// AuthorizationResponseIssParameterSupported is the RFC 9207 metadata
	// flag: the server sends iss in every authorization response.
	AuthorizationResponseIssParameterSupported bool
}

// Config holds configuration for authentication discovery
type Config struct {
	Timeout               time.Duration
	TLSHandshakeTimeout   time.Duration
	ResponseHeaderTimeout time.Duration
	EnablePOSTDetection   bool // Whether to try POST requests for detection
}

// DefaultDiscoveryConfig returns a default discovery configuration
func DefaultDiscoveryConfig() *Config {
	return &Config{
		Timeout:               DefaultAuthDetectTimeout,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		EnablePOSTDetection:   true,
	}
}

// newDetectionClient builds the HTTP client used to probe a target server for
// WWW-Authenticate. The remote MCP server is untrusted, so it refuses
// cross-host / scheme-downgrade redirects to prevent the server driving the
// host into an SSRF (CWE-918). Extracted so the pool bounds
// networking.SetIdleConnBounds applies stay unit-testable.
func newDetectionClient(config *Config) *http.Client {
	transport := &http.Transport{
		TLSHandshakeTimeout:   config.TLSHandshakeTimeout,
		ResponseHeaderTimeout: config.ResponseHeaderTimeout,
	}
	networking.SetIdleConnBounds(transport)
	return &http.Client{
		Timeout:       config.Timeout,
		Transport:     transport,
		CheckRedirect: networking.SameHostRedirectPolicy(),
	}
}

// DetectAuthenticationFromServer attempts to detect authentication requirements from the target server
func DetectAuthenticationFromServer(ctx context.Context, targetURI string, config *Config) (*AuthInfo, error) {
	if config == nil {
		config = DefaultDiscoveryConfig()
	}

	// Create a context with timeout for auth detection
	detectCtx, cancel := context.WithTimeout(ctx, config.Timeout)
	defer cancel()

	// Record where the detection requests actually connected; see
	// AuthInfo.ReachedPublicAddress.
	var peers peerRecorder
	detectCtx = httptrace.WithClientTrace(detectCtx, &httptrace.ClientTrace{GotConn: peers.gotConn})

	authInfo, err := detectAuthentication(detectCtx, targetURI, config)
	if authInfo != nil {
		authInfo.ReachedPublicAddress = peers.reachedPublic.Load()
	}
	return authInfo, err
}

// peerRecorder notes whether any connection it is told about went to an
// address that is not private. Its gotConn method is an httptrace GotConn
// hook; the detection requests may run on several connections.
type peerRecorder struct {
	reachedPublic atomic.Bool
}

func (p *peerRecorder) gotConn(info httptrace.GotConnInfo) {
	if !remoteAddrIsPrivate(info.Conn) {
		p.reachedPublic.Store(true)
	}
}

// remoteAddrIsPrivate reports whether conn's peer is an internal TCP address
// (networking.IsInternalIP). Anything else, including a non-TCP peer, counts as
// public so the private-IP exception is not granted on an unknown address.
// newDetectionClient sets no HTTP proxy, so the peer is the target itself.
func remoteAddrIsPrivate(conn net.Conn) bool {
	addr, ok := conn.RemoteAddr().(*net.TCPAddr)
	return ok && networking.IsInternalIP(addr.IP)
}

// detectAuthentication probes targetURI for authentication requirements.
func detectAuthentication(detectCtx context.Context, targetURI string, config *Config) (*AuthInfo, error) {
	// Make a test request to the target server to see if it returns WWW-Authenticate.
	client := newDetectionClient(config)

	// First try a GET request
	authInfo, err := detectAuthWithRequest(detectCtx, client, targetURI, http.MethodGet, nil)
	if err != nil {
		return nil, err
	}
	if authInfo != nil {
		return authInfo, nil
	}

	// If no auth detected with GET and POST detection is enabled, try a POST request with JSON-RPC initialize
	// Some servers only return WWW-Authenticate on specific requests
	if config.EnablePOSTDetection {
		postBody := strings.NewReader(`{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}`)
		authInfo, err = detectAuthWithRequest(detectCtx, client, targetURI, http.MethodPost, postBody)
		if err != nil {
			return nil, err
		}
		if authInfo != nil {
			return authInfo, nil
		}
	}

	// NEW: Well-known URI fallback per MCP specification
	// When no WWW-Authenticate header found, try well-known URIs
	slog.Debug("No WWW-Authenticate header found, attempting well-known URI discovery")

	wellKnownAuthInfo, err := tryWellKnownDiscovery(detectCtx, client, targetURI)
	if err != nil {
		slog.Debug("Well-known URI discovery failed", "error", err)
		return nil, nil // Not an error, just no auth detected
	}

	if wellKnownAuthInfo != nil {
		slog.Debug("Discovered authentication via well-known URI")
		return wellKnownAuthInfo, nil
	}

	return nil, nil // No authentication required
}

// detectAuthWithRequest makes a specific HTTP request and checks for authentication requirements
func detectAuthWithRequest(
	ctx context.Context,
	client *http.Client,
	targetURI string,
	method string,
	body *strings.Reader,
) (*AuthInfo, error) {
	var req *http.Request
	var err error

	if body != nil {
		req, err = http.NewRequestWithContext(ctx, method, targetURI, body)
		if err != nil {
			return nil, fmt.Errorf("failed to create %s request: %w", method, err)
		}
		req.Header.Set("Content-Type", "application/json")
	} else {
		req, err = http.NewRequestWithContext(ctx, method, targetURI, nil)
		if err != nil {
			return nil, fmt.Errorf("failed to create %s request: %w", method, err)
		}
	}

	// #nosec G704 -- targetURI is server-controlled; the client refuses cross-host and
	// HTTPS->HTTP redirects (networking.SameHostRedirectPolicy) to contain SSRF.
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to make %s request: %w", method, err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			slog.Debug("Failed to close response body", "error", err)
		}
	}()

	// Check if we got a 401 Unauthorized with WWW-Authenticate header
	if resp.StatusCode == http.StatusUnauthorized {
		wwwAuth := resp.Header.Get("WWW-Authenticate")
		if wwwAuth != "" {
			return ParseWWWAuthenticate(wwwAuth)
		}
	}

	return nil, nil
}

// buildWellKnownURI constructs a well-known URI for OAuth Protected Resource metadata
// per RFC 9728 Section 3.1 and MCP specification
func buildWellKnownURI(parsedURL *url.URL, endpointSpecific bool) string {
	baseURL := url.URL{
		Scheme: parsedURL.Scheme,
		Host:   parsedURL.Host,
	}

	if endpointSpecific && parsedURL.Path != "" && parsedURL.Path != "/" {
		// Endpoint-specific: /.well-known/oauth-protected-resource/<original-path>
		// Remove leading slash from original path to avoid double slashes
		cleanPath := strings.TrimPrefix(parsedURL.Path, "/")
		baseURL.Path = path.Join(oauthproto.WellKnownOAuthResourcePath, cleanPath)
	} else {
		// Root-level: /.well-known/oauth-protected-resource
		baseURL.Path = oauthproto.WellKnownOAuthResourcePath
	}

	return baseURL.String()
}

// checkWellKnownURIExists returns true if a well-known URI is accessible and returns application/json
// Per RFC 9728, protected resource metadata MUST be queried using HTTP GET and MUST return application/json
func checkWellKnownURIExists(ctx context.Context, client *http.Client, uri string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		//nolint:gosec // G706: uri is from server endpoint discovery
		slog.Debug("Failed to create GET request", "uri", uri, "error", err)
		return false
	}

	req.Header.Set("Accept", "application/json")

	// #nosec G704 -- uri is server-controlled; the client refuses cross-host and
	// HTTPS->HTTP redirects (networking.SameHostRedirectPolicy) to contain SSRF.
	resp, err := client.Do(req)
	if err != nil {
		//nolint:gosec // G706: uri is from server endpoint discovery
		slog.Debug("Failed to check well-known URI", "uri", uri, "error", err)
		return false
	}
	defer func() {
		// Drain and close response body to enable connection reuse
		// Limit draining to MaxResponseBodyDrain to prevent resource exhaustion from large responses
		_, _ = io.CopyN(io.Discard, resp.Body, MaxResponseBodyDrain)
		_ = resp.Body.Close()
	}()

	// RFC 9728 requires 200 OK status code - metadata endpoints must be publicly accessible
	if resp.StatusCode != http.StatusOK {
		return false
	}

	// RFC 9728 requires Content-Type to be application/json
	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	if !strings.Contains(contentType, "application/json") {
		//nolint:gosec // G706: content type from server response is safe to log
		slog.Debug("Well-known URI returned unexpected content type",
			"uri", uri, "content_type", contentType)
		return false
	}

	return true
}

// tryWellKnownDiscovery attempts to discover authentication requirements via well-known URIs
// per MCP specification Section: Protected Resource Metadata Discovery Requirements.
// Tries endpoint-specific path first, then root-level path.
func tryWellKnownDiscovery(ctx context.Context, client *http.Client, targetURI string) (*AuthInfo, error) {
	parsedURL, err := url.Parse(targetURI)
	if err != nil {
		return nil, fmt.Errorf("invalid target URI: %w", err)
	}

	// Build well-known URIs to try (in priority order per MCP spec)
	wellKnownURIs := []string{
		// 1. Endpoint-specific: /.well-known/oauth-protected-resource/<path>
		buildWellKnownURI(parsedURL, true),
		// 2. Root-level: /.well-known/oauth-protected-resource
		buildWellKnownURI(parsedURL, false),
	}

	// Try each well-known URI in order
	for _, wellKnownURI := range wellKnownURIs {
		//nolint:gosec // G706: well-known URIs are built from server endpoint
		slog.Debug("Trying well-known URI", "uri", wellKnownURI)

		// Check if the URI exists before attempting to fetch
		if !checkWellKnownURIExists(ctx, client, wellKnownURI) {
			//nolint:gosec // G706: well-known URIs are built from server endpoint
			slog.Debug("Well-known URI not found", "uri", wellKnownURI)
			continue
		}

		// URI exists - return AuthInfo with ResourceMetadata set
		// Downstream handler will use FetchResourceMetadata to get the actual metadata
		//nolint:gosec // G706: well-known URIs are built from server endpoint
		slog.Debug("Found well-known URI", "uri", wellKnownURI)
		return &AuthInfo{
			Type:             "OAuth",
			ResourceMetadata: wellKnownURI,
		}, nil
	}

	return nil, nil // No well-known metadata found
}

// ParseWWWAuthenticate parses the WWW-Authenticate header to extract authentication information
// Supports multiple authentication schemes and complex header formats
func ParseWWWAuthenticate(header string) (*AuthInfo, error) {
	// Trim whitespace and handle empty headers
	header = strings.TrimSpace(header)
	if header == "" {
		return nil, fmt.Errorf("empty WWW-Authenticate header")
	}

	// Check for OAuth/Bearer authentication
	// Note: We don't split by comma because Bearer parameters can contain commas in quoted values
	if params, ok := cutAuthScheme(header, "Bearer"); ok {
		authInfo := &AuthInfo{Type: "Bearer"}
		parseWWWAuthenticateParams(authInfo, params, true)
		return authInfo, nil
	}

	// Check for OAuth-specific schemes
	if params, ok := cutAuthScheme(header, "OAuth"); ok {
		authInfo := &AuthInfo{Type: "OAuth"}
		parseWWWAuthenticateParams(authInfo, params, false)
		return authInfo, nil
	}

	// Currently only OAuth-based authentication is supported
	// Basic and Digest authentication are not implemented
	if strings.HasPrefix(header, "Basic") || strings.HasPrefix(header, "Digest") {
		//nolint:gosec // G706: auth scheme name (Basic/Digest) is safe to log
		slog.Debug("Unsupported authentication scheme", "header", header)
		return nil, fmt.Errorf("unsupported authentication scheme: %s", strings.Split(header, " ")[0])
	}

	return nil, fmt.Errorf("no supported authentication type found in header: %s", header)
}

// cutAuthScheme reports whether header starts with the given authentication
// scheme and returns the parameters that follow it. Scheme names are
// case-insensitive (RFC 9110 Section 11.1).
func cutAuthScheme(header, scheme string) (string, bool) {
	if len(header) < len(scheme) || !strings.EqualFold(header[:len(scheme)], scheme) {
		return "", false
	}
	return strings.TrimSpace(header[len(scheme):]), true
}

func parseWWWAuthenticateParams(authInfo *AuthInfo, params string, includeErrors bool) {
	if params == "" {
		return
	}
	authInfo.Realm = ExtractParameter(params, "realm")
	authInfo.ResourceMetadata = ExtractParameter(params, "resource_metadata")
	authInfo.Scope = ExtractParameter(params, "scope")
	if includeErrors {
		authInfo.Error = ExtractParameter(params, "error")
		authInfo.ErrorDescription = ExtractParameter(params, "error_description")
	}
}

// DeriveIssuerFromURL attempts to derive the OAuth issuer from the remote URL using general patterns
func DeriveIssuerFromURL(remoteURL string) string {
	// Parse the URL to extract the domain
	parsedURL, err := url.Parse(remoteURL)
	if err != nil {
		slog.Debug("Failed to parse remote URL", "error", err)
		return ""
	}

	host := parsedURL.Hostname()
	if host == "" {
		return ""
	}

	// Append port if explicitly present in the original URL
	port := parsedURL.Port()
	if port != "" {
		host = fmt.Sprintf("%s:%s", host, port)
	}

	// For localhost, preserve the original scheme (HTTP or HTTPS)
	// This supports local development and testing scenarios
	scheme := networking.HttpsScheme
	if networking.IsLocalhost(host) && parsedURL.Scheme != "" {
		scheme = parsedURL.Scheme
	}

	// General pattern: use the domain as the issuer
	// This works for most OAuth providers that use their domain as the issuer
	issuer := fmt.Sprintf("%s://%s", scheme, host)

	//nolint:gosec // G706: derived issuer URL is from server configuration
	slog.Debug("Derived issuer from URL", "remote_url", remoteURL, "issuer", issuer)
	return issuer
}

// ExtractParameter extracts a parameter value from an authentication header.
// Handles both quoted and unquoted values according to RFC 2617 and RFC 6750,
// matching parameter names only outside double-quoted values and at parameter
// boundaries (start of string or after a comma or whitespace).
func ExtractParameter(params, paramName string) string {
	if paramName == "" {
		return ""
	}

	idx := findParameterIndex(params, paramName)
	if idx == -1 {
		return ""
	}

	// Extract the value after the equals sign
	valueStart := idx + len(paramName) + 1
	if valueStart >= len(params) {
		return ""
	}

	remainder := params[valueStart:]

	// Check if the value is quoted
	if strings.HasPrefix(remainder, `"`) {
		// Find the closing quote
		endIdx := 1
		for endIdx < len(remainder) {
			if remainder[endIdx] == '"' && (endIdx == 1 || remainder[endIdx-1] != '\\') {
				// Found unescaped closing quote
				value := remainder[1:endIdx]
				// Unescape any escaped quotes
				value = strings.ReplaceAll(value, `\"`, `"`)
				return value
			}
			endIdx++
		}
		// No closing quote found, return empty
		return ""
	}

	// Unquoted value - find the end (comma, space, or end of string)
	endIdx := 0
	for endIdx < len(remainder) {
		if remainder[endIdx] == ',' || remainder[endIdx] == ' ' {
			break
		}
		endIdx++
	}

	return strings.TrimSpace(remainder[:endIdx])
}

// findParameterIndex locates the starting index of paramName+"=" in params,
// ignoring occurrences inside double-quoted values and requiring paramName to
// appear at the start of params or immediately after a comma or whitespace.
func findParameterIndex(params, paramName string) int {
	searchStr := paramName + "="
	inQuotes := false
	escaped := false

	for i := 0; i < len(params); i++ {
		ch := params[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuotes {
			switch ch {
			case '\\':
				escaped = true
			case '"':
				inQuotes = false
			}
			continue
		}
		if ch == '"' {
			inQuotes = true
			continue
		}
		if (i == 0 || params[i-1] == ',' || params[i-1] == ' ' || params[i-1] == '\t') &&
			strings.HasPrefix(params[i:], searchStr) {
			return i
		}
	}
	return -1
}

// DeriveIssuerFromRealm attempts to derive the OAuth issuer from the realm parameter
// According to RFC 8414, the issuer MUST be a URL using the "https" scheme with no query or fragment
func DeriveIssuerFromRealm(realm string) string {
	if realm == "" {
		return ""
	}

	// Check if realm is already a valid HTTPS URL
	parsedURL, err := url.Parse(realm)
	if err != nil {
		slog.Debug("Realm is not a valid URL", "error", err)
		return ""
	}

	// RFC 8414: The issuer identifier MUST be a URL using the "https" scheme
	// with no query or fragment components
	if parsedURL.Scheme != "https" && !networking.IsLocalhost(parsedURL.Host) {
		slog.Debug("Realm is not using HTTPS scheme", "realm", realm)
		return ""
	}

	// Normalize the path to prevent path traversal attacks
	if parsedURL.Path != "" {
		// Clean the path to resolve . and .. elements
		cleanPath := path.Clean(parsedURL.Path)
		// Ensure the path doesn't escape the root
		if !strings.HasPrefix(cleanPath, "/") {
			cleanPath = "/" + cleanPath
		}
		parsedURL.Path = cleanPath
	}

	if parsedURL.RawQuery != "" || parsedURL.Fragment != "" {
		slog.Debug("Realm contains query or fragment components", "realm", realm)
		// Remove query and fragment to make it a valid issuer
		parsedURL.RawQuery = ""
		parsedURL.Fragment = ""
	}

	issuer := parsedURL.String()
	//nolint:gosec // G706: realm is from WWW-Authenticate header of configured remote
	slog.Debug("Derived issuer from realm", "realm", realm, "issuer", issuer)
	return issuer
}

// OAuthFlowConfig contains configuration for performing OAuth flows
type OAuthFlowConfig struct {
	ClientID             string
	ClientSecret         string //nolint:gosec // G117: field legitimately holds sensitive data
	AuthorizeURL         string // Manual OAuth endpoint (optional)
	TokenURL             string // Manual OAuth endpoint (optional)
	RegistrationEndpoint string // Manual registration endpoint (optional)
	Scopes               []string
	CallbackPort         int
	Timeout              time.Duration
	SkipBrowser          bool
	Resource             string // RFC 8707 resource indicator (optional)
	OAuthParams          map[string]string
	ScopeParamName       string // Override scope query parameter name (e.g., "user_scope" for Slack)

	// AllowPrivateIPs permits the Dynamic Client Registration calls (discovery
	// fetch and registration POST) to reach private/loopback/link-local
	// addresses. Callers set it from networking.TargetIsPrivate on the remote
	// target, and clear it when detection reached a public address
	// (AuthInfo.ReachedPublicAddress). When ToolHive is pointed at a private
	// remote the upstream IdP may legitimately be private too, so its DCR
	// calls must be allowed; otherwise they are guarded to contain SSRF
	// (CWE-918). This mirrors the blockPrivateIPs decision the flow already
	// applies to its other discovery fetches. Defaults to false (guarded).
	AllowPrivateIPs bool

	// TokenEndpointTrusted reports that the token endpoint's authority was
	// supplied by the operator — configured directly, or named by the
	// operator-configured issuer's own metadata document. It permits
	// private/loopback dialing of the token endpoint; the zero value is the
	// guarded posture. Never set it for an endpoint whose authority a remote
	// MCP server chose.
	TokenEndpointTrusted bool

	// IssuerTrusted reports that the issuer URL came from operator
	// configuration rather than from the remote MCP server's WWW-Authenticate
	// realm / resource metadata.
	IssuerTrusted bool

	// AutoAddedOfflineAccess reports that the caller automatically appended
	// offline_access to Scopes (rather than the operator or server requesting
	// it explicitly). When true and a DCR server returns a non-empty scope list
	// omitting offline_access (RFC 7591 §3.2.1), handleDynamicRegistration
	// drops only offline_access from Scopes, leaving all other scopes intact.
	AutoAddedOfflineAccess bool

	// ResponseIssuer is the issuer that authorization responses from
	// AuthorizeURL must name in their RFC 9207 iss parameter, so that a code
	// another authorization server issued is never sent to TokenURL. Empty
	// disables the check (operator-pinned endpoints without an issuer). When
	// the flow's endpoints are instead discovered from the issuer, the verified
	// discovery document supplies it.
	ResponseIssuer string

	// ResponseIssuerRequired refuses an authorization response without iss.
	// Set it when ResponseIssuer's metadata advertises
	// authorization_response_iss_parameter_supported.
	ResponseIssuerRequired bool

	// DCR renewal metadata — populated by handleDynamicRegistration and threaded
	// into OAuthFlowResult so callers can persist the data for RFC 7592 operations.
	SecretExpiry            time.Time // zero means the secret never expires
	RegistrationAccessToken string    //nolint:gosec // G117: field legitimately holds sensitive data
	RegistrationClientURI   string
	TokenEndpointAuthMethod string
	RegisteredCallbackPort  int
}

// OAuthFlowResult contains the result of an OAuth flow
type OAuthFlowResult struct {
	TokenSource oauth2.TokenSource
	Config      *oauth.Config

	// Token details for persistence across restarts
	AccessToken  string //nolint:gosec // G117: field legitimately holds sensitive data
	RefreshToken string //nolint:gosec // G117: field legitimately holds sensitive data
	Expiry       time.Time

	// DCR client credentials for persistence (obtained during Dynamic Client Registration)
	ClientID     string
	ClientSecret string //nolint:gosec // G117: field legitimately holds sensitive data

	// DCR renewal metadata (RFC 7591 §3.2.1 / RFC 7592).
	// SecretExpiry is zero when the provider did not issue an expiring secret.
	// RegistrationAccessToken and RegistrationClientURI are empty when the
	// provider does not support RFC 7592 management operations.
	SecretExpiry            time.Time
	RegistrationAccessToken string //nolint:gosec // G117: field legitimately holds sensitive data
	RegistrationClientURI   string
	TokenEndpointAuthMethod string
	RegisteredCallbackPort  int
}

func shouldDynamicallyRegisterClient(config *OAuthFlowConfig) bool {
	return config.ClientID == "" && config.ClientSecret == ""
}

// PerformOAuthFlow performs an OAuth authentication flow with the given configuration
func PerformOAuthFlow(ctx context.Context, issuer string, config *OAuthFlowConfig) (*OAuthFlowResult, error) {
	slog.Debug("Starting OAuth authentication flow", "issuer", issuer)

	if config == nil {
		return nil, fmt.Errorf("OAuth flow config cannot be nil")
	}

	// Resolve port availability before registration. DCR clients allow port fallback
	// because the actual port is registered after selection. Pre-registered and CIMD
	// clients require the configured port to be available as-is — it is already
	// published in their IdP application or metadata document redirect URI.
	if shouldDynamicallyRegisterClient(config) {
		// For dynamic registration, we can allow fallback to alternative ports
		// since we can register the client with the actual port we'll use
		port, err := networking.FindOrUsePort(config.CallbackPort)
		if err != nil {
			return nil, fmt.Errorf("failed to find available port: %w", err)
		}

		if port != config.CallbackPort {
			slog.Warn("Specified auth callback port is unavailable", "requested_port", config.CallbackPort, "actual_port", port)
		}
		config.CallbackPort = port
	} else {
		// For pre-registered clients and CIMD, use strict port checking.
		// The port is either configured in the IdP app or baked into the
		// redirect URI in the hosted metadata document.
		if !networking.IsAvailable(config.CallbackPort) {
			return nil, fmt.Errorf(
				"specified auth callback port %d is not available - please choose a different port or ensure it's not in use",
				config.CallbackPort,
			)
		}
	}

	// Handle dynamic client registration if needed
	if shouldDynamicallyRegisterClient(config) {
		if err := handleDynamicRegistration(ctx, issuer, config); err != nil {
			return nil, err
		}
	}

	// Create OAuth configuration
	oauthConfig, err := createOAuthConfig(ctx, issuer, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create OAuth config: %w", err)
	}

	// Create and execute OAuth flow
	return newOAuthFlow(ctx, oauthConfig, config)
}

// handleDynamicRegistration handles the dynamic client registration process.
//
// Persistence model (option (b) from #5219): the resolver runs against an
// in-memory dcr.CredentialStore for the duration of a single CLI
// invocation, so within one PerformOAuthFlow call concurrent goroutines
// share the singleflight (proving the inherited "singleflight
// deduplication" property). Cross-invocation persistence is handled
// outside the resolver by pkg/auth/remote/handler.go, which reads
// CachedClientID / CachedClientSecretRef before this code path runs and
// short-circuits to a refresh-token flow when a usable cached client
// exists.
//
// One consequence of option (b) is that the resolver's RFC 7591 §3.2.1
// expiry-driven refetch does NOT participate in the CLI's cross-invocation
// persistence loop: each PerformOAuthFlow call builds a fresh in-memory store,
// so a cached entry from a previous invocation never reaches the resolver.
// Cross-invocation client-secret expiry is handled instead by the remote
// handler, which consults CachedSecretExpiry and renews through RFC 7592 before
// cached credentials are used.
//
// Wrapping the remote handler's secretProvider into a dcr.CredentialStore
// adapter (option (a)) would close that loop and is the natural follow-up;
// it was rejected here as out-of-scope churn for sub-issue 4b.
func handleDynamicRegistration(ctx context.Context, issuer string, config *OAuthFlowConfig) error {
	discoveredDoc, err := getDiscoveryDocument(ctx, issuer, config)
	if err != nil {
		return fmt.Errorf("failed to discover registration endpoint: %w", err)
	}

	// Check if the provider supports Dynamic Client Registration before
	// invoking the resolver. The CLI-flag hint below is intentional: this
	// function is CLI-facing (pkg/auth/discovery is not a protocol-level
	// package) and the flags named here are the correct fallback for
	// operators who need to supply credentials manually. The
	// protocol-neutral version of this message lives in
	// pkg/oauthproto.handleHTTPResponse for the HTTP 404/405/501 paths.
	if discoveredDoc.RegistrationEndpoint == "" {
		return fmt.Errorf("this provider does not support Dynamic Client Registration (DCR). " +
			"Please configure OAuth client credentials using --remote-auth-client-id and --remote-auth-client-secret flags, " +
			"or register a client manually with the provider")
	}

	resolution, err := resolveDCRCredentials(ctx, issuer, config, discoveredDoc)
	if err != nil {
		return err
	}

	// Update config with registered client credentials. The remote handler
	// at pkg/auth/remote/handler.go reads ClientID / ClientSecret off
	// OAuthFlowResult and persists them into CachedClientID /
	// CachedClientSecretRef for the next invocation.
	config.ClientID = resolution.ClientID
	config.ClientSecret = resolution.ClientSecret

	// RFC 7591 §3.2.1 permits the authorization server to register the client
	// with a narrower scope than requested (for example dropping offline_access).
	// When ToolHive itself auto-appended offline_access and the registration
	// response explicitly lists registered scopes without it, drop only the
	// auto-added offline_access so the authorization request does not fail with
	// invalid_scope. Other scopes (operator-configured, challenge, PRM) are
	// preserved verbatim because some servers only echo default scopes in the
	// registration response while still accepting additional scopes on /authorize.
	if config.AutoAddedOfflineAccess && len(resolution.Scopes) > 0 && !slices.Contains(resolution.Scopes, "offline_access") {
		if narrowed := removeScope(config.Scopes, "offline_access"); len(narrowed) < len(config.Scopes) {
			slog.Debug("Authorization server omitted auto-added offline_access from registered scopes; removing it",
				"requested", config.Scopes, "registered", resolution.Scopes, "effective", narrowed)
			config.Scopes = narrowed
		}
	}

	// Surface the resolved authorization / token endpoints to the OAuth
	// flow. The resolver returns the endpoints it used for registration
	// (caller-supplied if specified, discovered otherwise), so
	// downstream OAuth-config construction can rely on these fields
	// being populated.
	if resolution.AuthorizationEndpoint != "" {
		config.AuthorizeURL = resolution.AuthorizationEndpoint
	}
	if resolution.TokenEndpoint != "" {
		// A registration response — or the metadata document behind it — can name
		// a token endpoint on any authority. Trust survives only while the new
		// authority is one the operator already named (CWE-918); this can clear
		// the flag but never set it.
		if !networking.AuthorityMatchesAny(resolution.TokenEndpoint, config.TokenURL, issuer) {
			config.TokenEndpointTrusted = false
		}
		config.TokenURL = resolution.TokenEndpoint
	}

	// Store DCR renewal metadata for RFC 7592 operations.
	// A zero ClientSecretExpiresAt means the secret never expires (RFC 7591 §3.2.1).
	config.SecretExpiry = resolution.ClientSecretExpiresAt
	config.RegistrationAccessToken = resolution.RegistrationAccessToken
	config.RegistrationClientURI = resolution.RegistrationClientURI
	config.TokenEndpointAuthMethod = resolution.TokenEndpointAuthMethod
	config.RegisteredCallbackPort = config.CallbackPort

	if resolution.RegistrationAccessToken != "" {
		slog.Debug("DCR response includes registration access token for RFC 7592 operations")
	}

	return nil
}

// resolveDCRCredentials routes the CLI-flow DCR registration through the
// shared pkg/auth/dcr resolver, inheriting its singleflight deduplication,
// S256 PKCE gating, RFC 7591 §3.2.1 expiry-driven refetch, bearer-token
// transport with redirect refusal, and panic recovery.
//
// The redirect URI is a loopback per RFC 8252 §7.3 — this is the CLI's
// existing public-client model, and PublicClient=true tells the resolver
// to register with token_endpoint_auth_method=none and to refuse when
// S256 PKCE is not advertised (rather than silently downgrading).
//
// Discovery fetch — multi-URL fallback. oauthproto.FetchAuthorizationServerMetadata
// tries the three well-known URL forms defined by RFC 8414 §3.1 and OIDC
// Discovery in priority order: RFC 8414 path-insertion
// (scheme://host/.well-known/oauth-authorization-server/{path}), OIDC
// issuer-suffix ({issuer}/.well-known/openid-configuration), and bare
// RFC 8414 (scheme://host/.well-known/oauth-authorization-server). Using
// this function rather than constructing a single OIDC URL ensures that
// authorization servers with non-root issuer paths whose metadata lives
// at the path-insertion URL are correctly reached (fixes #5356).
// The fetched code_challenge_methods_supported is forwarded to the
// resolver via dcr.Request so the S256 PKCE gate fires without a
// second discovery round-trip inside the resolver.
//
// Threading code_challenge_methods_supported through AuthServerInfo (and
// updating every caller of ValidateAndDiscoverAuthServer) would eliminate
// this fetch on the pre-discovered path and is a natural follow-up.
func resolveDCRCredentials(
	ctx context.Context,
	issuer string,
	config *OAuthFlowConfig,
	discoveredDoc *oauthproto.OIDCDiscoveryDocument,
) (*dcr.Resolution, error) {
	redirectURI := fmt.Sprintf("http://localhost:%d/callback", config.CallbackPort)

	// dcr.Request.Issuer carries the caller's logical scope for cache
	// keying. The CLI flow has no separate logical issuer of its own, so
	// it deliberately reuses the upstream's issuer URL here. This is
	// safe because the resolver's cache key is (Issuer, UpstreamID,
	// RedirectURI, ScopesHash) and the CLI always supplies an explicit
	// loopback RedirectURI per RFC 8252 §7.3 — even if a future
	// embedded-authserver upstream happened to share Issuer with a CLI
	// invocation, the distinct RedirectURI keeps the cache keys apart.
	// UpstreamID (derived by the resolver from the RegistrationEndpoint set
	// below, or a DiscoveryURL) further distinguishes distinct upstreams.
	// See the Issuer field doc on dcr.Request for the wider semantics.
	req := &dcr.Request{
		Issuer:                issuer,
		RedirectURI:           redirectURI,
		Scopes:                config.Scopes,
		AuthorizationEndpoint: discoveredDoc.AuthorizationEndpoint,
		TokenEndpoint:         discoveredDoc.TokenEndpoint,
		PublicClient:          true,
		// Carry the flow's private-IP decision so DCR shares the same SSRF
		// posture as the flow's other discovery fetches; without this the DCR
		// calls would always be guarded and a legitimately private upstream
		// would be refused. See OAuthFlowConfig.AllowPrivateIPs.
		AllowPrivateIPs: config.AllowPrivateIPs,
		// An operator-configured issuer is not server-supplied input; only a
		// realm or resource-metadata URL named by the remote MCP server is.
		ServerSuppliedEndpoints: !config.IssuerTrusted,
	}

	// Fetch AS metadata using the multi-URL fallback so non-root issuers
	// are correctly reached (see function-level doc). discoveredDoc.Issuer
	// is non-empty for every reachable caller; the else branch is
	// defence-in-depth for a future refactor that produces an empty-issuer
	// doc and preserves the pre-existing RegistrationEndpoint-direct path.
	if discoveredDoc.Issuer != "" {
		fullMeta, regEndpoint, metaErr := fetchDCRServerMetadata(ctx, discoveredDoc.Issuer, config)
		if metaErr != nil {
			return nil, metaErr
		}
		req.RegistrationEndpoint = regEndpoint
		req.CodeChallengeMethodsSupported = fullMeta.CodeChallengeMethodsSupported
	} else {
		req.RegistrationEndpoint = discoveredDoc.RegistrationEndpoint
	}

	store := dcr.NewInMemoryStore()
	defer func() {
		// Close is a no-op for this operation-scoped map. Keep the lifecycle
		// call explicit for callers of CloseableCredentialStore.
		if err := store.Close(); err != nil {
			slog.Debug("dcr: in-memory store close failed", "error", err)
		}
	}()

	resolution, err := dcr.ResolveCredentials(ctx, req, store)
	if err != nil {
		// Surface the structured error to the boundary log so operators
		// see one slog.Error record with the step / issuer / redirect_uri
		// attributes, then wrap with the CLI-facing prefix.
		dcr.LogStepError(issuer, err)
		return nil, fmt.Errorf("dynamic client registration failed: %w", err)
	}
	return resolution, nil
}

// fetchDCRServerMetadata fetches AS metadata for issuer using the same SSRF
// guard posture as pkg/auth/dcr's outbound calls (CWE-918), returning the
// metadata document and the resolved (or synthesised) registration endpoint.
func fetchDCRServerMetadata(
	ctx context.Context,
	issuer string,
	config *OAuthFlowConfig,
) (*oauthproto.AuthorizationServerMetadata, string, error) {
	// Guard this fetch the same way pkg/auth/dcr's own outbound calls are
	// guarded (CWE-918): issuer can be untrusted server input on some discovery
	// branches (see discoverIssuerAndScopes in pkg/auth/remote/handler.go), so
	// a nil client here would reopen the discovery-indirection and DNS-rebinding
	// vectors closed elsewhere. Which builder applies depends on who named the
	// issuer: an operator-configured one gets the host-scoped policy, a
	// server-supplied one the strict policy where localhost and
	// INSECURE_DISABLE_URL_VALIDATION cannot widen the private-IP gate.
	metaHost, parseErr := url.Parse(issuer)
	if parseErr != nil {
		return nil, "", fmt.Errorf("dynamic client registration failed: parse issuer for http client: %w", parseErr)
	}
	metaBuilder := func() *networking.HttpClientBuilder {
		if config.IssuerTrusted {
			return networking.NewHostScopedClientBuilder(metaHost.Host, config.AllowPrivateIPs, false)
		}
		return networking.NewServerSuppliedHostClientBuilder(metaHost.Host, config.AllowPrivateIPs, false)
	}()
	metaClient, clientErr := metaBuilder.
		WithDisableKeepAlives(true).
		Build()
	if clientErr != nil {
		return nil, "", fmt.Errorf("dynamic client registration failed: build metadata http client: %w", clientErr)
	}
	metaClient.CheckRedirect = networking.SameHostRedirectPolicy()

	fullMeta, metaErr := oauthproto.FetchAuthorizationServerMetadata(ctx, issuer, metaClient)
	if metaErr != nil && !errors.Is(metaErr, oauthproto.ErrRegistrationEndpointMissing) {
		return nil, "", fmt.Errorf("dynamic client registration failed: discover authorization server metadata: %w", metaErr)
	}
	if fullMeta == nil {
		// Contract violation guard — FetchAuthorizationServerMetadata
		// guarantees non-nil metadata alongside ErrRegistrationEndpointMissing.
		return nil, "", fmt.Errorf("dynamic client registration failed: authorization server metadata unexpectedly nil")
	}

	regEndpoint := fullMeta.RegistrationEndpoint
	if regEndpoint == "" {
		// Synthesise per nanobot/Hydra convention, mirroring the resolver's
		// own synthesiseRegistrationEndpoint for the DiscoveryURL branch.
		regEndpoint = (&url.URL{
			Scheme: metaHost.Scheme,
			Host:   metaHost.Host,
			Path:   strings.TrimRight(metaHost.Path, "/") + "/register",
		}).String()
	}
	return fullMeta, regEndpoint, nil
}

// getDiscoveryDocument retrieves the OIDC discovery document.
//
// The "pre-discovered" short-circuit synthesises a document from
// OAuthFlowConfig fields populated by earlier discovery in the remote
// handler (pkg/auth/remote/handler.go via ValidateAndDiscoverAuthServer).
// On that path the synthesised document carries only the endpoint URLs,
// NOT the server-capability fields (code_challenge_methods_supported,
// token_endpoint_auth_methods_supported, scopes_supported) — those
// remain at their zero values. resolveDCRCredentials handles this by
// re-issuing a discovery fetch through the resolver (see its doc for
// the rationale and trade-off).
func getDiscoveryDocument(
	ctx context.Context,
	issuer string,
	config *OAuthFlowConfig,
) (*oauthproto.OIDCDiscoveryDocument, error) {
	// If we already have the registration endpoint from earlier discovery, use it
	if config.RegistrationEndpoint != "" && config.AuthorizeURL != "" && config.TokenURL != "" {
		slog.Debug("Using pre-discovered OAuth endpoints for dynamic registration")
		return &oauthproto.OIDCDiscoveryDocument{
			AuthorizationServerMetadata: oauthproto.AuthorizationServerMetadata{
				Issuer:                issuer,
				AuthorizationEndpoint: config.AuthorizeURL,
				TokenEndpoint:         config.TokenURL,
				RegistrationEndpoint:  config.RegistrationEndpoint,
			},
		}, nil
	}

	// Fall back to discovering endpoints. This fetch precedes the DCR
	// registration this function's callers are about to perform, so it shares
	// the same private-IP policy (CWE-918) rather than defaulting to unguarded.
	doc, err := oauth.DiscoverOIDCEndpoints(ctx, issuer, !config.AllowPrivateIPs)
	if err != nil {
		return nil, err
	}
	// This fetch verified that issuer publishes doc (RFC 8414 section 3.3), so
	// its issuer is the one authorization responses must name (RFC 9207) for
	// the endpoints it supplies below. When the flow config already holds both
	// endpoints, the expectation set for them is kept. A pinned authorization
	// endpoint may front the issuer, so its advertisement does not make iss
	// required there (as in createOAuthConfig).
	if config.AuthorizeURL == "" || config.TokenURL == "" {
		config.ResponseIssuer = doc.Issuer
		config.ResponseIssuerRequired = doc.AuthorizationResponseIssParameterSupported && config.AuthorizeURL == ""
	}
	// As on the pre-discovered path above, endpoints already in the flow config
	// are kept and discovery only supplies the missing ones. The resolver hands
	// these back and handleDynamicRegistration writes them over the flow
	// config, so without this a pinned endpoint would be replaced here.
	if config.AuthorizeURL != "" {
		doc.AuthorizationEndpoint = config.AuthorizeURL
	}
	if config.TokenURL != "" {
		doc.TokenEndpoint = config.TokenURL
	}
	return doc, nil
}

// createOAuthConfig creates the OAuth configuration based on available endpoints.
//
// An endpoint the operator pinned (AuthorizeURL or TokenURL) is always used as
// is. When only one of them is pinned the other is discovered from the issuer,
// and the pinned one still replaces whatever discovery returned for it; that
// case keeps the OIDC branch's default scopes when none are configured.
func createOAuthConfig(ctx context.Context, issuer string, config *OAuthFlowConfig) (*oauth.Config, error) {
	// Check if we have OAuth endpoints configured
	if config.AuthorizeURL != "" && config.TokenURL != "" {
		slog.Debug("Using OAuth endpoints",
			"authorize_url", config.AuthorizeURL, "token_url", config.TokenURL)

		cfg, err := oauth.CreateOAuthConfigManual(
			config.ClientID,
			config.ClientSecret,
			config.AuthorizeURL,
			config.TokenURL,
			config.Scopes,
			true, // Enable PKCE by default for security
			config.CallbackPort,
			config.Resource,
			config.OAuthParams,
			config.ScopeParamName,
		)
		if err != nil {
			return nil, err
		}
		// The token URL here is the operator's own, so the flag carries over as-is.
		cfg.TokenEndpointTrusted = config.TokenEndpointTrusted
		cfg.Issuer = config.ResponseIssuer
		cfg.RequireIssParameter = config.ResponseIssuerRequired
		return cfg, nil
	}

	// A lone pinned endpoint gets the same URL check as two pinned ones get in
	// CreateOAuthConfigManual above.
	if config.AuthorizeURL != "" {
		if err := networking.ValidateEndpointURL(config.AuthorizeURL); err != nil {
			return nil, fmt.Errorf("invalid authorization URL: %w", err)
		}
	}
	if config.TokenURL != "" {
		if err := networking.ValidateEndpointURL(config.TokenURL); err != nil {
			return nil, fmt.Errorf("invalid token URL: %w", err)
		}
	}

	// Fall back to OIDC discovery
	slog.Debug("Using OIDC discovery")
	cfg, err := oauth.CreateOAuthConfigFromOIDC(
		ctx,
		issuer,
		config.ClientID,
		config.ClientSecret,
		config.Scopes,
		true, // Enable PKCE by default for security
		config.CallbackPort,
		config.Resource,
		!config.AllowPrivateIPs,
	)
	if err != nil {
		return nil, err
	}

	// A pinned endpoint wins over the discovered one. Before this, a token URL
	// pinned without an authorization URL was silently replaced by discovery.
	// The code still goes to the issuer's token endpoint (unless that is pinned
	// too), so iss is compared against the issuer. A pinned authorization
	// endpoint may front the issuer, though, so the issuer's advertisement
	// does not make iss required there.
	if config.AuthorizeURL != "" {
		cfg.AuthURL = config.AuthorizeURL
		cfg.RequireIssParameter = false
	}
	if config.TokenURL != "" {
		cfg.TokenURL = config.TokenURL
	}

	cfg.ScopeParamName = config.ScopeParamName
	// Unless pinned, cfg.TokenURL came out of the issuer's discovery document.
	// The issuer naming its own authority stays within the operator's decision
	// to configure it; naming any other authority does not (CWE-918).
	cfg.TokenEndpointTrusted = config.TokenEndpointTrusted &&
		networking.AuthorityMatchesAny(cfg.TokenURL, config.TokenURL, issuer)
	return cfg, nil
}

func newOAuthFlow(ctx context.Context, oauthConfig *oauth.Config, config *OAuthFlowConfig) (*OAuthFlowResult, error) {
	flow, err := oauth.NewFlow(oauthConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to create OAuth flow: %w", err)
	}

	// Create a context with timeout for the OAuth flow
	oauthTimeout := config.Timeout
	if oauthTimeout <= 0 {
		oauthTimeout = DefaultOAuthTimeout
	}

	oauthCtx, cancel := context.WithTimeout(ctx, oauthTimeout)
	defer cancel()

	// Start OAuth flow
	tokenResult, err := flow.Start(oauthCtx, config.SkipBrowser)
	if err != nil {
		if errors.Is(oauthCtx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("OAuth flow timed out after %v - user did not complete authentication", oauthTimeout)
		}
		return nil, fmt.Errorf("OAuth flow failed: %w", err)
	}

	slog.Debug("OAuth authentication successful")

	// Log token info (without exposing the actual token)
	if tokenResult.Claims != nil {
		if sub, ok := tokenResult.Claims["sub"].(string); ok {
			slog.Debug("Authenticated as subject", "sub", sub)
		}
		if email, ok := tokenResult.Claims["email"].(string); ok {
			slog.Debug("Authenticated with email", "email", email)
		}
	}

	source := flow.TokenSource()
	return buildOAuthFlowResult(source, oauthConfig, tokenResult, config), nil
}

func buildOAuthFlowResult(
	tokenSource oauth2.TokenSource,
	oauthConfig *oauth.Config,
	tokenResult *oauth.TokenResult,
	config *OAuthFlowConfig,
) *OAuthFlowResult {
	return &OAuthFlowResult{
		TokenSource:  tokenSource,
		Config:       oauthConfig,
		AccessToken:  tokenResult.AccessToken,
		RefreshToken: tokenResult.RefreshToken,
		Expiry:       tokenResult.Expiry,
		ClientID:     oauthConfig.ClientID,
		ClientSecret: oauthConfig.ClientSecret,
		// DCR renewal metadata — populated only when dynamic registration was performed.
		SecretExpiry:            config.SecretExpiry,
		RegistrationAccessToken: config.RegistrationAccessToken,
		RegistrationClientURI:   config.RegistrationClientURI,
		TokenEndpointAuthMethod: config.TokenEndpointAuthMethod,
		RegisteredCallbackPort:  config.RegisteredCallbackPort,
	}
}

// newResourceMetadataTransport builds the transport for RFC 9728 metadata
// fetches. The metadataURL is server-supplied, so the caller pairs it with a
// same-host redirect policy; when blockPrivateIPs is true it also refuses to
// dial private/loopback/link-local addresses on every hop (and disables
// keep-alive so a pooled connection cannot skip the per-dial check).
// Extracted so the pool bounds networking.SetIdleConnBounds applies stay
// unit-testable.
func newResourceMetadataTransport(blockPrivateIPs bool) *http.Transport {
	transport := &http.Transport{
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
	}
	networking.SetIdleConnBounds(transport)
	if blockPrivateIPs {
		transport.DialContext = networking.NewPrivateIPBlockingDialContext()
		transport.DisableKeepAlives = true
	}
	return transport
}

// FetchResourceMetadata fetches RFC 9728 protected-resource metadata from a
// server-supplied URL.
//
// The document's "resource" field must be non-empty, and when one or more
// non-empty expectedResources are provided it must match at least one of them
// per RFC 9728 §3.3 before the metadata is returned; a missing or non-matching
// resource returns an error wrapping ErrResourceMismatch.
//
// The metadataURL originates from untrusted remote-server discovery (the
// WWW-Authenticate resource_metadata parameter), so the client refuses
// cross-host and HTTPS->HTTP redirects (CWE-918). When blockPrivateIPs is true
// it additionally refuses to dial private/loopback/link-local addresses on
// every hop. Callers set blockPrivateIPs when the operator-configured target is
// public; when the operator deliberately targets an internal network it is
// false so legitimately-internal auth metadata stays reachable.
func FetchResourceMetadata(
	ctx context.Context,
	metadataURL string,
	blockPrivateIPs bool,
	expectedResources ...string,
) (*oauthproto.RFC9728AuthInfo, error) {
	if metadataURL == "" {
		return nil, fmt.Errorf("metadata URL is empty")
	}

	// Validate URL
	parsedURL, err := url.Parse(metadataURL)
	if err != nil {
		return nil, fmt.Errorf("invalid metadata URL: %w", err)
	}

	// RFC 9728: Must use HTTPS (except for localhost in development)
	if parsedURL.Scheme != "https" && parsedURL.Hostname() != "localhost" && parsedURL.Hostname() != "127.0.0.1" {
		return nil, fmt.Errorf("metadata URL must use HTTPS: %s", metadataURL)
	}

	transport := newResourceMetadataTransport(blockPrivateIPs)
	client := &http.Client{
		Timeout:       DefaultHTTPTimeout,
		Transport:     transport,
		CheckRedirect: networking.SameHostRedirectPolicy(),
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metadataURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Accept", "application/json")

	// #nosec G704 -- metadataURL is server-controlled; the client refuses cross-host and
	// HTTPS->HTTP redirects (networking.SameHostRedirectPolicy) to contain SSRF.
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch metadata: %w", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			slog.Debug("Failed to close response body", "error", err)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("metadata request failed with status %d", resp.StatusCode)
	}

	// Check content type
	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	if !strings.Contains(contentType, "application/json") {
		return nil, fmt.Errorf("unexpected content type: %s", contentType)
	}

	// Parse the metadata
	const maxResponseSize = 1024 * 1024 // 1MB limit
	var metadata oauthproto.RFC9728AuthInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseSize)).Decode(&metadata); err != nil {
		return nil, fmt.Errorf("failed to parse metadata: %w", err)
	}

	if err := validateResourceMetadata(parsedURL, &metadata, expectedResources); err != nil {
		return nil, err
	}

	return &metadata, nil
}

// validateResourceMetadata enforces RFC 9728 §3.3 on a parsed metadata document.
func validateResourceMetadata(
	parsedURL *url.URL,
	metadata *oauthproto.RFC9728AuthInfo,
	expectedResources []string,
) error {
	if metadata.Resource == "" {
		return ErrMissingResource
	}
	var targets []string
	for _, r := range expectedResources {
		if r != "" {
			targets = append(targets, r)
		}
	}
	allowRootMatch := isRootWellKnownResourceMetadataURL(parsedURL)
	if len(targets) > 0 && !matchesAnyExpectedResource(targets, metadata.Resource, allowRootMatch) {
		redactedTargets := make([]string, len(targets))
		for i, t := range targets {
			redactedTargets[i] = redactResourceURL(t)
		}
		return fmt.Errorf("%w: metadata resource %q does not match %v",
			ErrResourceMismatch, redactResourceURL(metadata.Resource), redactedTargets)
	}
	return nil
}

// redactResourceURL strips userinfo, path, query, and fragment from a resource
// URL before formatting it into errors or logs, preventing credentials embedded
// in a remote server's URL path or query string from leaking.
func redactResourceURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "<redacted>"
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
}

func isRootWellKnownResourceMetadataURL(u *url.URL) bool {
	return u != nil && strings.TrimSuffix(u.Path, "/") == "/.well-known/oauth-protected-resource"
}

func matchesAnyExpectedResource(expectedResources []string, metadataResource string, allowRootMatch bool) bool {
	for _, expected := range expectedResources {
		if resourceMatches(expected, metadataResource, allowRootMatch) {
			return true
		}
	}
	return false
}

// removeScope returns a copy of scopes with all occurrences of target removed,
// preserving order.
func removeScope(scopes []string, target string) []string {
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if s != target {
			out = append(out, s)
		}
	}
	return out
}

// resourceMatches reports whether metadataResource identifies expectedResource
// per RFC 9728 §3.3 and MCP canonical resource URI rules: scheme and host/port
// must match (normalizing case and default ports 80/443), metadataResource must
// not carry a fragment or ".." path segments, and paths must match (normalizing
// a single trailing slash). As a deliberate trade-off for host-wide root PRMs
// fetched from /.well-known/oauth-protected-resource, allowRootMatch permits an
// origin-only metadataResource (empty path) to cover subpaths on the same host.
func resourceMatches(expectedResource, metadataResource string, allowRootMatch bool) bool {
	expURL, expScheme, expHost, ok := parseResourceURL(expectedResource)
	if !ok {
		return false
	}
	metaURL, metaScheme, metaHost, ok := parseResourceURL(metadataResource)
	if !ok {
		return false
	}
	if metaURL.Fragment != "" || hasDotDotSegment(metaURL.Path) {
		return false
	}
	if expScheme != metaScheme || expHost != metaHost {
		return false
	}
	return resourcePathMatches(expURL, metaURL, allowRootMatch)
}

func parseResourceURL(raw string) (*url.URL, string, string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, "", "", false
	}
	scheme := strings.ToLower(u.Scheme)
	return u, scheme, normalizeResourceHost(scheme, u), true
}

func resourcePathMatches(expURL, metaURL *url.URL, allowRootMatch bool) bool {
	expPath := strings.TrimSuffix(expURL.Path, "/")
	metaPath := strings.TrimSuffix(metaURL.Path, "/")
	if metaURL.RawQuery != "" {
		return metaPath == expPath && metaURL.RawQuery == expURL.RawQuery
	}
	if metaPath == expPath {
		return true
	}
	return allowRootMatch && metaPath == ""
}

func normalizeResourceHost(scheme string, u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		if strings.Contains(host, ":") {
			return "[" + host + "]:" + port
		}
		return host + ":" + port
	}
	return host
}

func hasDotDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// ValidateAndDiscoverAuthServer attempts to validate if a URL is an authorization server
// and discover its actual issuer by fetching its metadata.
// This handles the case where the URL used to fetch metadata differs from the actual issuer
// (e.g., Stripe's case where https://mcp.stripe.com hosts metadata for https://marketplace.stripe.com)
//
// potentialIssuer is server-supplied, so the issuer its metadata claims is
// checked before authorization responses are expected to name it (see
// responseIssuer). When blockPrivateIPs is true the underlying discovery, and
// that check, refuse to dial private/loopback/link-local addresses (SSRF guard
// for server-supplied issuer URLs); callers pass false when the configured
// target is itself internal. For an operator-configured issuer use
// DiscoverConfiguredAuthServer.
func ValidateAndDiscoverAuthServer(ctx context.Context, potentialIssuer string, blockPrivateIPs bool) (*AuthServerInfo, error) {
	return discoverAuthServer(ctx, potentialIssuer, blockPrivateIPs,
		func(ctx context.Context, issuer string) ([]*oauthproto.OIDCDiscoveryDocument, error) {
			// The same discovery client and private-address policy as the
			// fetch of potentialIssuer's metadata; this one also requires the
			// documents to name issuer (RFC 8414 section 3.3).
			return oauth.DiscoverIssuerMetadata(ctx, issuer, blockPrivateIPs)
		})
}

// DiscoverConfiguredAuthServer fetches the metadata of an operator-configured
// issuer. The operator chose that URL, so the issuer its metadata names is
// taken as published, and no other server is contacted.
func DiscoverConfiguredAuthServer(ctx context.Context, issuer string) (*AuthServerInfo, error) {
	return discoverAuthServer(ctx, issuer, false, nil)
}

// discoverAuthServer fetches the metadata at potentialIssuer's well-known
// locations without checking its issuer claim. fetchClaimed is passed to
// responseIssuer; nil takes the claim as published.
func discoverAuthServer(
	ctx context.Context,
	potentialIssuer string,
	blockPrivateIPs bool,
	fetchClaimed claimedIssuerFetcher,
) (*AuthServerInfo, error) {
	// Use DiscoverActualIssuer which doesn't validate issuer match
	// This allows us to discover the real issuer even when it differs from the metadata URL
	doc, err := oauth.DiscoverActualIssuer(ctx, potentialIssuer, blockPrivateIPs)
	if err == nil && doc != nil && doc.Issuer != "" {
		// Found valid authorization server metadata, return the actual issuer and endpoints
		if doc.Issuer != potentialIssuer {
			slog.Debug("Discovered actual issuer", "issuer", doc.Issuer, "metadata_url", potentialIssuer)
		} else {
			slog.Debug("Validated authorization server", "issuer", potentialIssuer)
		}

		respIssuer, issParamSupported := responseIssuer(ctx, potentialIssuer, doc, fetchClaimed)
		return &AuthServerInfo{
			Issuer:                            doc.Issuer,
			AuthorizationURL:                  doc.AuthorizationEndpoint,
			TokenURL:                          doc.TokenEndpoint,
			RegistrationEndpoint:              doc.RegistrationEndpoint,
			ClientIDMetadataDocumentSupported: doc.ClientIDMetadataDocumentSupported,
			ScopesSupported:                   slices.Clone(doc.ScopesSupported),
			GrantTypesSupported:               slices.Clone(doc.GrantTypesSupported),
			ResponseIssuer:                    respIssuer,
			AuthorizationResponseIssParameterSupported: issParamSupported,
		}, nil
	}

	// If that fails, the URL might not be a valid authorization server
	return nil, fmt.Errorf("could not validate %s as an authorization server: %w", potentialIssuer, err)
}

// claimedIssuerFetcher fetches the metadata documents issuer publishes at its
// own well-known locations, leaving out any that names another issuer.
type claimedIssuerFetcher func(ctx context.Context, issuer string) ([]*oauthproto.OIDCDiscoveryDocument, error)

// responseIssuer returns the issuer that authorization responses from doc's
// endpoints must name in iss (RFC 9207), for a document fetched from the
// well-known locations of metadataURL without checking its issuer claim, and
// whether that issuer's metadata advertises
// authorization_response_iss_parameter_supported.
//
// The claim doc.Issuer is believed when it is metadataURL itself
// (oauthproto.IssuersEqual), so that the document came from that issuer's own
// well-known location. Otherwise it is believed only when one of the claimed
// issuer's own metadata documents, fetched with fetchClaimed, names exactly the
// same authorization and token endpoints, so the document is a copy of it
// (servers that republish their authorization server's metadata on their own
// origin). The flag then comes from the issuer's own documents, not the copy,
// which may be stale. Without that,
// any server could name another authorization server as its issuer, keep a
// token endpoint of its own (on its host, or under another path of the
// issuer's host), and receive the codes that server issues; responses must
// then name metadataURL instead, with the flag doc advertises. A nil
// fetchClaimed takes the claim as published (operator-configured issuer).
func responseIssuer(
	ctx context.Context,
	metadataURL string,
	doc *oauthproto.OIDCDiscoveryDocument,
	fetchClaimed claimedIssuerFetcher,
) (string, bool) {
	if fetchClaimed == nil || oauthproto.IssuersEqual(metadataURL, doc.Issuer) {
		return doc.Issuer, doc.AuthorizationResponseIssParameterSupported
	}
	own, err := fetchClaimed(ctx, doc.Issuer)
	for _, o := range own {
		if o.AuthorizationEndpoint != doc.AuthorizationEndpoint || o.TokenEndpoint != doc.TokenEndpoint {
			continue
		}
		// Every document in own names doc.Issuer, so, as in
		// oauth.DiscoverOIDCEndpoints, the flag of either one counts.
		issParamSupported := false
		for _, d := range own {
			issParamSupported = issParamSupported || d.AuthorizationResponseIssParameterSupported
		}
		return doc.Issuer, issParamSupported
	}
	slog.Debug("Authorization server metadata names another issuer than the URL it was discovered at, "+
		"and that issuer's own metadata does not name the same endpoints; "+
		"authorization responses must name the metadata URL instead",
		"metadata_url", metadataURL, "issuer", doc.Issuer, "error", err)
	return metadataURL, doc.AuthorizationResponseIssParameterSupported
}
