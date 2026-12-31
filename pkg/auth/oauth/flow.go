// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package oauth provides OAuth 2.0 and OIDC authentication functionality.
package oauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/pkg/browser"
	"golang.org/x/oauth2"

	"github.com/stacklok/toolhive/pkg/networking"
	"github.com/stacklok/toolhive/pkg/oauthproto"
	"github.com/stacklok/toolhive/pkg/process"
)

// Manual login prompts shared with the detached CLI parent.
const (
	PromptFileEnv      = "TOOLHIVE_OAUTH_PROMPT_FILE"
	ManualURLPrompt    = "Please open this URL in your browser: "
	WaitingForCallback = "Waiting for OAuth callback"
)

// Config contains configuration for OAuth authentication
type Config struct {
	// ClientID is the OAuth client ID
	ClientID string

	// ClientSecret is the OAuth client secret (optional for PKCE flow)
	ClientSecret string //nolint:gosec // G117: field legitimately holds sensitive data

	// RedirectURL is the redirect URL for the OAuth flow
	RedirectURL string

	// AuthURL is the authorization endpoint URL
	AuthURL string

	// TokenURL is the token endpoint URL
	TokenURL string

	// Issuer is the issuer identifier of the authorization server that AuthURL
	// and TokenURL belong to. The callback refuses an authorization response
	// whose RFC 9207 iss parameter names any other issuer, before the code and
	// the PKCE verifier are sent to TokenURL. This is the client's mix-up
	// defense (RFC 9700 section 4.4): state passes through whichever
	// authorization server the flow starts at, so it cannot tell that server's
	// response from one it obtained from another server with this flow's
	// parameters. Empty disables the check.
	Issuer string

	// RequireIssParameter refuses an authorization response that carries no
	// iss parameter. Set it when the metadata of Issuer advertises
	// authorization_response_iss_parameter_supported (RFC 9207 section 3).
	// It has no effect when Issuer is empty.
	RequireIssParameter bool

	// Scopes are the OAuth scopes to request
	Scopes []string

	// UsePKCE enables PKCE (Proof Key for Code Exchange) for enhanced security
	UsePKCE bool

	// CallbackPort is the port for the OAuth callback server (optional, 0 means auto-select)
	CallbackPort int

	// RequireExactCallbackPort prevents fallback when CallbackPort is unavailable.
	// Use it when the callback URI is pre-registered with the identity provider.
	RequireExactCallbackPort bool

	// IntrospectionEndpoint is the optional introspection endpoint for validating tokens
	IntrospectionEndpoint string

	// Resource is the OAuth 2.0 resource indicator (RFC 8707).
	Resource string

	// OAuthParams are additional parameters to pass to the authorization URL
	OAuthParams map[string]string

	// ScopeParamName overrides the query parameter name used to send scopes in the
	// authorization URL. When empty (default), the standard "scope" parameter is used.
	// Some providers use non-standard parameter names (e.g., Slack uses "user_scope"
	// for user-token scopes). When set, scopes are sent under this parameter name
	// instead of "scope", and the standard "scope" parameter is cleared.
	ScopeParamName string

	// TokenEndpointTrusted reports that the token endpoint's authority was
	// supplied by the operator — either configured directly, or named by the
	// operator-configured issuer's own metadata document. Because the operator
	// chose that authority, the endpoint may be a private, loopback, or
	// link-local address. The zero value is the guarded posture and is what an
	// endpoint named by a remote MCP server, or by a metadata document pointing
	// at some other authority, must keep.
	TokenEndpointTrusted bool
}

// Flow handles the OAuth authentication flow
type Flow struct {
	config       *Config
	oauth2Config *oauth2.Config
	server       *http.Server
	port         int
	openBrowser  func(string) error
	output       io.Writer

	// PKCE parameters
	codeVerifier  string
	codeChallenge string
	state         string

	tokenSource oauth2.TokenSource
	httpClient  *http.Client
}

// TokenResult contains the result of the OAuth flow
type TokenResult struct {
	AccessToken  string //nolint:gosec // G117: field legitimately holds sensitive data
	RefreshToken string //nolint:gosec // G117: field legitimately holds sensitive data
	TokenType    string
	Expiry       time.Time
	Claims       jwt.MapClaims
	IDToken      string // The OIDC ID token (JWT), if present
}

// NewFlow creates a new OAuth flow
func NewFlow(config *Config) (*Flow, error) {
	if config == nil {
		return nil, errors.New("OAuth config cannot be nil")
	}

	if config.ClientID == "" {
		return nil, errors.New("client ID is required")
	}

	if config.AuthURL == "" {
		return nil, errors.New("authorization URL is required")
	}

	if config.TokenURL == "" {
		return nil, errors.New("token URL is required")
	}

	requestedPort := config.CallbackPort
	port := requestedPort
	if config.RequireExactCallbackPort && requestedPort != 0 {
		if !networking.IsAvailable(requestedPort) {
			return nil, &networking.CallbackPortInUseError{Port: requestedPort}
		}
	} else {
		var err error
		port, err = networking.FindOrUsePort(requestedPort)
		if err != nil {
			return nil, fmt.Errorf("failed to find available port: %w", err)
		}
	}

	// Set default redirect URL if not provided
	redirectURL := config.RedirectURL
	if redirectURL == "" {
		redirectURL = fmt.Sprintf("http://localhost:%d/callback", port)
	}

	// Public clients (no secret) must use AuthStyleInParams: strict OAuth 2.1 servers
	// (e.g. Datadog) reject Basic Auth for token_endpoint_auth_method=none clients and
	// consume the single-use auth code in doing so, causing a retry to fail with
	// invalid_grant. Confidential clients use AutoDetect so servers that mandate
	// client_secret_basic are not broken.
	authStyle := oauth2.AuthStyleInParams
	if config.ClientSecret != "" {
		authStyle = oauth2.AuthStyleAutoDetect
	}

	// Create OAuth2 config
	oauth2Config := &oauth2.Config{
		ClientID:     config.ClientID,
		ClientSecret: config.ClientSecret,
		RedirectURL:  redirectURL,
		Scopes:       config.Scopes,
		Endpoint: oauth2.Endpoint{
			AuthURL:   config.AuthURL,
			TokenURL:  config.TokenURL,
			AuthStyle: authStyle,
		},
	}

	httpClient, err := NewTokenHTTPClient(config.TokenURL, config.TokenEndpointTrusted)
	if err != nil {
		return nil, fmt.Errorf("build token endpoint HTTP client: %w", err)
	}

	flow := &Flow{
		config:       config,
		oauth2Config: oauth2Config,
		port:         port,
		openBrowser:  browser.OpenURL,
		output:       os.Stderr,
		httpClient:   httpClient,
	}

	// Generate PKCE parameters if enabled
	if config.UsePKCE {
		flow.generatePKCEParams()
	}

	// Generate state parameter
	if err := flow.generateState(); err != nil {
		return nil, fmt.Errorf("failed to generate state parameter: %w", err)
	}

	return flow, nil
}

// NewTokenHTTPClient creates the client used for OAuth token exchanges and
// refreshes. A trusted endpoint (see Config.TokenEndpointTrusted) may be dialed
// at a private, loopback, or link-local address, because the operator named its
// authority. An untrusted endpoint is refused those addresses (CWE-918) and
// gets a plain-HTTP exception only for localhost. Both clients disable
// connection reuse so the dial-time guard re-runs per request, and follow only
// same-host redirects.
func NewTokenHTTPClient(tokenURL string, trusted bool) (*http.Client, error) {
	endpoint, err := url.Parse(tokenURL)
	if err != nil {
		return nil, fmt.Errorf("parse token endpoint URL %q: %w", tokenURL, err)
	}
	if endpoint.Scheme == "" || endpoint.Host == "" {
		return nil, fmt.Errorf("token endpoint URL %q is missing a scheme or host", tokenURL)
	}

	builder := func() *networking.HttpClientBuilder {
		if trusted {
			return networking.NewHostScopedClientBuilder(endpoint.Host, true, false)
		}
		return networking.NewHttpClientBuilder().
			WithPrivateIPs(false).
			WithInsecureAllowHTTP(networking.IsLocalhost(endpoint.Host))
	}()
	client, err := builder.WithDisableKeepAlives(true).Build()
	if err != nil {
		return nil, err
	}
	client.Transport = &oauthproto.UserAgentTransport{Base: client.Transport}
	client.CheckRedirect = networking.SameHostRedirectPolicy()
	return client, nil
}

// generatePKCEParams generates PKCE code verifier and challenge using
// the standard oauth2 library functions.
func (f *Flow) generatePKCEParams() {
	// Generate code verifier using oauth2 stdlib (43-128 characters, RFC 7636)
	f.codeVerifier = oauth2.GenerateVerifier()

	// Use S256 method for enhanced security (RFC 7636 recommendation)
	f.codeChallenge = oauth2.S256ChallengeFromVerifier(f.codeVerifier)
}

// generateState generates a random state parameter
func (f *Flow) generateState() error {
	stateBytes := make([]byte, 16)
	if _, err := rand.Read(stateBytes); err != nil {
		return fmt.Errorf("failed to generate state: %w", err)
	}
	f.state = base64.RawURLEncoding.EncodeToString(stateBytes)
	return nil
}

// listenAddr returns the address the callback server binds to. The redirect
// URL points at localhost, so the listener is bound to the IPv4 loopback
// instead of all interfaces: a wildcard bind would expose the callback
// endpoint to every host on the LAN for the lifetime of the login.
func (f *Flow) listenAddr() string {
	return fmt.Sprintf("127.0.0.1:%d", f.port)
}

// Start starts the OAuth authentication flow
func (f *Flow) Start(ctx context.Context, skipBrowser bool) (*TokenResult, error) {
	authURL := f.buildAuthURL()
	if err := validateBrowserURL(authURL); err != nil {
		return nil, err
	}

	// Create channels for communication
	tokenChan := make(chan *oauth2.Token, 1)
	errorChan := make(chan error, 1)

	// Set up HTTP server for handling the callback
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", f.handleCallback(tokenChan, errorChan))
	mux.HandleFunc("/", f.handleRoot())

	f.server = &http.Server{
		Addr:              f.listenAddr(),
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	// Start the server in a goroutine
	go func() {
		slog.Debug("Starting OAuth callback server", "port", f.port)
		if err := f.server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errorChan <- fmt.Errorf("failed to start callback server: %w", err)
		}
	}()

	// Ensure server cleanup
	defer func() {
		// Use Background context for server shutdown. This cleanup operation runs after
		// the OAuth flow completes (or fails). The parent context may already be cancelled,
		// so we need a fresh context with its own timeout to ensure the server shuts down
		// gracefully regardless of the parent context state.
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := f.server.Shutdown(shutdownCtx); err != nil {
			slog.Warn("Failed to shutdown OAuth callback server", "error", err)
		}
	}()

	// Open browser or display URL. Output is best effort, as with stderr.
	if !skipBrowser {
		_, _ = fmt.Fprintf(f.output, "Opening browser: %s\n", authURL)
		if err := f.openBrowser(authURL); err != nil {
			slog.Warn("Failed to open browser", "error", err)
			_, _ = fmt.Fprintf(f.output, "Please manually open this URL in your browser: %s\n", authURL)
		}
	} else {
		_, _ = fmt.Fprintln(f.output, ManualURLPrompt+authURL)
		if path := os.Getenv(PromptFileEnv); path != "" && process.IsDetached() {
			// Never recreate a file the parent has already removed.
			if file, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
				_, _ = fmt.Fprintln(file, authURL)
				_ = file.Close()
			}
		}
	}

	_, _ = fmt.Fprintln(f.output, WaitingForCallback)

	// Set up signal handling for graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	// Wait for token, error, or cancellation
	select {
	case token := <-tokenChan:
		slog.Debug("OAuth flow completed successfully")
		return f.processToken(ctx, token), nil
	case err := <-errorChan:
		return nil, fmt.Errorf("OAuth flow failed: %w", err)
	case <-ctx.Done():
		return nil, fmt.Errorf("OAuth flow cancelled: %w", ctx.Err())
	case sig := <-sigChan:
		return nil, fmt.Errorf("OAuth flow interrupted by signal: %v", sig)
	}
}

// validateBrowserURL checks the authorization link before opening or printing
// it. The HTTPS policy belongs to endpoint validation, which honors opt-outs.
func validateBrowserURL(rawURL string) error {
	if _, err := networking.ParseHTTPURL(rawURL); err != nil {
		return fmt.Errorf("invalid authorization URL: %w", err)
	}
	return nil
}

// buildAuthURL builds the authorization URL with appropriate parameters
func (f *Flow) buildAuthURL() string {
	opts := []oauth2.AuthCodeOption{
		oauth2.SetAuthURLParam("state", f.state),
	}

	if f.config.Resource != "" {
		opts = append(opts, oauth2.SetAuthURLParam("resource", f.config.Resource))
	}

	if f.config.OAuthParams != nil {
		for key, value := range f.config.OAuthParams {
			opts = append(opts, oauth2.SetAuthURLParam(key, value))
		}
	}

	// When a custom scope parameter name is configured, move scopes from the
	// standard "scope" parameter to the custom one. This supports OAuth providers
	// that use non-standard parameter names (e.g., Slack's "user_scope").
	// We temporarily nil out oauth2Config.Scopes so the library omits the standard
	// "scope" parameter entirely (an empty scope= would violate RFC 6749 §3.3).
	// Scopes are restored via defer so token refresh requests still work correctly.
	if f.config.ScopeParamName != "" && len(f.oauth2Config.Scopes) > 0 {
		scopeValue := strings.Join(f.oauth2Config.Scopes, " ")
		savedScopes := f.oauth2Config.Scopes
		f.oauth2Config.Scopes = nil
		defer func() { f.oauth2Config.Scopes = savedScopes }()
		opts = append(opts,
			oauth2.SetAuthURLParam(f.config.ScopeParamName, scopeValue),
		)
	}

	// Add PKCE parameters if enabled
	if f.config.UsePKCE {
		opts = append(opts,
			oauth2.SetAuthURLParam("code_challenge", f.codeChallenge),
			oauth2.SetAuthURLParam("code_challenge_method", oauthproto.PKCEMethodS256),
		)
	}

	return f.oauth2Config.AuthCodeURL(f.state, opts...)
}

// handleCallback handles the OAuth callback
func (f *Flow) handleCallback(tokenChan chan<- *oauth2.Token, errorChan chan<- error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Parse query parameters
		query := r.URL.Query()

		// Check which authorization server answered (RFC 9207 section 2.4)
		// before acting on the response, error responses included: a code
		// another server issued must never reach this flow's token endpoint.
		// The WARN is the operator-visible signal and names the cause; the
		// flow fails with the generic error, so the cause is reported once.
		if err := f.validateResponseIssuer(query); err != nil {
			slog.Warn("Refusing OAuth authorization response that was not issued by the authorization server "+
				"this flow was started with; its code is not redeemed",
				"expected_issuer", f.config.Issuer, "error", err)
			f.writeErrorPage(w, errUnexpectedAuthorizationServer)
			errorChan <- errUnexpectedAuthorizationServer
			return
		}

		// Check for error
		if errParam := query.Get("error"); errParam != "" {
			errDesc := query.Get("error_description")
			err := fmt.Errorf("OAuth error: %s - %s", errParam, errDesc)
			f.writeErrorPage(w, err)
			errorChan <- err
			return
		}

		// Validate state parameter
		state := query.Get("state")
		if state != f.state {
			err := errors.New("invalid state parameter")
			f.writeErrorPage(w, err)
			errorChan <- err
			return
		}

		// Get authorization code
		code := query.Get("code")
		if code == "" {
			err := errors.New("missing authorization code")
			f.writeErrorPage(w, err)
			errorChan <- err
			return
		}

		// Exchange code for token using the request context to respect cancellation
		ctx := context.WithValue(r.Context(), oauth2.HTTPClient, f.httpClient)
		opts := []oauth2.AuthCodeOption{}

		// Add PKCE verifier if enabled
		if f.config.UsePKCE {
			opts = append(opts, oauth2.SetAuthURLParam("code_verifier", f.codeVerifier))
		}

		if f.config.Resource != "" {
			opts = append(opts, oauth2.SetAuthURLParam("resource", f.config.Resource))
		}

		token, err := f.oauth2Config.Exchange(ctx, code, opts...)
		if err != nil {
			err = fmt.Errorf("failed to exchange code for token: %w", err)
			f.writeErrorPage(w, err)
			errorChan <- err
			return
		}

		// Write success page
		f.writeSuccessPage(w)

		// Send token
		tokenChan <- token
	}
}

// errUnexpectedAuthorizationServer is what the browser is shown, and what the
// flow fails with, when an authorization response fails
// validateResponseIssuer. The cause goes to the WARN log only.
var errUnexpectedAuthorizationServer = errors.New(
	"the authorization response came from a different authorization server than the one ToolHive started the sign-in with")

// validateResponseIssuer checks the iss parameter of an authorization response
// against the issuer this flow was started with (RFC 9207 section 2.4). A
// missing iss is accepted unless the issuer advertised that it always sends
// one, because a client cannot tell responses apart from servers that do not.
// Issuers are compared with oauthproto.IssuersEqual, which is exact apart from
// the trailing slash of an origin-only issuer.
func (f *Flow) validateResponseIssuer(query url.Values) error {
	if f.config.Issuer == "" {
		return nil
	}
	values, present := query["iss"]
	if !present {
		if f.config.RequireIssParameter {
			return fmt.Errorf("authorization response is missing the iss parameter that %q advertises (RFC 9207)",
				f.config.Issuer)
		}
		return nil
	}
	if len(values) != 1 {
		return fmt.Errorf("authorization response carries %d iss parameters, expected one from %q",
			len(values), f.config.Issuer)
	}
	if !oauthproto.IssuersEqual(f.config.Issuer, values[0]) {
		// The received value is attacker-controlled and unbounded, and this
		// error is logged before state is checked, so it is left out.
		return fmt.Errorf("authorization response names another issuer than %q (RFC 9207 mix-up defense)",
			f.config.Issuer)
	}
	return nil
}

// setSecurityHeaders sets common security headers for all responses
func (*Flow) setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-XSS-Protection", "1; mode=block")
	w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'none'; object-src 'none';")
}

// handleRoot handles requests to the root path
func (f *Flow) handleRoot() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Only allow GET requests
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		f.setSecurityHeaders(w)
		htmlContent := `
<!DOCTYPE html>
<html>
<head>
    <title>ToolHive OAuth</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; text-align: center; }
        .container { max-width: 600px; margin: 0 auto; }
        .message { padding: 20px; border-radius: 5px; margin: 20px 0; }
        .info { background-color: #e7f3ff; border: 1px solid #b3d9ff; color: #0066cc; }
    </style>
</head>
<body>
    <div class="container">
        <h1>ToolHive OAuth Authentication</h1>
        <div class="message info">
            <p>OAuth callback server is running. Please complete the authentication flow in your browser.</p>
        </div>
    </div>
</body>
</html>`
		if _, err := w.Write([]byte(htmlContent)); err != nil {
			slog.Warn("Failed to write HTML content", "error", err)
		}
	}
}

// writeSuccessPage writes a success page to the response
func (f *Flow) writeSuccessPage(w http.ResponseWriter) {
	f.setSecurityHeaders(w)
	htmlContent := `
<!DOCTYPE html>
<html>
<head>
    <title>Authentication Successful</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; text-align: center; }
        .container { max-width: 600px; margin: 0 auto; }
        .message { padding: 20px; border-radius: 5px; margin: 20px 0; }
        .success { background-color: #e7f6e7; border: 1px solid #b3e6b3; color: #006600; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Authentication Successful!</h1>
        <div class="message success">
            <p>You have successfully authenticated with ToolHive. You can now close this window and return to the terminal.</p>
        </div>
    </div>
</body>
</html>`
	if _, err := w.Write([]byte(htmlContent)); err != nil {
		slog.Warn("Failed to write HTML content", "error", err)
	}
}

// writeErrorPage writes an error page to the response
func (*Flow) writeErrorPage(w http.ResponseWriter, err error) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-XSS-Protection", "1; mode=block")
	w.WriteHeader(http.StatusBadRequest)

	// HTML escape the error message to prevent XSS
	escapedError := html.EscapeString(err.Error())
	htmlContent := fmt.Sprintf(`
<!DOCTYPE html>
<html>
<head>
    <title>Authentication Failed</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; text-align: center; }
        .container { max-width: 600px; margin: 0 auto; }
        .message { padding: 20px; border-radius: 5px; margin: 20px 0; }
        .error { background-color: #ffe7e7; border: 1px solid #ffb3b3; color: #cc0000; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Authentication Failed</h1>
        <div class="message error">
            <p>%s</p>
            <p>Please try again or contact support if the problem persists.</p>
        </div>
    </div>
</body>
</html>`, escapedError)
	if _, err := w.Write([]byte(htmlContent)); err != nil {
		slog.Warn("Failed to write HTML content", "error", err)
	}
}

// processToken processes the received token and extracts claims
func (f *Flow) processToken(_ context.Context, token *oauth2.Token) *TokenResult {
	result := &TokenResult{
		AccessToken:  token.AccessToken,
		RefreshToken: token.RefreshToken,
		TokenType:    token.TokenType,
		Expiry:       token.Expiry,
	}

	// Create a base token source using the original token with a background context.
	// We use context.Background() instead of the passed ctx because the TokenSource
	// is long-lived and will be used for token refresh operations long after the
	// initial OAuth flow completes. Using the original ctx would cause "context canceled"
	// errors when attempting to refresh tokens, as that context gets cancelled when
	// the OAuth callback server shuts down.
	var base oauth2.TokenSource
	if f.config.Resource != "" {
		// Use resourceTokenSource wrapper to add resource parameter to refresh requests (RFC 8707)
		base = NewResourceTokenSource(f.oauth2Config, token, f.config.Resource, f.httpClient)
	} else {
		ctx := context.WithValue(context.Background(), oauth2.HTTPClient, f.httpClient)
		base = f.oauth2Config.TokenSource(ctx, token)
	}

	// ReuseTokenSource ensures that refresh happens only when needed
	f.tokenSource = oauth2.ReuseTokenSource(token, base)

	// Prefer extracting claims from the ID token if present (OIDC, e.g., Google)
	if idToken, ok := token.Extra("id_token").(string); ok && idToken != "" {
		result.IDToken = idToken
		if claims, err := f.extractJWTClaims(idToken); err == nil {
			result.Claims = claims
			slog.Debug("Successfully extracted JWT claims from ID token")
		} else {
			slog.Debug("Could not extract JWT claims from ID token", "error", err)
		}
	} else {
		// Fallback: try to extract claims from the access token (e.g., Keycloak)
		if claims, err := f.extractJWTClaims(token.AccessToken); err == nil {
			result.Claims = claims
			slog.Debug("Successfully extracted JWT claims from access token")
		} else {
			slog.Debug("Could not extract JWT claims from access token (may be opaque token)", "error", err)
		}
	}

	return result
}

// TokenSource returns the OAuth2 token source for refreshing tokens
func (f *Flow) TokenSource() oauth2.TokenSource {
	return f.tokenSource
}

// extractJWTClaims attempts to extract claims from a JWT token without validation
func (*Flow) extractJWTClaims(tokenString string) (jwt.MapClaims, error) {
	// Parse without verification to extract claims
	parser := jwt.NewParser(jwt.WithoutClaimsValidation())
	token, _, err := parser.ParseUnverified(tokenString, jwt.MapClaims{})
	if err != nil {
		return nil, err
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errors.New("failed to extract claims")
	}

	return claims, nil
}
