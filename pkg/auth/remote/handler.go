// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package remote

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"github.com/stacklok/toolhive/pkg/auth/discovery"
	"github.com/stacklok/toolhive/pkg/networking"
	"github.com/stacklok/toolhive/pkg/oauthproto"
	"github.com/stacklok/toolhive/pkg/secrets"
)

const (
	// offlineAccessScope is the standard OAuth 2.0 / OIDC scope required by
	// authorization servers (such as Fosite) to issue a refresh_token.
	offlineAccessScope = "offline_access"
)

// Handler handles authentication for remote MCP servers.
// Supports OAuth/OIDC-based authentication with automatic discovery.
type Handler struct {
	config                     *Config
	tokenPersister             TokenPersister
	clientCredentialsPersister ClientCredentialsPersister
	secretProvider             secrets.Provider
}

// NewHandler creates a new remote authentication handler
func NewHandler(config *Config) *Handler {
	return &Handler{
		config: config,
	}
}

// SetTokenPersister sets a callback function that will be called whenever
// OAuth tokens are refreshed. This enables token persistence across restarts.
func (h *Handler) SetTokenPersister(persister TokenPersister) {
	h.tokenPersister = persister
}

// SetSecretProvider sets the secret provider used to store and retrieve cached tokens.
func (h *Handler) SetSecretProvider(provider secrets.Provider) {
	h.secretProvider = provider
}

// SetClientCredentialsPersister sets a callback function that will be called
// when DCR client credentials are obtained and need to be persisted.
func (h *Handler) SetClientCredentialsPersister(persister ClientCredentialsPersister) {
	h.clientCredentialsPersister = persister
}

// Authenticate is the main entry point for remote MCP server authentication
func (h *Handler) Authenticate(ctx context.Context, remoteURL string) (oauth2.TokenSource, error) {
	// Priority 1: Bearer token authentication (if configured)
	bearerToken := h.config.bearerToken()
	if bearerToken != "" {
		slog.Debug("Using bearer token authentication")
		return NewBearerTokenSource(bearerToken), nil
	}

	// Detect authentication requirements once (used by both cached token restore and fresh OAuth)
	authInfo, err := discovery.DetectAuthenticationFromServer(ctx, remoteURL, nil)
	if err != nil {
		slog.Debug("Could not detect authentication from server", "error", err)
		return nil, nil // Not an error, just no auth detected
	}

	if authInfo == nil {
		return nil, nil // No authentication required
	}

	slog.Debug("Detected authentication requirement from server",
		"type", authInfo.Type, "realm", authInfo.Realm, "resource_metadata", authInfo.ResourceMetadata)

	// Check if we need to handle Bearer token requirement
	if err := h.validateBearerRequirement(authInfo); err != nil {
		return nil, err
	}

	// Only proceed with OAuth if the auth type supports it
	if authInfo.Type != "OAuth" && authInfo.Type != "Bearer" {
		slog.Error("Unsupported authentication type", "type", authInfo.Type)
		return nil, nil
	}

	// Checked before discovery and before either credential path below, so it
	// covers every place the static secret could be sent: the cached-token
	// refresh (resolveClientCredentials falls back to the static secret even
	// with a cached DCR client ID), the fresh flow including its OIDC fallback,
	// and the CIMD-to-DCR retry (CIMD and DCR only run without a secret).
	if err := h.checkStaticClientSecretDestination(); err != nil {
		return nil, err
	}

	// Discover OAuth endpoints once (used by both cached token restore and fresh OAuth)
	issuer, scopes, authServerInfo, allowPrivateIPs, err := h.discoverIssuerAndScopes(ctx, authInfo, remoteURL)
	if err != nil {
		return nil, err
	}

	// Priority 2: Try to use cached OAuth tokens (if available)
	if h.config.HasValidCachedTokens() {
		tokenSource, err := h.tryRestoreFromCachedTokens(ctx, issuer, scopes, authServerInfo, allowPrivateIPs)
		if err != nil {
			slog.Warn("Failed to restore from cached tokens, will perform fresh OAuth flow", "error", err)
			h.clearCachedSessionMetadata()
		} else if tokenSource != nil {
			slog.Debug("Successfully restored OAuth session from cached tokens")
			return tokenSource, nil
		}
	}

	// Priority 3: Fresh OAuth authentication flow. Reuse the same target-private
	// decision the discovery fetches above already computed, so DCR (discovery +
	// registration) is allowed to reach a private upstream only when the
	// operator-configured remote is itself private, and guarded otherwise
	// (CWE-918) — without a second, later TargetIsPrivate DNS lookup that could
	// disagree with the first.
	return h.performOAuthFlow(ctx, issuer, scopes, authServerInfo, allowPrivateIPs)
}

// validateBearerRequirement checks if Bearer auth is required without OAuth fallback
func (*Handler) validateBearerRequirement(authInfo *discovery.AuthInfo) error {
	if authInfo.Type != "Bearer" {
		return nil
	}

	// For backward compatibility, fall back to OAuth flow if realm or resource_metadata is present
	// Many servers use Bearer header but support OAuth flow
	if authInfo.Realm != "" || authInfo.ResourceMetadata != "" {
		slog.Warn("Bearer header without token, attempting OAuth flow for backward compatibility",
			"realm_present", authInfo.Realm != "", "resource_metadata_present", authInfo.ResourceMetadata != "")
		return nil
	}

	// No realm or resource_metadata - likely requires static bearer token
	return fmt.Errorf("server requires bearer token authentication but no bearer token is configured. "+
		"Please provide a bearer token using --remote-auth-bearer-token flag or %s environment variable", BearerTokenEnvVarName)
}

// performOAuthFlow executes the OAuth authentication flow
func (h *Handler) performOAuthFlow(
	ctx context.Context,
	issuer string,
	scopes []string,
	authServerInfo *discovery.AuthServerInfo,
	allowPrivateIPs bool,
) (oauth2.TokenSource, error) {
	slog.Debug("Starting OAuth authentication flow", "issuer", issuer)

	// Client registration priority (MCP spec: stored credentials → CIMD → DCR):
	// Priority 1: Pre-configured credentials — set by buildOAuthFlowConfig from h.config's effective values.
	// Priority 2: CIMD — AS advertises support and no credentials are set; use metadata URL as client_id.
	// Priority 3: DCR — PerformOAuthFlow handles this when ClientID is still empty after the above.
	freshScopes, autoAddedOfflineAccess := h.augmentScopesForFreshAuth(scopes, authServerInfo)
	flowConfig := h.buildOAuthFlowConfig(freshScopes, authServerInfo, allowPrivateIPs)
	flowConfig.AutoAddedOfflineAccess = autoAddedOfflineAccess
	if shouldUseCIMD(authServerInfo, flowConfig) {
		flowConfig.ClientID = oauthproto.ToolHiveClientMetadataDocumentURL
		slog.Debug("Using CIMD client_id", "url", oauthproto.ToolHiveClientMetadataDocumentURL)
	}

	result, err := discovery.PerformOAuthFlow(ctx, issuer, flowConfig)
	if err != nil {
		// If we used CIMD and it was rejected, we need to retry with DCR.
		if flowConfig.ClientID == oauthproto.ToolHiveClientMetadataDocumentURL && isCIMDRejectionError(err) {
			slog.Warn("CIMD client_id rejected by AS, retrying with DCR", "issuer", issuer, "error", err)
			flowConfig.ClientID = ""
			result, err = discovery.PerformOAuthFlow(ctx, issuer, flowConfig)
		}
	}
	if err != nil {
		return nil, err
	}

	return h.wrapWithPersistence(result, h.effectiveIssuer(issuer, authServerInfo)), nil
}

// buildOAuthFlowConfig creates the OAuth flow configuration
func (h *Handler) buildOAuthFlowConfig(
	scopes []string,
	authServerInfo *discovery.AuthServerInfo,
	allowPrivateIPs bool,
) *discovery.OAuthFlowConfig {
	flowConfig := &discovery.OAuthFlowConfig{
		ClientID:        h.config.ClientID,
		ClientSecret:    h.config.clientSecret(),
		AuthorizeURL:    h.config.AuthorizeURL,
		TokenURL:        h.config.TokenURL,
		Scopes:          scopes,
		CallbackPort:    h.config.CallbackPort,
		Timeout:         h.config.Timeout,
		SkipBrowser:     h.config.SkipBrowser,
		Resource:        h.config.Resource,
		OAuthParams:     h.config.OAuthParams,
		ScopeParamName:  h.config.ScopeParamName,
		AllowPrivateIPs: allowPrivateIPs,
		IssuerTrusted:   h.config.Issuer != "",
	}

	// If we have discovered endpoints from the authorization server metadata,
	// use them instead of trying to discover them again. When the operator
	// pinned one endpoint, the flow discovers the other from the issuer and
	// keeps the pinned one (see discovery.PerformOAuthFlow).
	if authServerInfo != nil && h.config.AuthorizeURL == "" && h.config.TokenURL == "" {
		flowConfig.AuthorizeURL = authServerInfo.AuthorizationURL
		flowConfig.TokenURL = authServerInfo.TokenURL
		flowConfig.RegistrationEndpoint = authServerInfo.RegistrationEndpoint
		slog.Debug("Using discovered OAuth endpoints",
			"authorize", authServerInfo.AuthorizationURL,
			"token", authServerInfo.TokenURL,
			"registration", authServerInfo.RegistrationEndpoint)
	}

	// Derived after the override above so the flag describes the URL that will
	// actually be dialed, not the one the operator may have been overridden out of.
	flowConfig.TokenEndpointTrusted = h.tokenEndpointTrusted(flowConfig.TokenURL)
	flowConfig.ResponseIssuer, flowConfig.ResponseIssuerRequired = h.responseIssuer(authServerInfo)

	return flowConfig
}

// checkStaticClientSecretDestination refuses a statically configured client
// secret unless the operator also chose where it is sent: an issuer, whose own
// metadata names the token endpoint, or the token endpoint itself. Without
// either, the token endpoint comes from discovery that the remote MCP server
// controls, and the flow would post the secret (and the authorization code
// and PKCE verifier) to wherever the server pointed it.
func (h *Handler) checkStaticClientSecretDestination() error {
	if h.config.clientSecret() == "" || h.config.Issuer != "" || h.config.TokenURL != "" {
		return nil
	}
	return errors.New("a remote auth client secret is configured without an issuer or token URL; " +
		"ToolHive does not send a client secret to a token endpoint chosen by the remote server. " +
		"Set the issuer (--remote-auth-issuer; oauth_config.issuer in the API and registry) or the token URL " +
		"(--remote-auth-token-url; oauth_config.token_url) of the authorization server the client is " +
		"registered with. Flags cannot be added to an existing workload: remove it and run it again with " +
		"one of them, or edit it through the API")
}

// responseIssuer returns the issuer that the flow's authorization responses
// must name in their RFC 9207 iss parameter, and whether iss is required.
//
// With discovered endpoints it is the issuer of the metadata they came from.
// Metadata fetched from an operator-configured issuer may name its issuer
// freely; metadata a remote MCP server pointed at is limited to
// AuthServerInfo.ResponseIssuer. That also holds when the operator pinned only
// one endpoint and no issuer, because the other one is the server's choice;
// the pinned endpoint itself may be on any host.
//
// With pinned endpoints next to an operator-configured issuer, iss is compared
// against that issuer. With both pinned it is never required, since the pins
// may front another authorization server. With only one pinned, the flow
// discovers the other endpoint from the issuer, and the verified discovery
// document supplies the issuer in place of the one returned here; iss is then
// required when that document advertises support, unless the pinned endpoint is
// the authorization endpoint (see discovery.PerformOAuthFlow). With both
// endpoints pinned and no issuer there is no authorization server the remote
// MCP server could have substituted, and nothing to compare against.
func (h *Handler) responseIssuer(authServerInfo *discovery.AuthServerInfo) (string, bool) {
	anyPinned := h.config.AuthorizeURL != "" || h.config.TokenURL != ""
	bothPinned := h.config.AuthorizeURL != "" && h.config.TokenURL != ""
	switch {
	case anyPinned && h.config.Issuer != "":
		if authServerInfo != nil && authServerInfo.Issuer != "" {
			return authServerInfo.Issuer, false
		}
		return h.config.Issuer, false
	case bothPinned || authServerInfo == nil:
		// With nothing discovered yet, endpoints are discovered later from the
		// issuer itself, and the verified discovery document supplies the
		// issuer (see discovery.PerformOAuthFlow).
		return "", false
	case h.config.Issuer != "":
		return authServerInfo.Issuer, authServerInfo.AuthorizationResponseIssParameterSupported
	default:
		return authServerInfo.ResponseIssuer, authServerInfo.AuthorizationResponseIssParameterSupported
	}
}

// tokenEndpointTrusted reports whether tokenURL's authority was supplied by the
// operator — either configured directly, or named by the operator-configured
// issuer's own metadata document.
//
// An empty tokenURL means no endpoint has been resolved yet: OIDC discovery will
// fill it in from the issuer, and createOAuthConfig re-checks the discovered
// authority against that issuer before the trust survives.
func (h *Handler) tokenEndpointTrusted(tokenURL string) bool {
	if tokenURL == "" {
		return h.config.Issuer != ""
	}
	return networking.AuthorityMatchesAny(tokenURL, h.config.TokenURL, h.config.Issuer)
}

// clearCachedSessionMetadata prevents a failed restore from reusing any cached
// session credential. It deliberately leaves the secret manager unchanged.
func (h *Handler) clearCachedSessionMetadata() {
	h.config.ClearCachedTokens()
	h.config.ClearCachedClientCredentials()
	h.config.CachedCIMDClientID = ""
}

// wrapWithPersistence wraps the OAuth result with token persistence.
func (h *Handler) wrapWithPersistence(result *discovery.OAuthFlowResult, issuer string) oauth2.TokenSource {
	endpoint := ""
	if result.Config != nil {
		endpoint = result.Config.TokenURL
	}
	persister := h.tokenPersisterFor(issuer, endpoint)

	// The client identity is written before the refresh token. A cached refresh
	// token is only usable with the client credentials it was issued to, so if
	// the process dies between the two writes we want the harmless order: client
	// credentials with no cached token (a fresh flow follows) rather than a
	// cached token with no credentials to redeem it.
	if err := h.persistClientIdentity(result); err != nil {
		slog.Warn("Failed to persist client credentials; refresh token will not be cached", "error", err)
		return result.TokenSource
	}

	// Persist the refresh token for future restarts.
	if persister != nil && result.RefreshToken != "" {
		if err := persister(result.RefreshToken, result.Expiry); err != nil {
			slog.Warn("Failed to persist OAuth tokens", "error", err)
		} else {
			slog.Debug("Successfully persisted OAuth tokens for future restarts")
		}
	}

	// Wrap the token source to persist refreshed tokens
	tokenSource := result.TokenSource
	if persister != nil {
		tokenSource = NewPersistingTokenSource(result.TokenSource, persister)
	}

	return tokenSource
}

// persistClientIdentity stores the client credentials the flow ended up using,
// so a later restore has an identity to redeem its cached refresh token with.
// It returns nil when there is nothing to store.
func (h *Handler) persistClientIdentity(result *discovery.OAuthFlowResult) error {
	// CIMD client IDs (HTTPS URLs) are stable constants, not DCR-issued
	// credentials, so they are recorded on the config instead.
	if oauthproto.IsClientIDMetadataDocumentURL(result.ClientID) {
		h.config.CachedCIMDClientID = result.ClientID
		slog.Debug("Persisted CIMD client_id for future restarts", "url", result.ClientID)
		return nil
	}

	// Only persist if client_id exists - client_secret may be empty for PKCE flows.
	if h.clientCredentialsPersister == nil || result.ClientID == "" {
		return nil
	}

	if err := h.clientCredentialsPersister(
		result.ClientID,
		result.ClientSecret,
		result.SecretExpiry,
		result.RegistrationAccessToken,
		result.RegistrationClientURI,
		result.TokenEndpointAuthMethod,
		result.RegisteredCallbackPort,
	); err != nil {
		return err
	}

	slog.Debug("Successfully persisted DCR client credentials for future restarts")
	return nil
}

func (h *Handler) tokenPersisterFor(issuer, endpoint string) TokenPersister {
	if h.tokenPersister == nil {
		return nil
	}
	return func(token string, expiry time.Time) error {
		envelope, err := encodeCachedRefreshToken(token, issuer, endpoint)
		if err != nil {
			return err
		}
		return h.tokenPersister(envelope, expiry)
	}
}

func (*Handler) effectiveIssuer(issuer string, authServerInfo *discovery.AuthServerInfo) string {
	if authServerInfo != nil && authServerInfo.Issuer != "" {
		return authServerInfo.Issuer
	}
	return issuer
}

// restoreCachedRefreshToken resolves the cached refresh token and the
// authorization server it should be bound to. The returned migrated flag is
// true when the cached value was a pre-upgrade bare string rather than a
// bound envelope; callers must persist a bound envelope once the token is
// verified so the migration only happens once per session.
func (h *Handler) restoreCachedRefreshToken(
	ctx context.Context,
	issuer string,
	authServerInfo *discovery.AuthServerInfo,
) (token, effectiveIssuer, tokenURL string, migrated bool, err error) {
	tokenURL = h.config.TokenURL
	if tokenURL == "" && authServerInfo != nil {
		tokenURL = authServerInfo.TokenURL
	}
	refreshTokenValue, err := h.secretProvider.GetSecret(ctx, h.config.CachedRefreshTokenRef)
	if err != nil {
		return "", "", "", false, fmt.Errorf("failed to retrieve cached refresh token: %w", err)
	}
	effectiveIssuer = h.effectiveIssuer(issuer, authServerInfo)
	envelope, err := decodeCachedRefreshToken(refreshTokenValue)
	if err != nil {
		if !errors.Is(err, errLegacyCachedRefreshToken) {
			return "", "", "", false, fmt.Errorf("unsafe legacy cached refresh token: %w", err)
		}
		// Pre-upgrade bare-string token. An operator-pinned issuer/token
		// endpoint was never exposed to GHSA-pc64-52fx-5v22 — the attacker
		// cannot change what the operator configured — so binding to it is
		// not a trust extension. effectiveIssuer already resolves to the
		// operator-configured issuer when authServerInfo is unavailable, and
		// to the issuer validated against the operator-configured metadata
		// URL otherwise — never to a bare-token-time guess.
		//
		// With only TokenURL pinned, effectiveIssuer does come from discovery
		// the remote server controls. That is still safe: tokenURL is the
		// pinned one, so the refresh token (and the client credentials) are
		// only ever sent to the operator's endpoint. The issuer is recorded in
		// the bound envelope as a label, and every later restore must match
		// both envelope.Issuer and envelope.TokenURL (checked below), so a
		// server that changes its advertised issuer afterwards only forces a
		// fresh login; it cannot move where the token goes.
		if h.config.Issuer != "" || h.config.TokenURL != "" {
			return refreshTokenValue, effectiveIssuer, tokenURL, true, nil
		}
		// Auto-discovery deployment: this is exactly the class the advisory
		// describes. A bare legacy token carries no independently trusted
		// issuer to bind to, so migrating it would mean trusting whatever
		// the remote currently advertises — replaying the original exploit
		// instead of closing it. Force a fresh OAuth flow.
		return "", "", "", false,
			fmt.Errorf("legacy cached refresh token has no trusted authorization server binding, re-authentication required")
	}
	if envelope.Issuer != effectiveIssuer || envelope.TokenURL != tokenURL {
		return "", "", "", false, fmt.Errorf("cached refresh token authorization server does not match current discovery")
	}
	return envelope.Token, effectiveIssuer, tokenURL, false, nil
}

// resolveClientCredentials returns the client ID and secret to use, preferring
// cached DCR credentials over statically configured ones.
func (h *Handler) resolveClientCredentials(ctx context.Context) (clientID, clientSecret string) {
	// First try to use statically configured credentials
	clientID = h.config.ClientID
	clientSecret = h.config.clientSecret()

	// If CIMD was used in a prior session, use the cached metadata URL as client_id.
	// CIMD clients have no secret (token_endpoint_auth_method=none).
	// Checked before DCR so that DCR credential rotation does not change which
	// client_id is sent on token refresh.
	if h.config.HasCachedCIMDClientID() {
		slog.Debug("Using cached CIMD client_id", "url", h.config.CachedCIMDClientID)
		return h.config.CachedCIMDClientID, ""
	}

	// If we have cached DCR client credentials, use those instead
	if h.config.HasCachedClientCredentials() {
		// ClientID is stored as plain text (it's public information)
		clientID = h.config.CachedClientID
		slog.Debug("Using cached DCR client credentials", "client_id", clientID)

		// Client secret is stored securely and may be empty for PKCE flows
		if h.config.CachedClientSecretRef != "" && h.secretProvider != nil {
			cachedClientSecret, err := h.secretProvider.GetSecret(ctx, h.config.CachedClientSecretRef)
			if err != nil {
				slog.Warn("Failed to retrieve cached client secret", "error", err)
			} else {
				clientSecret = cachedClientSecret
			}
		}
	}

	return clientID, clientSecret
}

// tryRestoreFromCachedTokens attempts to create a TokenSource from cached tokens.
// targetPrivate is the remote target's private-IP decision made once in
// discoverIssuerAndScopes; it feeds the guard on client secret renewal.
func (h *Handler) tryRestoreFromCachedTokens(
	ctx context.Context,
	issuer string,
	scopes []string,
	authServerInfo *discovery.AuthServerInfo,
	targetPrivate bool,
) (oauth2.TokenSource, error) {
	// Resolve the refresh token from the secret manager
	if h.secretProvider == nil {
		return nil, fmt.Errorf("secret provider not configured, cannot restore cached tokens")
	}

	// Decode and bind the refresh token before using any cached credential.
	// This must precede DCR renewal and client credential retrieval.
	refreshToken, effectiveIssuer, tokenURL, migrated, err := h.restoreCachedRefreshToken(ctx, issuer, authServerInfo)
	if err != nil {
		return nil, err
	}

	// Check if the cached client secret is expired before attempting token refresh.
	// If it has fully expired and renewal also fails we must force a fresh OAuth flow.
	if h.isSecretExpiredOrExpiringSoon() {
		slog.Debug("Cached client secret is expiring or expired; attempting renewal before token restore",
			"expiry", h.config.CachedSecretExpiry)
		allowPrivateIPs := h.renewalMayReachPrivate(ctx, targetPrivate)
		if renewErr := h.renewClientSecret(ctx, effectiveIssuer, allowPrivateIPs); renewErr != nil {
			slog.Warn("Client secret renewal failed", "error", renewErr)
			// Hard-fail only when the secret is already past its expiry.
			// If we are still in the buffer window the existing secret may work.
			if !h.config.CachedSecretExpiry.IsZero() && time.Now().After(h.config.CachedSecretExpiry) {
				return nil, fmt.Errorf(
					"client secret expired at %v and renewal failed: %w",
					h.config.CachedSecretExpiry, renewErr)
			}
			// Still within buffer — log and continue with the existing (still-valid) secret
			slog.Warn("Proceeding with expiring client secret after failed renewal attempt")
		} else {
			slog.Debug("Successfully renewed client secret before token restore")
		}
	}

	// Resolve client credentials - prefer cached DCR credentials over config.
	clientID, clientSecret := h.resolveClientCredentials(ctx)

	// Public clients (no secret) must use AuthStyleInParams: strict OAuth 2.1 servers
	// (e.g. Datadog) reject Basic Auth for token_endpoint_auth_method=none clients and
	// consume the single-use auth code in doing so. Confidential clients (DCR or
	// statically configured) use AutoDetect so servers that mandate client_secret_basic
	// are not broken.
	authStyle := oauth2.AuthStyleInParams
	if clientSecret != "" {
		authStyle = oauth2.AuthStyleAutoDetect
	}

	// Build OAuth2 config for token refresh.
	oauth2Config := &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Scopes:       scopes,
		Endpoint: oauth2.Endpoint{
			AuthURL:   h.config.AuthorizeURL,
			TokenURL:  tokenURL,
			AuthStyle: authStyle,
		},
	}

	// Use the discovered authorization endpoint if available.
	if authServerInfo != nil && h.config.AuthorizeURL == "" {
		oauth2Config.Endpoint.AuthURL = authServerInfo.AuthorizationURL
	}

	// Create token source from cached refresh token.
	// Passes resource for RFC 8707 compliance when configured.
	baseSource, err := CreateTokenSourceFromCached(
		oauth2Config,
		refreshToken,
		h.config.CachedTokenExpiry,
		h.config.Resource,
		h.tokenEndpointTrusted(oauth2Config.Endpoint.TokenURL),
	)
	if err != nil {
		return nil, err
	}

	// Try to get a token to verify the cached tokens are valid
	// This will trigger a refresh since we don't have an access token
	tok, err := baseSource.Token()
	if err != nil {
		return nil, fmt.Errorf("cached tokens are invalid or expired: %w", err)
	}

	slog.Debug("Restored OAuth session from cached tokens", "issuer", issuer)

	if migrated {
		h.persistMigratedRefreshToken(tok, refreshToken, effectiveIssuer, tokenURL)
	}

	// Wrap with a persisting token source to save refreshed tokens bound to the
	// same authorization server and token endpoint.
	if persister := h.tokenPersisterFor(effectiveIssuer, tokenURL); persister != nil {
		return NewPersistingTokenSource(baseSource, persister), nil
	}

	return baseSource, nil
}

// persistMigratedRefreshToken persists a bound envelope after a legacy bare-string
// token has been verified against issuer/tokenURL, rather than waiting for a
// future refresh. It uses the refresh token/expiry the AS just returned, falling
// back to the pre-verification values if it didn't rotate them.
func (h *Handler) persistMigratedRefreshToken(tok *oauth2.Token, refreshToken, issuer, tokenURL string) {
	newRefreshToken := tok.RefreshToken
	if newRefreshToken == "" {
		newRefreshToken = refreshToken
	}
	expiry := tok.Expiry
	if expiry.IsZero() {
		expiry = h.config.CachedTokenExpiry
	}
	if persister := h.tokenPersisterFor(issuer, tokenURL); persister != nil {
		if err := persister(newRefreshToken, expiry); err != nil {
			slog.Warn("Failed to persist migrated cached refresh token", "error", err)
		}
	}
}

// discoverIssuerAndScopes attempts to discover the OAuth issuer and scopes from various sources
// following RFC 8414 and RFC 9728 standards
// If the issuer is not derived from Realm and Resource Metadata, it derives from the remote URL
func (h *Handler) discoverIssuerAndScopes(
	ctx context.Context,
	authInfo *discovery.AuthInfo,
	remoteURL string,
) (string, []string, *discovery.AuthServerInfo, bool, error) {
	// Decide once whether discovery fetches derived from untrusted server input
	// (realm, resource_metadata, authorization_servers) may reach private
	// addresses. If the operator-configured target is itself internal they may;
	// otherwise block them to contain SSRF (CWE-918). The configured-issuer path
	// below is exempt because that URL comes from the operator, not the server.
	// Callers also thread this decision into the DCR flow (see performOAuthFlow),
	// so it's computed exactly once per Authenticate call rather than being
	// re-derived from a second, later TargetIsPrivate DNS lookup that could
	// disagree with this one. TargetIsPrivate's own DNS lookup is separate from
	// the connection that returned authInfo, so a target that actually answered
	// from a public address never gets the exception, whatever its DNS says now.
	allowPrivateIPs := !authInfo.ReachedPublicAddress && networking.TargetIsPrivate(ctx, remoteURL)
	blockPrivateIPs := !allowPrivateIPs
	challengeScopes := strings.Fields(authInfo.Scope)

	// Priority 1: Use configured issuer if available. Fetch discovery to populate
	// AuthServerInfo (including ClientIDMetadataDocumentSupported) even when the
	// issuer is pre-configured, so CIMD detection works on this path.
	// Keep operator-owned scopes (h.config.Scopes) here rather than adopting
	// WWW-Authenticate challenge scopes from the remote server, which an
	// operator-pinned IdP or pre-registered client may reject.
	if h.config.Issuer != "" {
		slog.Debug("Using configured issuer", "issuer", h.config.Issuer)
		authServerInfo, _ := discovery.DiscoverConfiguredAuthServer(ctx, h.config.Issuer)
		return h.config.Issuer, slices.Clone(h.config.Scopes), authServerInfo, allowPrivateIPs, nil
	}

	// Priority 2: Fetch from resource metadata (RFC 9728).
	// Per MCP authorization and RFC 9728, resource_metadata takes precedence over
	// WWW-Authenticate realm because it provides authoritative authorization_servers
	// and scopes_supported. Accept PRM resource matching remoteURL (the endpoint
	// ToolHive contacted per RFC 9728 §3.3) or an explicit h.config.Resource
	// override (supporting port-forwards, ingresses, or alternate hostnames while
	// keeping RFC 8707 audiences such as origin-only or api:// URIs working).
	// A resource identity mismatch is a hard error and must not fall back silently
	// to realm.
	if authInfo.ResourceMetadata != "" {
		expectedResources := []string{remoteURL}
		if h.config.Resource != "" {
			expectedResources = append(expectedResources, h.config.Resource)
		}
		issuer, scopes, authServerInfo, err := h.tryDiscoverFromResourceMetadata(
			ctx, authInfo.ResourceMetadata, expectedResources, challengeScopes, blockPrivateIPs,
		)
		if err == nil {
			return issuer, scopes, authServerInfo, allowPrivateIPs, nil
		}
		if errors.Is(err, discovery.ErrMissingResource) {
			return "", nil, nil, false, fmt.Errorf(
				"%w (configure --remote-auth-issuer to bypass incomplete protected resource metadata)",
				err,
			)
		}
		if errors.Is(err, discovery.ErrResourceMismatch) {
			return "", nil, nil, false, fmt.Errorf(
				"%w (if connecting through a proxy, ingress, or alternate hostname, "+
					"set --remote-auth-resource to the server's expected resource URI or configure --remote-auth-issuer)",
				err,
			)
		}
		slog.Debug("Resource metadata discovery failed, falling back to realm or well-known discovery", "error", err)
	}

	// Priority 3: Fall back to deriving issuer from realm (RFC 8414) when
	// resource_metadata is absent or discovery failed. Fetch discovery for the
	// same reason as Priority 1.
	if authInfo.Realm != "" {
		derivedIssuer := discovery.DeriveIssuerFromRealm(authInfo.Realm)
		if derivedIssuer != "" {
			slog.Debug("Derived issuer from realm", "issuer", derivedIssuer)
			authServerInfo, _ := discovery.ValidateAndDiscoverAuthServer(ctx, derivedIssuer, blockPrivateIPs)
			return derivedIssuer, h.resolveBaseScopes(challengeScopes, nil), authServerInfo, allowPrivateIPs, nil
		}
	}

	// Priority 4: Try to discover actual issuer from the server's well-known endpoint
	// This handles cases where the issuer differs from the server URL (e.g., Atlassian)
	issuer, scopes, authServerInfo, err := h.tryDiscoverFromWellKnown(ctx, remoteURL, challengeScopes, blockPrivateIPs)
	if err == nil {
		return issuer, scopes, authServerInfo, allowPrivateIPs, nil
	}
	slog.Debug("Could not discover from well-known endpoint", "error", err)

	// Priority 5: Last resort - derive issuer from URL without discovery
	derivedIssuer := discovery.DeriveIssuerFromURL(remoteURL)
	if derivedIssuer != "" {
		slog.Debug("Using derived issuer from URL", "issuer", derivedIssuer)
		return derivedIssuer, h.resolveBaseScopes(challengeScopes, nil), nil, allowPrivateIPs, nil
	}

	// No issuer could be determined
	return "", nil, nil, false, fmt.Errorf("could not determine OAuth issuer. Please provide issuer in configuration, " +
		"or ensure the server provides a valid realm parameter or resource_metadata URL in the WWW-Authenticate header")
}

// tryDiscoverFromResourceMetadata attempts to discover issuer and scopes from resource metadata.
// blockPrivateIPs is propagated to the SSRF guard on the server-supplied metadata
// and authorization-server fetches.
func (h *Handler) tryDiscoverFromResourceMetadata(
	ctx context.Context,
	resourceMetadataURL string,
	expectedResources []string,
	challengeScopes []string,
	blockPrivateIPs bool,
) (string, []string, *discovery.AuthServerInfo, error) {
	slog.Debug("Fetching resource metadata", "url", resourceMetadataURL)

	metadata, err := discovery.FetchResourceMetadata(ctx, resourceMetadataURL, blockPrivateIPs, expectedResources...)
	if err != nil {
		if errors.Is(err, discovery.ErrResourceMismatch) {
			return "", nil, nil, err
		}
		slog.Debug("Failed to fetch resource metadata", "error", err)
		return "", nil, nil, fmt.Errorf("could not determine OAuth issuer")
	}

	if metadata == nil {
		return "", nil, nil, fmt.Errorf("could not determine OAuth issuer")
	}

	// Try to find a valid authorization server from the list
	authServerInfo, issuer := h.findValidAuthServer(ctx, metadata.AuthorizationServers, blockPrivateIPs)
	if authServerInfo == nil {
		if len(metadata.AuthorizationServers) > 0 {
			slog.Warn("Resource metadata contained authorization_servers, " +
				"but none could be validated as actual OAuth authorization servers")
		}
		return "", nil, nil, fmt.Errorf("could not determine OAuth issuer")
	}

	// Determine base scopes: configured > WWW-Authenticate scope > PRM scopes_supported.
	// offline_access is appended only on fresh authorization (performOAuthFlow).
	scopes := h.resolveBaseScopes(challengeScopes, metadata.ScopesSupported)

	return issuer, scopes, authServerInfo, nil
}

// maxAuthorizationServers bounds how many entries of a protected resource's
// authorization_servers list are tried. The list is server-supplied and each
// entry costs up to four discovery requests, so an unbounded list could hold up
// the start of sign-in for minutes.
const maxAuthorizationServers = 5

// findValidAuthServer validates authorization servers and returns the first
// valid one, trying at most maxAuthorizationServers of them.
func (*Handler) findValidAuthServer(
	ctx context.Context,
	authServers []string,
	blockPrivateIPs bool,
) (*discovery.AuthServerInfo, string) {
	if len(authServers) > maxAuthorizationServers {
		slog.Debug("Resource metadata lists more authorization servers than are tried, ignoring the rest",
			"listed", len(authServers), "tried", maxAuthorizationServers)
		authServers = authServers[:maxAuthorizationServers]
	}
	for _, authServer := range authServers {
		slog.Debug("Validating authorization server", "server", authServer)

		authServerInfo, err := discovery.ValidateAndDiscoverAuthServer(ctx, authServer, blockPrivateIPs)
		if err != nil {
			slog.Debug("Authorization server validation failed", "server", authServer, "error", err)
			continue
		}

		// Found a valid authorization server
		slog.Debug("Using validated authorization server",
			"server", authServer, "issuer", authServerInfo.Issuer)
		return authServerInfo, authServerInfo.Issuer
	}

	return nil, ""
}

// tryDiscoverFromWellKnown attempts to discover the actual OAuth issuer
// by probing the server's well-known endpoints without validating issuer match
// This is useful when the issuer differs from the server URL (e.g., Atlassian case)
func (h *Handler) tryDiscoverFromWellKnown(
	ctx context.Context,
	remoteURL string,
	challengeScopes []string,
	blockPrivateIPs bool,
) (string, []string, *discovery.AuthServerInfo, error) {
	// First try to derive a base URL from the remote URL
	derivedURL := discovery.DeriveIssuerFromURL(remoteURL)
	if derivedURL == "" {
		return "", nil, nil, fmt.Errorf("could not derive base URL from %s", remoteURL)
	}

	// Try to discover the actual issuer without validation
	// This uses DiscoverActualIssuer which doesn't validate issuer match
	authServerInfo, err := discovery.ValidateAndDiscoverAuthServer(ctx, derivedURL, blockPrivateIPs)
	if err != nil {
		return "", nil, nil, fmt.Errorf("well-known discovery failed: %w", err)
	}

	// Successfully discovered the actual issuer
	if authServerInfo.Issuer != derivedURL {
		slog.Debug("Discovered actual issuer",
			"issuer", authServerInfo.Issuer, "server_url", derivedURL)
	}

	// Determine base scopes: configured > WWW-Authenticate scope > well-known defaults.
	// offline_access is appended only on fresh authorization (performOAuthFlow).
	scopes := h.resolveBaseScopes(challengeScopes, []string{"openid", "profile"})

	return authServerInfo.Issuer, scopes, authServerInfo, nil
}

// resolveBaseScopes selects the OAuth scopes for a remote server per MCP
// scope selection precedence:
//  1. Explicit operator-configured scopes (h.config.Scopes), returned untouched.
//  2. Scopes from the server's WWW-Authenticate challenge ("scope" parameter).
//  3. Fallback scopes for the active discovery path (RFC 9728 Protected Resource
//     Metadata scopes_supported, or well-known defaults), when non-empty.
//  4. Otherwise nil (omitting the scope parameter).
//
// It deliberately does not fall back to the authorization server's full
// scopes_supported list, and does not append offline_access here so cached
// token refresh never widens an existing grant.
func (h *Handler) resolveBaseScopes(challengeScopes, fallbackScopes []string) []string {
	if len(h.config.Scopes) > 0 {
		return slices.Clone(h.config.Scopes)
	}
	if len(challengeScopes) > 0 {
		slog.Debug("Resolved OAuth scopes from WWW-Authenticate challenge", "scopes", challengeScopes)
		return slices.Clone(challengeScopes)
	}
	if len(fallbackScopes) > 0 {
		slog.Debug("Resolved OAuth scopes from discovery metadata", "scopes", fallbackScopes)
		return slices.Clone(fallbackScopes)
	}
	return nil
}

// augmentScopesForFreshAuth appends offline_access for a fresh interactive
// authorization flow and reports whether it auto-added offline_access, when
// all of the following hold:
//   - scopes were not explicitly configured by the operator (h.config.Scopes),
//   - no pre-registered client credentials are configured (so ToolHive uses DCR
//     or its own CIMD identity rather than an operator-managed client whose
//     allowed scope list may exclude offline_access),
//   - baseScopes is non-empty (avoiding sending offline_access as the sole
//     scope, which on many servers overrides defaults or fails without openid),
//   - the authorization server advertises offline_access in scopes_supported
//     with refresh_token support (see supportsOfflineAccess).
//
// This runs only on fresh authorization (performOAuthFlow), never on cached
// token refresh (tryRestoreFromCachedTokens), so upgrading ToolHive does not
// widen an existing cached grant on refresh (RFC 6749 §6).
//
// Note: strict OIDC Core §11 servers may also require prompt=consent before
// issuing a refresh token even when offline_access is requested. Operators can
// configure oauth_params (for example {"prompt": "consent"}) via registry
// oauth_config or the API's oauth_params field when endpoints are configured
// or discovered from authorization server metadata / DCR (there is no CLI flag
// for oauth_params today, and the OIDC-discovery fallback in
// CreateOAuthConfigFromOIDC does not forward OAuthParams).
func (h *Handler) augmentScopesForFreshAuth(
	baseScopes []string,
	authServerInfo *discovery.AuthServerInfo,
) ([]string, bool) {
	if len(h.config.Scopes) > 0 || len(baseScopes) == 0 {
		return slices.Clone(baseScopes), false
	}

	scopes := slices.Clone(baseScopes)
	if !h.hasPreConfiguredClient() &&
		supportsOfflineAccess(authServerInfo) &&
		!slices.Contains(scopes, offlineAccessScope) {
		scopes = append(scopes, offlineAccessScope)
		slog.Debug("Appended offline_access scope for fresh OAuth flow", "scopes", scopes)
		return scopes, true
	}

	return scopes, false
}

// hasPreConfiguredClient reports whether the operator supplied static OAuth
// client credentials rather than relying on ToolHive-managed registration
// (DCR or CIMD).
func (h *Handler) hasPreConfiguredClient() bool {
	return h.config.ClientID != "" || h.config.clientSecret() != "" || h.config.ClientSecretFile != ""
}

// supportsOfflineAccess reports whether the authorization server advertises
// offline_access in scopes_supported and supports the refresh_token grant.
// When grant_types_supported is omitted, this returns true as a deliberate
// lenient heuristic: RFC 8414 §2 defaults an omitted list to
// ["authorization_code", "implicit"], but many servers omit
// grant_types_supported while explicitly advertising offline_access in
// scopes_supported to signal refresh token support.
func supportsOfflineAccess(authServerInfo *discovery.AuthServerInfo) bool {
	if authServerInfo == nil {
		return false
	}
	if !slices.Contains(authServerInfo.ScopesSupported, offlineAccessScope) {
		return false
	}
	if len(authServerInfo.GrantTypesSupported) == 0 {
		return true
	}
	return slices.Contains(authServerInfo.GrantTypesSupported, oauthproto.GrantTypeRefreshToken)
}

// shouldUseCIMD reports whether the CIMD client_id should be presented to the AS.
// The AS must advertise CIMD support and no pre-configured credentials may be set.
// Mirrors shouldDynamicallyRegisterClient in pkg/auth/discovery for consistency.
func shouldUseCIMD(authServerInfo *discovery.AuthServerInfo, flowConfig *discovery.OAuthFlowConfig) bool {
	if authServerInfo == nil || !authServerInfo.ClientIDMetadataDocumentSupported {
		return false
	}
	return flowConfig.ClientID == "" && flowConfig.ClientSecret == ""
}

// isCIMDRejectionError returns true if err indicates the AS rejected the CIMD
// client_id. Only the RFC 6749 error codes invalid_client and unauthorized_client
// trigger a DCR retry; all other errors — including invalid_request and
// token-exchange failures — surface as-is.
//
// CIMD rejection can surface from two stages:
//   - Authorization endpoint: AS redirects to callback with error=invalid_client;
//     flow.go formats this as "OAuth error: <code> - <description>" (a plain error).
//   - Token endpoint: oauth2.RetrieveError with ErrorCode set.
func isCIMDRejectionError(err error) bool {
	if err == nil {
		return false
	}
	// Token endpoint rejection — structured error from golang.org/x/oauth2.
	var rerr *oauth2.RetrieveError
	if errors.As(err, &rerr) {
		switch rerr.ErrorCode {
		case "invalid_client", "unauthorized_client":
			return true
		}
		return false
	}
	// Authorization endpoint rejection — flow.go formats callback errors as
	// "OAuth error: <code> - <description>". Check for the code after the prefix.
	msg := err.Error()
	return strings.HasPrefix(msg, "OAuth error: invalid_client") ||
		strings.HasPrefix(msg, "OAuth error: unauthorized_client")
}
