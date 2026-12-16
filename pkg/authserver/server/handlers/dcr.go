// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"authelia.com/provider/oauth2"
	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// MaxDCRBodySize is the maximum allowed size for DCR request bodies (64KB).
// This prevents DoS attacks via extremely large payloads while being generous
// enough for legitimate requests with multiple redirect URIs.
//
// It is also the single source of truth for the auth server's endpoint-wide
// request-body limit, keeping that outer limit aligned with the DCR handler's
// defense-in-depth limit.
const MaxDCRBodySize = 64 * 1024

// RegisterClientHandler handles POST /oauth/register requests.
// It implements RFC 7591 Dynamic Client Registration for public clients with
// loopback redirect URIs, and additionally for confidential clients with
// https non-loopback redirect URIs when AllowConfidentialClientRegistration
// is set. Token-only servers accept only private_key_jwt clients registered
// for RFC 8693 token exchange.
func (h *Handler) RegisterClientHandler(w http.ResponseWriter, req *http.Request) {
	ctx := req.Context()

	// Limit request body size to prevent DoS attacks
	req.Body = http.MaxBytesReader(w, req.Body, MaxDCRBodySize)

	// Validate Content-Type header (RFC 7591 requires application/json)
	contentType := req.Header.Get("Content-Type")
	if !strings.HasPrefix(contentType, "application/json") {
		h.refuseRegistration(w, req, http.StatusBadRequest, &registration.DCRError{
			Error:            registration.DCRErrorInvalidClientMetadata,
			ErrorDescription: "Content-Type must be application/json",
		})
		return
	}

	// Parse request body. oauthproto.ScopeList.UnmarshalJSON handles both
	// RFC 7591 wire formats for "scope" (space-delimited string or JSON
	// array) so we accept either shape transparently here.
	var dcrReq oauthproto.DynamicClientRegistrationRequest
	if err := json.NewDecoder(req.Body).Decode(&dcrReq); err != nil {
		h.refuseRegistration(w, req, http.StatusBadRequest, &registration.DCRError{
			Error:            registration.DCRErrorInvalidClientMetadata,
			ErrorDescription: decodeErrorDescription(err),
		})
		return
	}

	// Validate request. h.config.AllowConfidentialClientRegistration gates whether
	// client_secret_basic / client_secret_post registrations are accepted.
	validated, dcrErr := h.validateDCRRequest(&dcrReq)
	if dcrErr != nil {
		h.refuseRegistration(w, req, http.StatusBadRequest, dcrErr)
		return
	}

	// Validate requested scopes against server's supported scopes
	scopes, droppedDefaults, dcrErr := registration.ValidateScopes(dcrReq.Scopes, h.config.ScopesSupported)
	if dcrErr != nil {
		h.refuseRegistration(w, req, http.StatusBadRequest, dcrErr)
		return
	}

	// Union with the operator-configured scope baseline. RFC 7591 §3.2.1 permits
	// the AS to replace requested client metadata values during registration; we
	// use that to expand the registered scope set so a client whose DCR request
	// narrowed the scope field can still request the baseline at /oauth/authorize.
	// h.config.BaselineClientScopes is validated at startup to be a subset of
	// ScopesSupported, so the union is guaranteed to be a subset of advertised
	// scopes. Operators should keep the baseline narrow (e.g. openid,
	// offline_access) — every DCR-registered client gains the ability to request
	// these scopes at /oauth/authorize regardless of what they registered with.
	if len(h.config.BaselineClientScopes) > 0 {
		effective := registration.UnionScopes(scopes, h.config.BaselineClientScopes)
		if !slices.Equal(effective, scopes) {
			// Baseline-driven expansion is the intended behavior whenever
			// baseline_client_scopes is configured, so per-registration
			// audit lives at Debug rather than Warn. Operator-visible
			// signal that the baseline is in effect comes from a one-time
			// Info log at server startup (NewAuthorizationServerConfig).
			slog.Debug("DCR registered scope set expanded by baseline_client_scopes",
				"client_name", validated.ClientName,
				"requested", scopes,
				"effective", effective,
				"baseline", h.config.BaselineClientScopes,
			)
			scopes = effective
		}
	}

	// Generate client ID
	clientID := uuid.NewString()

	// A request that declared itself public but whose redirect_uris exactly
	// matches an operator-configured force-confidential entry is registered
	// as confidential anyway (RFC 7591 §3.2.1 permits the server to
	// substitute client metadata). See Config.ForceConfidentialRedirectURIs
	// for the rationale: some MCP clients declare "none" and then refuse to
	// proceed without a client_secret.
	forcedURI, effectiveAuthMethod, dcrErr := resolveForceConfidentialOverride(validated, h.config.ForceConfidentialRedirectURIs)
	if dcrErr != nil {
		h.refuseRegistration(w, req, http.StatusBadRequest, dcrErr)
		return
	}
	if forcedURI != "" {
		slog.Warn("DCR: forcing confidential client registration for redirect_uri "+
			"that requested token_endpoint_auth_method 'none'",
			"client_id", clientID,
			"redirect_uri", forcedURI,
		)
	}

	fositeClient, clientSecret, err := buildDCRClient(
		clientID, forcedURI != "", effectiveAuthMethod, validated, scopes, h.config.AllowedAudiences,
		validated.JWKS, validated.TokenEndpointAuthSigningAlg)
	if err != nil {
		slog.Error("failed to create client", "error", err)
		h.refuseRegistration(w, req, http.StatusInternalServerError, &registration.DCRError{
			Error:            "server_error",
			ErrorDescription: "failed to create client",
		})
		return
	}

	// Register client
	if err := h.storage.RegisterClient(ctx, fositeClient); err != nil {
		if errors.Is(err, storage.ErrClientCapacity) {
			h.dcrMetrics.recordCapacityRejection(ctx)
			h.capacityWarner.rejected(ctx, err)
			w.Header().Set("Retry-After", strconv.Itoa(capacityRetryAfterSeconds(err)))
			writeDCRError(w, http.StatusServiceUnavailable, &registration.DCRError{
				Error:            "server_error",
				ErrorDescription: "client registration capacity reached; try again later",
			})
			// A 503 on the wire, but a refusal: the server is working as
			// configured, the registration just does not fit under the cap.
			h.auditRegistrationRefused(req, coreaudit.OutcomeDenied, reasonRegistrationCapReached)
			return
		}
		slog.Error("failed to register client", "error", err)
		h.refuseRegistration(w, req, http.StatusInternalServerError, &registration.DCRError{
			Error:            "server_error",
			ErrorDescription: "failed to register client",
		})
		return
	}

	// Successful DCR registration is a normal operational event, not a
	// long-running operation, so it logs at Debug to stay silent at INFO+.
	// client_id, software_id, token_endpoint_auth_method, and scopes are
	// public client metadata per RFC 7591 and not credentials. If audit
	// signal is desired in future, the right home is a dedicated audit-
	// log emission path rather than promoting this record to INFO.
	//
	// Note: the "issuer" attribute here identifies THIS server (the
	// ToolHive-embedded AS that is performing the registration), not the
	// upstream AS being registered against. That distinction is important
	// when correlating these logs with the resolver's logs in
	// pkg/auth/dcr/resolver.go, which use "issuer" to mean the
	// upstream AS. The two uses live at opposite ends of the DCR flow.
	// No "upstream" attribute is emitted because the /oauth/register
	// endpoint has no upstream concept.
	//nolint:gosec // G706: client_id is public metadata per RFC 7591.
	slog.Debug("registered new DCR client",
		h.dcrClientLogAttrs(clientID, validated.SoftwareID, effectiveAuthMethod, scopes, droppedDefaults)...)

	// Build response per RFC 7591 Section 3.2.1.
	// Scopes reflects the scopes actually granted to this client: the
	// client-supplied scope set was validated against ScopesSupported by
	// ValidateScopes above, then (if configured) unioned with
	// BaselineClientScopes — which is itself guaranteed by startup-time
	// validation to be a subset of ScopesSupported. The unioned set is NOT
	// re-validated here. ScopeList.MarshalJSON emits the RFC 7591 §2
	// space-delimited wire form on the way out.
	issuedAt := time.Now().Unix()
	response := oauthproto.DynamicClientRegistrationResponse{
		ClientID:                    clientID,
		ClientIDIssuedAt:            issuedAt,
		RedirectURIs:                validated.RedirectURIs,
		ClientName:                  validated.ClientName,
		TokenEndpointAuthMethod:     effectiveAuthMethod,
		GrantTypes:                  validated.GrantTypes,
		ResponseTypes:               validated.ResponseTypes,
		Scopes:                      oauthproto.ScopeList(scopes),
		JWKS:                        validated.JWKS,
		JWKSURI:                     validated.JWKSURI,
		TokenEndpointAuthSigningAlg: validated.TokenEndpointAuthSigningAlg,
	}
	if clientSecret != "" {
		// client_secret_expires_at is 0 ("does not expire", RFC 7591 §2): the
		// storage TTL on a DCR-issued client is refreshed by RenewClientTTL on
		// every token exchange, so an actively used registration never expires
		// and advertising issued_at+TTL would be false. Advertising a real
		// expiry would also make ToolHive's own DCR client (which acts on this
		// field, pkg/auth/dcr/resolver.go) re-register against a ToolHive auth
		// server every TTL while its existing registration is still live,
		// orphaning the old row — the registration bloat the TTL exists to
		// prevent. An unused or idle registration still expires (after
		// DefaultUnusedDCRClientTTL or DefaultDCRClientTTL), but
		// re-registration mints a new client_id either way, so the field
		// cannot usefully describe that case.
		response.ClientSecret = clientSecret
		response.ClientSecretExpiresAt = new(int64) // 0: does not expire
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusCreated)
	if err := json.NewEncoder(w).Encode(response); err != nil {
		slog.Error("failed to encode DCR response", "error", err)
	}
	h.auditClientRegistered(req, clientID, validated, effectiveAuthMethod)
}

func (h *Handler) validateDCRRequest(
	req *oauthproto.DynamicClientRegistrationRequest,
) (*oauthproto.DynamicClientRegistrationRequest, *registration.DCRError) {
	validated, dcrErr := registration.ValidateDCRRequest(
		req, h.config.AllowConfidentialClientRegistration, h.config.AllowPrivateKeyJWTRegistration)
	if dcrErr != nil {
		return validated, dcrErr
	}
	// validated.GrantTypes is the effective, post-defaulting grant set (e.g. an
	// empty grant_types on a private_key_jwt request defaults to token exchange
	// inside registration.validateGrantTypes), so this check catches both an
	// explicit and an implicit token-exchange request. Without it, DCR would
	// register a client whose GetGrantTypes() durably includes token exchange
	// even though the RFC 8693 factory is never registered at the token
	// endpoint when disabled, and every token request against that client
	// would fail confusingly with unsupported_grant_type instead of being
	// rejected here at registration time.
	if !h.config.TokenExchangeEnabled && slices.Contains(validated.GrantTypes, oauthproto.GrantTypeTokenExchange) {
		return nil, &registration.DCRError{
			Error:            registration.DCRErrorInvalidClientMetadata,
			ErrorDescription: "token exchange is disabled on this authorization server",
		}
	}
	if !h.tokenOnly {
		return validated, nil
	}
	if validated.TokenEndpointAuthMethod == oauthproto.TokenEndpointAuthMethodPrivateKeyJWT &&
		slices.Contains(validated.GrantTypes, oauthproto.GrantTypeTokenExchange) {
		return validated, nil
	}
	return nil, &registration.DCRError{
		Error:            registration.DCRErrorInvalidClientMetadata,
		ErrorDescription: "token-only authorization servers only permit private_key_jwt token-exchange registrations",
	}
}

// dcrClientLogAttrs builds the attribute list for the "registered new DCR
// client" record. dropped_defaults is attached only when the request omitted
// scope and scopes_supported did not carry the full default set (see issue
// #6186): recording it here — after the baseline union and the client_id
// mint upstream — means "scopes" is the set the client actually holds and
// the drop correlates with the client's later log lines. The drop itself is
// fully determined by startup config; the one-time operator-facing signal
// lives in Config.applyDefaults.
func (h *Handler) dcrClientLogAttrs(
	clientID, softwareID, effectiveAuthMethod string, scopes, droppedDefaults []string,
) []any {
	attrs := []any{
		"client_id", clientID,
		"software_id", softwareID,
		"token_endpoint_auth_method", effectiveAuthMethod,
		"scopes", scopes,
	}
	if len(droppedDefaults) > 0 {
		attrs = append(attrs, "dropped_defaults", droppedDefaults)
	}
	if issuer := h.issuer(); issuer != "" {
		attrs = append(attrs, "issuer", issuer)
	}
	return attrs
}

// resolveForceConfidentialOverride checks whether validated's redirect_uris
// match an operator-configured force-confidential entry and the request
// declared (or defaulted to) "none". It returns the matched URI ("" if no
// override applies) and the auth method that should actually be used to
// build and report the client.
//
// The override is reported as client_secret_post, never client_secret_basic:
// the Python MCP SDK these clients are typically built on constrains
// token_endpoint_auth_method to ["none", "client_secret_post"], and
// client_secret_basic is rejected there.
//
// A matched override upgrades the WHOLE registration to confidential, so the
// entire redirect_uris list — not just the matched entry — must pass the
// same https non-loopback policy the ordinary confidential path enforces
// (validateAuthMethod). Without this, a request mixing a matched https URI
// with an unrelated loopback URI would mint a secret for a client that also
// has a loopback callback, which the ordinary path already rejects. The
// registration is rejected rather than silently downgraded to public: a
// silent downgrade would hand back a public registration with no secret,
// reproducing the exact confusing failure this override exists to fix.
func resolveForceConfidentialOverride(
	validated *oauthproto.DynamicClientRegistrationRequest, forceConfidentialURIs []string,
) (forcedURI, effectiveAuthMethod string, dcrErr *registration.DCRError) {
	effectiveAuthMethod = validated.TokenEndpointAuthMethod
	if effectiveAuthMethod != oauthproto.TokenEndpointAuthMethodNone {
		return "", effectiveAuthMethod, nil
	}
	forcedURI = matchForceConfidentialRedirectURI(validated.RedirectURIs, forceConfidentialURIs)
	if forcedURI == "" {
		return "", effectiveAuthMethod, nil
	}
	effectiveAuthMethod = oauthproto.TokenEndpointAuthMethodClientSecretPost
	if dcrErr := registration.ValidateConfidentialRedirectURIs(validated.RedirectURIs, effectiveAuthMethod); dcrErr != nil {
		return "", "", dcrErr
	}
	return forcedURI, effectiveAuthMethod, nil
}

// buildDCRClient mints a client_secret when effectiveAuthMethod requires one
// and constructs the fosite client for a DCR registration. forced selects the
// plain *fosite.DefaultClient shape (registration.NewConfidentialPlain) used
// for a force-confidential override, rather than the OIDC shape
// registration.New produces for an ordinary confidential registration: fosite
// only enforces token_endpoint_auth_method on clients implementing
// fosite.OpenIDConnectClient, and an overridden client's credential
// presentation (HTTP Basic vs. form body) is unknown in advance, so the
// plain shape — which accepts either — is required there.
//
// Any client_secret field on the incoming request is ignored — secrets are
// always server-generated. The plaintext is returned to the caller exactly
// once; only its SHA-256 hash is stored.
func buildDCRClient(
	clientID string,
	forced bool,
	effectiveAuthMethod string,
	validated *oauthproto.DynamicClientRegistrationRequest,
	scopes, allowedAudiences []string,
	jwks *jose.JSONWebKeySet, signingAlgorithm string,
) (client oauth2.Client, clientSecret string, err error) {
	if effectiveAuthMethod != oauthproto.TokenEndpointAuthMethodNone &&
		effectiveAuthMethod != oauthproto.TokenEndpointAuthMethodPrivateKeyJWT {
		clientSecret, err = registration.GenerateClientSecret()
		if err != nil {
			return nil, "", fmt.Errorf("failed to generate client secret: %w", err)
		}
	}

	if forced {
		client, err = registration.NewConfidentialPlain(registration.Config{
			ID:            clientID,
			ClientName:    validated.ClientName,
			Secret:        clientSecret,
			RedirectURIs:  validated.RedirectURIs,
			GrantTypes:    validated.GrantTypes,
			ResponseTypes: validated.ResponseTypes,
			Scopes:        scopes,
			Audience:      allowedAudiences,
		})
	} else {
		client, err = registration.New(registration.Config{
			ID:                                clientID,
			ClientName:                        validated.ClientName,
			Secret:                            clientSecret,
			RedirectURIs:                      validated.RedirectURIs,
			TokenEndpointAuthMethod:           validated.TokenEndpointAuthMethod,
			GrantTypes:                        validated.GrantTypes,
			ResponseTypes:                     validated.ResponseTypes,
			Scopes:                            scopes,
			Audience:                          allowedAudiences,
			JSONWebKeys:                       jwks,
			TokenEndpointAuthSigningAlgorithm: signingAlgorithm,
		})
	}
	if err != nil {
		return nil, "", err
	}
	return client, clientSecret, nil
}

// matchForceConfidentialRedirectURI returns the first entry in redirectURIs
// that is an exact match for one of the operator-configured
// forceConfidentialURIs, or "" if none match. Matching is deliberately exact
// (not prefix or scheme-relaxed): an attacker who registers with someone
// else's callback URI is issued a secret for a client whose authorization
// codes are delivered to that someone else's redirect endpoint, so exact
// matching does not hand out a usable credential for another client.
func matchForceConfidentialRedirectURI(redirectURIs, forceConfidentialURIs []string) string {
	for _, uri := range redirectURIs {
		if slices.Contains(forceConfidentialURIs, uri) {
			return uri
		}
	}
	return ""
}

// refuseRegistration answers req with dcrErr and statusCode, and writes the
// registration's audit event: a refusal with the DCR error code as the reason,
// or outcome error for a 5xx.
func (h *Handler) refuseRegistration(
	w http.ResponseWriter, req *http.Request, statusCode int, dcrErr *registration.DCRError,
) {
	writeDCRError(w, statusCode, dcrErr)
	h.auditRegistrationRefused(req, refusalOutcome(statusCode), dcrErr.Error)
}

// writeDCRError writes a DCR error response per RFC 7591 Section 3.2.2.
func writeDCRError(w http.ResponseWriter, statusCode int, dcrErr *registration.DCRError) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	// Encoding errors are not recoverable (headers already written), log for diagnostics
	if err := json.NewEncoder(w).Encode(dcrErr); err != nil {
		slog.Debug("failed to encode DCR error response", "error", err)
	}
}

// capacityRetryAfterSeconds returns the Retry-After value for a DCR cap
// rejection: the seconds until the oldest counted client expires, which is
// the earliest moment a slot can free up, rounded up and at least 1.
func capacityRetryAfterSeconds(err error) int {
	var capErr *storage.ClientCapacityError
	if !errors.As(err, &capErr) {
		return 1
	}
	return max(int((capErr.RetryAfter+time.Second-1)/time.Second), 1)
}

// decodeErrorDescription names the inline jwks checks that run while the
// request body is decoded, so a client sending a private key or an oversized
// key set learns why, and reports any other decode failure generically.
func decodeErrorDescription(err error) string {
	switch {
	case errors.Is(err, oauthproto.ErrPrivateJWKMember):
		return "jwks must contain valid public signing keys"
	case errors.Is(err, oauthproto.ErrInlineJWKSTooLarge):
		return err.Error()
	default:
		return "invalid JSON request body"
	}
}
