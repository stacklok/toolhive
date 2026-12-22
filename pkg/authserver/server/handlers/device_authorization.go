// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"authelia.com/provider/oauth2"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// maxDeviceCodeGenerationAttempts bounds retries when a freshly generated
// device_code/user_code pair collides with an existing pending request.
// Collision probability is astronomically small (32 bytes / 8 chars of
// crypto/rand output each); this only guards against exhausting the request
// with retries if storage is somehow degenerate.
const maxDeviceCodeGenerationAttempts = 5

// userCodeCharset is RFC 8628's suggested character set for the human-typed
// user_code: uppercase letters and digits with the visually ambiguous
// characters I, O, 0, and 1 removed, so a user reading the code off a screen
// cannot mistype it as a different valid character.
const userCodeCharset = "BCDFGHJKLMNPQRSTVWXZ0123456789"

// userCodeGroupLength is the length of each hyphen-separated group in the
// generated user_code (RFC 8628's example format is XXXX-XXXX).
const userCodeGroupLength = 4

// deviceAuthorizationResponse is the RFC 8628 Section 3.2 response body.
type deviceAuthorizationResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete,omitempty"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval,omitempty"`
}

// clientAuthenticator is satisfied by *oauth2.Fosite (the concrete type
// behind every oauth2.Provider this codebase constructs). It is
// asserted out of h.provider rather than added to a wider interface because
// oauth2.Provider itself does not expose AuthenticateClient -- it is
// only called internally by NewAccessRequest, the revocation handler, and
// the PAR handler.
type clientAuthenticator interface {
	AuthenticateClient(ctx context.Context, r *http.Request, form url.Values) (oauth2.Client, string, error)
}

// DeviceAuthorizationHandler handles POST /oauth/device_authorization
// requests (RFC 8628 Section 3.1). It is only mounted when the server
// config enables the device-code grant — see OAuthRoutes.
//
// The request body is application/x-www-form-urlencoded, per RFC 8628
// Section 3.1; the response body is JSON, per Section 3.2.
//
// RFC 8628 Section 3.1 requires client authentication "using the same
// method that the [token endpoint] supports" -- so this handler
// authenticates through h.provider's own AuthenticateClient, the exact
// mechanism NewAccessRequest invokes at the token endpoint (client_secret_basic
// / client_secret_post / private_key_jwt / SPIFFE, per how this server's
// AuthorizationServerConfig configured it), rather than a bare GetClient
// lookup that would let anyone who learns a confidential client's client_id
// mint device_code/user_code pairs on that client's behalf without its secret.
func (h *Handler) DeviceAuthorizationHandler(w http.ResponseWriter, req *http.Request) {
	ctx := req.Context()

	req.Body = http.MaxBytesReader(w, req.Body, MaxDCRBodySize)
	if err := req.ParseForm(); err != nil {
		h.refuseDeviceAuthorization(w, req, coreaudit.NewAnonymousActor(),
			http.StatusBadRequest, "invalid_request", "failed to parse request body")
		return
	}

	clientID := req.PostForm.Get("client_id")
	claimed := claimedClientActor(clientID)
	if clientID == "" {
		h.refuseDeviceAuthorization(w, req, claimed,
			http.StatusBadRequest, "invalid_request", "The client_id parameter is required.")
		return
	}

	// Refuse before authenticating the client when the bucket is already
	// empty, without spending a token. Authentication records a
	// private_key_jwt assertion's jti, so refusing only after it would make
	// the client's retry of the same assertion fail with invalid_client.
	if h.deviceAuthorizationLimiter != nil && h.deviceAuthorizationLimiter.Tokens() < 1 {
		writeDeviceAuthorizationRateLimited(w)
		h.auditDeviceAuthorization(req, claimed, coreaudit.OutcomeDenied, reasonRateLimited, "", nil)
		return
	}

	authenticator, ok := h.provider.(clientAuthenticator)
	if !ok {
		// Should never happen: every provider this codebase constructs is
		// *fosite.Fosite. A test double substituting h.provider without this
		// method would hit this path.
		slog.Error("device authorization: provider does not support client authentication", "client_id", clientID)
		h.refuseDeviceAuthorization(w, req, claimed,
			http.StatusInternalServerError, "server_error", "failed to authenticate client")
		return
	}
	client, _, err := authenticator.AuthenticateClient(ctx, req, req.PostForm)
	if err != nil {
		if errors.Is(err, storage.ErrCIMDRateLimited) {
			writeCIMDRateLimitedOAuth(w)
			h.auditDeviceAuthorization(req, claimed, coreaudit.OutcomeDenied, reasonCIMDRateLimited, "", nil)
			return
		}
		rfcErr := oauth2.ErrorToRFC6749Error(err)
		slog.Debug("device authorization: client authentication failed", "client_id", clientID, "error", err)
		h.refuseDeviceAuthorization(w, req, claimed, rfcErr.CodeField, rfcErr.ErrorField, rfcErr.GetDescription())
		return
	}
	actor := h.deviceClientActor(client)
	if !client.GetGrantTypes().Has(oauthproto.GrantTypeDeviceCode) {
		h.refuseDeviceAuthorization(w, req, actor, http.StatusBadRequest, "unauthorized_client",
			"The OAuth 2.0 Client is not allowed to use authorization grant 'urn:ietf:params:oauth:grant-type:device_code'.")
		return
	}

	requestedScopes := strings.Fields(req.PostForm.Get("scope"))
	scopes, _, dcrErr := registration.ValidateScopes(requestedScopes, h.config.ScopesSupported)
	if dcrErr != nil {
		h.refuseDeviceAuthorization(w, req, actor, http.StatusBadRequest, "invalid_scope", dcrErr.ErrorDescription)
		return
	}

	// Spend a token only now, when the request is about to store a device
	// request: a request that failed validation stores nothing and must not
	// drain the per-process bucket for legitimate clients. Nil when device
	// flow is disabled or in tests that construct Handler directly.
	if h.deviceAuthorizationLimiter != nil && !h.deviceAuthorizationLimiter.Allow() {
		writeDeviceAuthorizationRateLimited(w)
		h.auditDeviceAuthorization(req, actor, coreaudit.OutcomeDenied, reasonRateLimited, "", nil)
		return
	}

	device, err := h.storeNewDeviceRequest(ctx, client.GetID(), scopes, client.GetAudience())
	if err != nil {
		slog.Error("device authorization: failed to store device request", "client_id", clientID, "error", err)
		h.refuseDeviceAuthorization(w, req, actor,
			http.StatusInternalServerError, "server_error", "failed to create device authorization request")
		return
	}

	// The verification page is a browser-facing endpoint like /oauth/authorize,
	// so it is advertised from the same base URL. The browser-binding cookie the
	// page sets is host-only and must reach /oauth/callback, which lives on the
	// browser-facing host; advertising the page from the issuer would strand the
	// cookie whenever the two hosts differ.
	verificationURI := h.config.GetAuthorizationEndpointBaseURL() + "/oauth/device"
	response := deviceAuthorizationResponse{
		DeviceCode:              device.DeviceCode,
		UserCode:                device.UserCode,
		VerificationURI:         verificationURI,
		VerificationURIComplete: verificationURI + "?user_code=" + url.QueryEscape(device.UserCode),
		ExpiresIn:               int(storage.DefaultDeviceRequestTTL.Seconds()),
		Interval:                int(h.deviceCodeInterval.Seconds()),
	}

	slog.Debug("issued device authorization request", "client_id", clientID)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(response); err != nil {
		slog.Error("failed to encode device authorization response", "error", err)
	}
	h.auditDeviceAuthorization(req, actor, coreaudit.OutcomeSuccess, "", device.DeviceCode, scopes)
}

// storeNewDeviceRequest generates a fresh device_code/user_code pair and
// persists it as pending, retrying on a colliding code up to
// maxDeviceCodeGenerationAttempts times.
func (h *Handler) storeNewDeviceRequest(
	ctx context.Context, clientID string, scopes, audience []string,
) (*storage.DeviceRequest, error) {
	var lastErr error
	for attempt := 0; attempt < maxDeviceCodeGenerationAttempts; attempt++ {
		deviceCode, err := generateDeviceCode()
		if err != nil {
			return nil, fmt.Errorf("generate device_code: %w", err)
		}
		userCode, err := generateUserCode()
		if err != nil {
			return nil, fmt.Errorf("generate user_code: %w", err)
		}
		device := &storage.DeviceRequest{
			DeviceCode: deviceCode,
			UserCode:   userCode,
			ClientID:   clientID,
			Scopes:     scopes,
			Audience:   audience,
			Status:     storage.DeviceRequestStatusPending,
			Interval:   h.deviceCodeInterval,
			CreatedAt:  time.Now(),
		}
		err = h.deviceStorage.StoreDeviceRequest(ctx, device)
		if err == nil {
			return device, nil
		}
		if !errors.Is(err, storage.ErrAlreadyExists) {
			return nil, err
		}
		lastErr = err
	}
	return nil, fmt.Errorf("exhausted %d attempts generating a unique device/user code: %w",
		maxDeviceCodeGenerationAttempts, lastErr)
}

// generateDeviceCode returns a high-entropy, opaque device_code: 32 bytes of
// crypto/rand, base64url-encoded without padding.
func generateDeviceCode() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// generateUserCode returns a short, human-typeable code in RFC 8628's
// example "XXXX-XXXX" format, drawn from userCodeCharset via crypto/rand so
// it carries enough entropy to resist online guessing within the device
// request's TTL.
//
// Bytes at or above maxUsableRandByte are rejected and redrawn rather than
// reduced with '%', so every retained byte maps onto the charset with equal
// probability. Without rejection, 256 % len(userCodeCharset) leftover values
// would wrap around to the charset's low indices, making those characters
// marginally more likely than the rest.
func generateUserCode() (string, error) {
	const length = userCodeGroupLength * 2
	charsetLen := byte(len(userCodeCharset))
	//nolint:gosec // G115: charsetLen is len(userCodeCharset) == 30 at compile time,
	// so 256/30*30 == 240, well within byte range -- not a runtime-controlled value.
	maxUsableRandByte := byte(256/int(charsetLen)) * charsetLen

	idx := make([]byte, length)
	buf := make([]byte, 1)
	for i := 0; i < length; {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		if buf[0] >= maxUsableRandByte {
			continue
		}
		idx[i] = userCodeCharset[buf[0]%charsetLen]
		i++
	}
	return string(idx[:userCodeGroupLength]) + "-" + string(idx[userCodeGroupLength:]), nil
}

// refuseDeviceAuthorization answers a device authorization request by actor
// with the OAuth error errorCode, description and statusCode, and writes its
// audit event: a refusal with errorCode as the reason, or outcome error for a
// 5xx.
func (h *Handler) refuseDeviceAuthorization(
	w http.ResponseWriter, req *http.Request, actor coreaudit.Actor, statusCode int, errorCode, description string,
) {
	writeOAuthError(w, statusCode, errorCode, description)
	h.auditDeviceAuthorization(req, actor, refusalOutcome(statusCode), errorCode, "", nil)
}

// writeOAuthError writes a bare RFC 6749-shaped JSON error body. Unlike
// writeDCRError (registration.DCRError, RFC 7591 Section 3.2.2's dedicated
// shape), it is for responses written without a fosite.AccessRequester to hand
// to h.provider.WriteAccessError/WriteAuthorizeError (the device authorization
// endpoint, and the token endpoint's CIMD rate-limit response through
// writeCIMDRateLimitedOAuth), so it mirrors their JSON shape directly.
func writeOAuthError(w http.ResponseWriter, statusCode int, errorCode, description string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(statusCode)
	body := struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description,omitempty"`
	}{Error: errorCode, ErrorDescription: description}
	if err := json.NewEncoder(w).Encode(body); err != nil {
		slog.Debug("failed to encode OAuth error response", "error", err)
	}
}

// writeDeviceAuthorizationRateLimited answers a device authorization request
// refused by deviceAuthorizationLimiter.
func writeDeviceAuthorizationRateLimited(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	http.Error(w, "rate limit exceeded, retry later", http.StatusTooManyRequests)
}
