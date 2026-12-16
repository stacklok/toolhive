// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	providerjose "authelia.com/provider/jose"
	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/token/jwt"
	"github.com/go-jose/go-jose/v4"

	"github.com/stacklok/toolhive/pkg/authserver/internal/oauth2jose"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// hmacTokenPrefix preserves the "ory_ac_" / "ory_rt_" / "ory_at_" opaque token
// prefix format so rolling upgrades remain wire-compatible with in-flight tokens
// issued by pre-migration pods.
const hmacTokenPrefix = "ory_%s_"

// Signer holds the server's signing key. It exposes SignIDJAG, for ID-JAGs, and
// AccessTokenStrategy, for access tokens. It never hands out the raw jwt.Strategy
// directly so callers cannot bypass typ enforcement.
type Signer struct {
	key *jose.JSONWebKey
	raw jwt.Strategy
	alg string
	kid string
}

// NewSigner returns the Signer for key, a go-jose v4 key.
func NewSigner(key *jose.JSONWebKey) *Signer {
	if key == nil {
		return &Signer{}
	}
	keyCopy := *key
	if keyCopy.Use == "" {
		keyCopy.Use = jwt.JSONWebTokenUseSignature
	}
	if keyCopy.Algorithm == "" {
		keyCopy.Algorithm = inferSigningAlg(keyCopy.Key)
	}
	providerKey := oauth2jose.ToProviderKey(&keyCopy)
	issuer := jwt.NewDefaultIssuerUnverifiedFromJWKS(&providerjose.JSONWebKeySet{
		Keys: []providerjose.JSONWebKey{*providerKey},
	})
	return &Signer{
		key: &keyCopy,
		raw: &jwt.DefaultStrategy{Issuer: issuer},
		alg: keyCopy.Algorithm,
		kid: keyCopy.KeyID,
	}
}

func inferSigningAlg(key any) string {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return string(providerjose.RS256)
	case *ecdsa.PrivateKey:
		switch k.Curve {
		case elliptic.P256():
			return string(providerjose.ES256)
		case elliptic.P384():
			return string(providerjose.ES384)
		case elliptic.P521():
			return string(providerjose.ES512)
		}
	case ed25519.PrivateKey:
		return string(providerjose.EdDSA)
	}
	return string(providerjose.RS256)
}

// encodeCompactJWS marshals claims with Go's encoding/json and signs them with
// go-jose/v4. Using encoding/json directly preserves json.RawMessage claim
// values (such as RFC 9396 authorization_details with large integers or
// pre-signed escape sequences) byte-for-byte.
func (s *Signer) encodeCompactJWS(claims map[string]any, extraHeaders map[string]any) (string, string, error) {
	if s == nil || s.key == nil {
		return "", "", errNoSigner
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", "", fmt.Errorf("failed to marshal JWT claims: %w", err)
	}
	opts := (&jose.SignerOptions{}).WithHeader(jose.HeaderKey("kid"), s.kid)
	for k, v := range extraHeaders {
		if k == "alg" || k == "kid" {
			continue
		}
		opts = opts.WithHeader(jose.HeaderKey(k), v)
	}
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.SignatureAlgorithm(s.alg),
		Key:       s.key.Key,
	}, opts)
	if err != nil {
		return "", "", fmt.Errorf("failed to create JWS signer: %w", err)
	}
	jwsObj, err := signer.Sign(payload)
	if err != nil {
		return "", "", fmt.Errorf("failed to sign JWS: %w", err)
	}
	token, err := jwsObj.CompactSerialize()
	if err != nil {
		return "", "", fmt.Errorf("failed to serialize JWS: %w", err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", "", errors.New("serialized JWS does not have 3 parts")
	}
	return token, parts[2], nil
}

// SignIDJAG signs claims as an ID-JAG, with the JOSE header typ oauth-id-jag+jwt.
func (s *Signer) SignIDJAG(ctx context.Context, claims map[string]any) (string, error) {
	return s.sign(ctx, claims, oauthproto.JWTTypeIDJAG)
}

// sign signs claims with the given JOSE typ. It is only called by the typed
// wrappers in this package, each with a constant typ. As defense in depth, it
// refuses an empty typ and any access-token typ ("at+jwt" or "JWT", in any case
// and with or without the "application/" prefix): sign shares the access-token
// key, so a token it signs must never be typed as an access token.
func (s *Signer) sign(_ context.Context, claims map[string]any, typ string) (string, error) {
	if s == nil || s.key == nil {
		return "", errNoSigner
	}
	if typ == "" {
		return "", errors.New("authserver: sign requires a non-empty typ")
	}
	if oauthproto.IsJOSEType(typ, AccessTokenTypeATJWT) || oauthproto.IsJOSEType(typ, "JWT") {
		return "", fmt.Errorf("authserver: sign refuses the access-token typ %q", typ)
	}
	token, _, err := s.encodeCompactJWS(claims, map[string]any{"typ": typ})
	return token, err
}

// AccessTokenStrategy returns a JWT access-token CoreStrategy signed with
// this key, delegating authorization codes and refresh tokens to the provider's
// HMACCoreStrategy configured with hmacTokenPrefix.
//
// When atJWT is true, access tokens get typ: at+jwt (RFC 9068) unless the
// session header already sets a typ; when false, they get typ: JWT. The type is
// set on a copy of the header at signing time, never mutating the stored session,
// so a configuration change takes effect across refreshes.
func (s *Signer) AccessTokenStrategy(config *oauth2.Config, atJWT bool) (hoauth2.CoreStrategy, error) {
	if s == nil || s.raw == nil {
		return nil, errNoSigner
	}
	defaultTyp := AccessTokenTypeJWT
	if atJWT {
		defaultTyp = AccessTokenTypeATJWT
	}
	return &jwtAccessTokenCoreStrategy{
		HMACCoreStrategy: hoauth2.NewHMACCoreStrategy(config, hmacTokenPrefix),
		signer:           s,
		config:           config,
		defaultTyp:       defaultTyp,
	}, nil
}

// jwtAccessTokenCoreStrategy issues signed JWT access tokens using ToolHive's
// Signer while delegating authorization codes, refresh tokens, device codes,
// user codes, and client registration tokens to the embedded HMACCoreStrategy.
//
// Unlike hoauth2.JWTProfileCoreStrategy, this strategy:
//   - Always issues JWT access tokens (matching ToolHive's contract).
//   - Preserves ToolHive's custom JWTClaims.Extra["authorization_details"]
//     claim without requiring provider AuthorizationDetailsTypeHandlers.
//   - Applies defaultTyp ("JWT" or "at+jwt") on a copy of the header without
//     mutating the stored session.
type jwtAccessTokenCoreStrategy struct {
	*hoauth2.HMACCoreStrategy
	signer     *Signer
	config     *oauth2.Config
	defaultTyp string
}

var _ hoauth2.CoreStrategy = (*jwtAccessTokenCoreStrategy)(nil)

func (*jwtAccessTokenCoreStrategy) IsOpaqueAccessToken(_ context.Context, _ string) bool {
	return false
}

func (*jwtAccessTokenCoreStrategy) AccessTokenSignature(_ context.Context, token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	return parts[2]
}

func (s *jwtAccessTokenCoreStrategy) GenerateAccessToken(
	ctx context.Context, requester oauth2.Requester,
) (string, string, error) {
	sess, ok := requester.GetSession().(hoauth2.JWTSessionContainer)
	if !ok {
		return "", "", fmt.Errorf("session must be of type JWTSessionContainer but got %T", requester.GetSession())
	}
	claims := sess.GetJWTClaims()
	if claims == nil {
		return "", "", errors.New("JWT claims must not be nil")
	}

	now := time.Now().UTC()
	claims = claims.
		Sanitize().
		With(
			sess.GetExpiresAt(oauth2.AccessToken),
			requester.GetGrantedScopes(),
			requester.GetGrantedAudience(),
		).
		WithDefaults(
			now,
			now,
			s.config.GetIssuer(ctx),
		).
		WithScopeField(s.config.GetJWTScopeField(ctx))

	// Read the header without triggering hoauth2.JWTSession.GetJWTHeader(), which
	// mutates JWTHeader.Extra in place to inject typ: "at+jwt".
	var h *jwt.Headers
	if rawSess, ok := sess.(*hoauth2.JWTSession); ok {
		h = rawSess.JWTHeader
	} else {
		h = sess.GetJWTHeader()
	}
	hdr := map[string]any{}
	if h != nil {
		maps.Copy(hdr, h.Extra)
	}
	if _, ok := hdr["typ"]; !ok {
		hdr["typ"] = s.defaultTyp
	}

	return s.signer.encodeCompactJWS(claims.ToMapClaims().ToMap(), hdr)
}

func (s *jwtAccessTokenCoreStrategy) ValidateAccessToken(ctx context.Context, _ oauth2.Requester, token string) error {
	t, err := s.signer.raw.Decode(ctx, token)
	if err != nil {
		return err
	}
	if err := t.Claims.Valid(jwt.ValidateTimeFunc(time.Now)); err != nil {
		var valErr *jwt.ValidationError
		if errors.As(err, &valErr) && valErr.Has(jwt.ValidationErrorExpired) {
			return oauth2.ErrTokenExpired.WithWrap(err)
		}
		return oauth2.ErrInvalidRequest.WithWrap(err)
	}
	return nil
}

var errNoSigner = errors.New("authserver: Signer has no signing key; build it with NewSigner")
