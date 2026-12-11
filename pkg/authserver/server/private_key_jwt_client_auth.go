// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"authelia.com/provider/oauth2"
	oauth2jwt "authelia.com/provider/oauth2/token/jwt"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	servercrypto "github.com/stacklok/toolhive/pkg/authserver/server/crypto"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// clientAssertionSigningAlgorithms are the algorithms a private_key_jwt
// client may register, which are the ones the OAuth2 provider verifies.
var clientAssertionSigningAlgorithms = func() []jose.SignatureAlgorithm {
	supported := servercrypto.SupportedClientKeyAlgorithms()
	algs := make([]jose.SignatureAlgorithm, len(supported))
	for i, alg := range supported {
		algs[i] = jose.SignatureAlgorithm(alg)
	}
	return algs
}()

// clientAssertionStore is the part of oauth2.Storage that the clock skew
// fallback uses to finish what the default strategy would have done. The store
// must be the clientAssertionExpiryStore, so that the marker it records gets the
// same retention as one the default strategy records.
type clientAssertionStore interface {
	GetClient(ctx context.Context, id string) (oauth2.Client, error)
	ClientAssertionJWTValid(ctx context.Context, clientID, jti string) error
	SetClientAssertionJWT(ctx context.Context, clientID, jti string, exp time.Time) error
}

type clientAssertionAudienceStrategy struct {
	next   oauth2.ClientAuthenticationStrategy
	issuer string
}

// newClientAssertionAudienceStrategy refuses a private_key_jwt client
// assertion whose aud is not issuer and nothing else, before next runs. The
// issuer may be sent as a string or as a one-element array, which RFC 7519
// section 4.1.3 and RFC 10070 both allow. Checking aud up front rejects
// disallowed audiences before any client lookup, so such an assertion costs
// no lookup and does not use up its jti.
//
// It applies to every strategy below it, the provider's own or one the caller
// supplied, the same way the JWS guard does. The clock skew recovery does not
// check aud itself and relies on this strategy sitting above it.
//
// An assertion that go-jose v4 cannot read is refused as well, instead of being
// left to next. Conforming clients send the canonical compact form and are not
// affected. The claims are read without verifying the signature, which is safe
// because the result can only refuse. The JWS guard above this strategy has
// already screened the assertion.
//
// A refusal is logged at WARN on purpose: it is a request shape that older
// releases accepted, and operators need to see why such a client now fails.
func newClientAssertionAudienceStrategy(
	next oauth2.ClientAuthenticationStrategy,
	issuer string,
) oauth2.ClientAuthenticationStrategy {
	return &clientAssertionAudienceStrategy{next: next, issuer: issuer}
}

func (s *clientAssertionAudienceStrategy) AuthMethodsSupported(ctx context.Context) []string {
	return s.next.AuthMethodsSupported(ctx)
}

func (s *clientAssertionAudienceStrategy) AuthenticateClient(
	ctx context.Context, r *http.Request, form url.Values, strategy oauth2.EndpointClientAuthStrategy,
) (oauth2.Client, string, error) {
	if !isPrivateKeyJWTRequest(form) {
		return s.next.AuthenticateClient(ctx, r, form, strategy)
	}
	if reason, err := checkClientAssertionAudience(form.Get("client_assertion"), s.issuer); err != nil {
		slog.Warn("refused client assertion", "reason", reason, "client_id", form.Get("client_id"))
		return nil, "", err
	}
	return s.next.AuthenticateClient(ctx, r, form, strategy)
}

type clientAssertionClockSkewStrategy struct {
	next              oauth2.ClientAuthenticationStrategy
	store             clientAssertionStore
	now               func() time.Time
	recoverTimeErrors bool
}

// newClientAssertionClockSkewStrategy lets a private_key_jwt client assertion
// whose exp, iat or nbf is within clientAssertionClockSkew of now authenticate.
// Authelia's provider-level JWTClockSkew is disabled (-1) so this wrapper
// enforces the exact clientAssertionClockSkew window uniformly across exp, nbf
// and iat while keeping the provider as the primary cryptographic validator. It
// must sit below newClientAssertionAudienceStrategy, which checks aud for the
// recovery.
//
// recoverTimeErrors turns the recovery on. Only the provider's default strategy
// may have it, because the recovery relies on Authelia's validation order:
// Decode(..., WithClient) verifies the signature against the client's JWKS
// before Claims.Valid checks exp/iat/nbf (which in turn runs before token.Valid
// checks header alg/typ and RFC 8725 §3.12 claims). A caller-supplied strategy
// has no such guarantee, so with recoverTimeErrors false its time errors are
// returned unchanged. TestClientAssertionClockSkew_ProviderOrder pins that
// ordering so a provider upgrade that checks claims before verifying signatures
// fails tests immediately.
//
// An assertion that the provider accepts on its own is not inspected here. Its
// exp is judged where its replay marker is recorded (ValidateClientAssertionExp).
//
// It must sit inside newClientAssertionErrorStrategy, so that a storage failure
// recorded during the fallback's own jti check still surfaces as server_error.
//
// Deliberate deviations: the skew also applies to exp, which RFC 7523 section 3
// item 4 allows. The token exchange assertion checks stay strict because their
// exp bounds a token this server issues. A missing iat is treated as now,
// because iat is optional (RFC 7523 section 3, OIDC Core section 9).
func newClientAssertionClockSkewStrategy(
	next oauth2.ClientAuthenticationStrategy,
	store clientAssertionStore,
	now func() time.Time,
	recoverTimeErrors bool,
) oauth2.ClientAuthenticationStrategy {
	return &clientAssertionClockSkewStrategy{
		next:              next,
		store:             store,
		now:               now,
		recoverTimeErrors: recoverTimeErrors,
	}
}

func (s *clientAssertionClockSkewStrategy) AuthMethodsSupported(ctx context.Context) []string {
	return s.next.AuthMethodsSupported(ctx)
}

func (s *clientAssertionClockSkewStrategy) AuthenticateClient(
	ctx context.Context, r *http.Request, form url.Values, strategy oauth2.EndpointClientAuthStrategy,
) (oauth2.Client, string, error) {
	if !isPrivateKeyJWTRequest(form) {
		return s.next.AuthenticateClient(ctx, r, form, strategy)
	}
	assertion := form.Get("client_assertion")

	client, method, err := s.next.AuthenticateClient(ctx, r, form, strategy)
	if err == nil {
		return client, method, nil
	}
	if !s.recoverTimeErrors || !isClientAssertionTimeError(err) {
		return client, method, err
	}
	// Authelia verifies the JWS signature in Decode(..., WithClient) before
	// Claims.Valid validates exp/iat/nbf. A time error therefore means the
	// signature is valid, so the claims can be inspected without re-verifying
	// the signature. TestClientAssertionClockSkew_ProviderOrder pins this order.
	recovered, recErr := recoverSkewedClientAssertion(ctx, s.store, form, assertion, s.now, err)
	if recErr != nil {
		return nil, "", recErr
	}
	return recovered, oauthproto.TokenEndpointAuthMethodPrivateKeyJWT, nil
}

// recoverSkewedClientAssertion repeats the checks Authelia stopped before
// (header alg/typ, RFC 8725 §3.12 request-object claim refusal, client auth
// method, iss/sub/jti, and replay protection), with clientAssertionClockSkew
// applied. providerErr is the provider's time error, returned when a claim
// falls outside the skew margin. A SetClientAssertionJWT error is returned
// unchanged. A GetClient error is refused as invalid_client. A storage failure
// while checking the jti is refused as invalid_client here, and becomes
// server_error in newClientAssertionErrorStrategy, which reads the failure the
// backend recorded. aud is not checked here: newClientAssertionAudienceStrategy,
// which sits above the clock skew strategy, has already required it to be the
// issuer.
func recoverSkewedClientAssertion(
	ctx context.Context,
	store clientAssertionStore,
	form url.Values,
	assertion string,
	now func() time.Time,
	providerErr error,
) (oauth2.Client, error) {
	clientID := form.Get("client_id")
	refuse := func(reason string, err error) (oauth2.Client, error) {
		slog.Debug("client assertion refused after clock skew check", "reason", reason, "client_id", clientID)
		return nil, err
	}

	parsedAssertion, ok := parseVerifiedClientAssertion(assertion)
	if !ok {
		return refuse("claims unreadable", errClientAssertionUnreadable())
	}
	if reason, refusalErr := checkClientAssertionHeaderAndClaims(parsedAssertion); reason != "" {
		return refuse(reason, refusalErr)
	}
	if clientID == "" {
		clientID = parsedAssertion.claims.Subject
	}
	if reason, refusalErr := checkClientAssertionIdentity(parsedAssertion.claims, clientID); reason != "" {
		return refuse(reason, refusalErr)
	}

	client, err := store.GetClient(ctx, clientID)
	if err != nil {
		return refuse("client lookup failed", oauth2.ErrInvalidClient.WithWrap(err).WithDebug(err.Error()))
	}
	if reason, refusalErr := checkClientAssertionAuthPolicy(client, parsedAssertion.alg); reason != "" {
		return refuse(reason, refusalErr)
	}
	if reason, refusalErr := checkClientAssertionTimes(parsedAssertion.claims, now(), providerErr); reason != "" {
		return refuse(reason, refusalErr)
	}

	if err := store.ClientAssertionJWTValid(ctx, clientID, parsedAssertion.claims.ID); err != nil {
		if errors.Is(err, oauth2.ErrJTIKnown) {
			return refuse("jti already used", oauth2.ErrInvalidClient.WithHint(
				"Claim 'jti' from 'client_assertion' MUST only be used once."))
		}
		return refuse("jti invalid", oauth2.ErrInvalidClient.WithHint(
			"The 'jti' claim of the 'client_assertion' is invalid."))
	}
	if clientAssertionTimesAcceptable(parsedAssertion.claims, now()) != assertionTimesOK {
		return refuse("time claims out of range after the jti check", providerErr)
	}
	if err := store.SetClientAssertionJWT(
		ctx, clientID, parsedAssertion.claims.ID, parsedAssertion.claims.Expiry.Time(),
	); err != nil {
		return nil, err
	}
	return client, nil
}

// verifiedClientAssertion holds the parsed header and claims of a client
// assertion whose signature the OAuth2 provider has already verified.
type verifiedClientAssertion struct {
	claims    jwt.Claims
	rawClaims map[string]any
	alg       string
	rawTyp    any
	hasTyp    bool
}

// disallowedClientAssertionRequestClaims are authorization-request and CIBA
// claims that RFC 8725 §3.12 and RFC 9101 §10.8 forbid in client assertions,
// mirroring Authelia's doAuthenticateAssertionParseAssertionJWTBearer.
var disallowedClientAssertionRequestClaims = []string{
	"response_type",
	"login_hint",
	"login_hint_token",
	"id_token_hint",
}

// checkClientAssertionHeaderAndClaims mirrors the post-Claims.Valid checks that
// Authelia performs on non-skewed assertions: RFC 8725 §3.12 request-object
// claim refusal and JWS typ allowlisting via oauth2jwt.IsTokenType (absent typ
// is allowed; a present typ — including "" or JSON null — must match
// "client-authentication+jwt" or "JWT" per RFC 7515 §4.1.9). Authelia's
// ValidateKeyID check is omitted here because TokenEndpointClientAuthStrategy
// never pins a single kid (GetAuthSigningKeyID always returns "") and Decode
// already resolved the assertion's kid against the client's JWKS.
func checkClientAssertionHeaderAndClaims(a verifiedClientAssertion) (string, error) {
	for _, claim := range disallowedClientAssertionRequestClaims {
		if _, present := a.rawClaims[claim]; present {
			return "disallowed authorization request claim", oauth2.ErrInvalidClient.WithHint(
				"The client assertion is not valid.")
		}
	}
	if a.hasTyp && !oauth2jwt.IsTokenType(
		a.rawTyp,
		oauth2jwt.JSONWebTokenTypeClientAuthentication,
		oauth2jwt.JSONWebTokenTypeJWT,
	) {
		return "unsupported typ header", oauth2.ErrInvalidClient.WithHint(
			"The 'client_assertion' header 'typ' is not supported.")
	}
	return "", nil
}

// checkClientAssertionAuthPolicy verifies that client supports private_key_jwt
// and that the assertion's JWS alg matches any registered signing algorithm.
// Authelia validates JWT time claims before validating the JWS header's alg
// against token_endpoint_auth_signing_alg, so the clock-skew recovery path
// must enforce both checks itself.
func checkClientAssertionAuthPolicy(client oauth2.Client, alg string) (string, error) {
	authClient, ok := client.(oauth2.AuthenticationMethodClient)
	if !ok || authClient.GetTokenEndpointAuthMethod() != oauthproto.TokenEndpointAuthMethodPrivateKeyJWT {
		if ok && authClient.GetTokenEndpointAuthMethod() != "" {
			return "client no longer uses private_key_jwt", oauth2.ErrInvalidClient.WithHintf(
				"The requested OAuth 2.0 Client only supports client authentication method '%s', not 'private_key_jwt'.",
				authClient.GetTokenEndpointAuthMethod())
		}
		return "client no longer uses private_key_jwt", oauth2.ErrInvalidClient.WithHint(
			"The requested OAuth 2.0 Client does not support client authentication method 'private_key_jwt'.")
	}
	if expectedAlg := authClient.GetTokenEndpointAuthSigningAlg(); expectedAlg != "" && alg != expectedAlg {
		return "signing algorithm mismatch", oauth2.ErrInvalidClient.WithHintf(
			"The OAuth 2.0 Client enforces signing algorithm '%s' but the 'client_assertion' was signed with '%s'.",
			expectedAlg, alg)
	}
	return "", nil
}

// checkClientAssertionTimes judges the time claims before the jti is reserved,
// so a refused assertion does not burn a reservation. It returns a refusal
// reason and error, or an empty reason when the claims are fine. The store
// wrapper applies ValidateClientAssertionExp again when it records the marker.
func checkClientAssertionTimes(claims jwt.Claims, now time.Time, fositeErr error) (string, error) {
	switch clientAssertionTimesAcceptable(claims, now) {
	case assertionTimesNoExp:
		return "exp missing", ValidateClientAssertionExp(time.Time{}, now)
	case assertionTimesExpBeforeIAT:
		return "exp before iat", errClientAssertionExpBeforeIAT()
	case assertionTimesOutsideSkew:
		return "time claims out of range", fositeErr
	case assertionTimesOK:
	}
	if err := ValidateClientAssertionExp(claims.Expiry.Time(), now); err != nil {
		return "exp out of range", err
	}
	return "", nil
}

// errClientAssertionExpBeforeIAT is the refusal for an exp that is before iat.
func errClientAssertionExpBeforeIAT() error {
	return oauth2.ErrInvalidClient.WithHint("The 'client_assertion' must not have an 'exp' before its 'iat'.")
}

// errClientAssertionUnreadable is the refusal for claims that cannot be read.
func errClientAssertionUnreadable() error {
	return oauth2.ErrInvalidClient.WithHint("The 'client_assertion' claims could not be read.")
}

// checkClientAssertionIdentity checks iss, sub and jti against what fosite
// requires. aud is checked before fosite runs, by checkClientAssertionAudience.
// It returns a refusal reason and error, or an empty reason when the claims are
// fine.
func checkClientAssertionIdentity(claims jwt.Claims, clientID string) (string, error) {
	if clientID == "" || claims.Issuer != clientID {
		return "iss does not match the client", oauth2.ErrInvalidClient.WithHint(
			"Claim 'iss' from 'client_assertion' must match the 'client_id' of the OAuth 2.0 Client.")
	}
	if claims.Subject != clientID {
		return "sub does not match the client", oauth2.ErrInvalidClient.WithHint(
			"Claim 'sub' from 'client_assertion' must match the 'client_id' of the OAuth 2.0 Client.")
	}
	if claims.ID == "" {
		return "jti missing", oauth2.ErrInvalidClient.WithHint(
			"Claim 'jti' from 'client_assertion' must be set but is not.")
	}
	return "", nil
}

// errClientAssertionAudience is the refusal for an aud that is not the issuer
// and nothing else.
func errClientAssertionAudience(issuer string) error {
	return oauth2.ErrInvalidClient.WithHintf(
		"Claim 'audience' from 'client_assertion' must hold only the authorization server's issuer '%s'.", issuer)
}

// checkClientAssertionAudience refuses an assertion that cannot be read, or
// whose aud is not issuer and nothing else. aud may be the issuer as a string
// or as a one-element array. The raw claim is read, so that a missing, null or
// non-string aud is refused rather than read as empty. It returns a refusal
// reason and error, or an empty reason when the aud is fine. The signature is
// not verified, so the result may only refuse.
func checkClientAssertionAudience(assertion, issuer string) (string, error) {
	token, err := jwt.ParseSigned(assertion, clientAssertionSigningAlgorithms)
	if err != nil {
		return "claims unreadable", errClientAssertionUnreadable()
	}
	var claims struct {
		Audience json.RawMessage `json:"aud"`
	}
	if token.UnsafeClaimsWithoutVerification(&claims) != nil {
		return "claims unreadable", errClientAssertionUnreadable()
	}
	aud, ok := soleAudience(claims.Audience)
	if !ok || aud == "" || aud != issuer {
		return "audience is not the issuer alone", errClientAssertionAudience(issuer)
	}
	return "", nil
}

// soleAudience returns the only value of a raw aud claim, which may be a
// string or an array of strings. ok is false when aud is missing, is not a
// string or an array of strings, or does not hold exactly one value.
func soleAudience(raw json.RawMessage) (aud string, ok bool) {
	if json.Unmarshal(raw, &aud) == nil {
		return aud, true
	}
	var auds []string
	if json.Unmarshal(raw, &auds) != nil || len(auds) != 1 {
		return "", false
	}
	return auds[0], true
}

// parseVerifiedClientAssertion reads the header and claims of an assertion
// without verifying the signature. Callers only pass assertions whose signature
// the OAuth2 provider has already verified. A check on unverified claims, which
// may only refuse, belongs in checkClientAssertionAudience instead.
func parseVerifiedClientAssertion(assertion string) (verifiedClientAssertion, bool) {
	var (
		claims    jwt.Claims
		rawClaims map[string]any
	)
	parsed, err := jwt.ParseSigned(assertion, clientAssertionSigningAlgorithms)
	if err != nil || len(parsed.Headers) == 0 ||
		parsed.UnsafeClaimsWithoutVerification(&claims, &rawClaims) != nil {
		return verifiedClientAssertion{}, false
	}
	// Decode the protected header directly so a present JSON null "typ" is not
	// dropped by go-jose/v4's rawHeader.sanitized() helper.
	rawHeaderPart, _, ok := strings.Cut(assertion, ".")
	if !ok {
		return verifiedClientAssertion{}, false
	}
	rawHeaderBytes, err := base64.RawURLEncoding.DecodeString(rawHeaderPart)
	if err != nil {
		return verifiedClientAssertion{}, false
	}
	var rawHeader map[string]any
	if err := json.Unmarshal(rawHeaderBytes, &rawHeader); err != nil {
		return verifiedClientAssertion{}, false
	}
	rawTyp, hasTyp := rawHeader[string(jose.HeaderType)]
	return verifiedClientAssertion{
		claims:    claims,
		rawClaims: rawClaims,
		alg:       parsed.Headers[0].Algorithm,
		rawTyp:    rawTyp,
		hasTyp:    hasTyp,
	}, true
}

// assertionTimesVerdict is the result of clientAssertionTimesAcceptable.
type assertionTimesVerdict int

const (
	assertionTimesOK assertionTimesVerdict = iota
	// assertionTimesNoExp means exp is missing or not positive.
	assertionTimesNoExp
	// assertionTimesExpBeforeIAT means exp is before iat.
	assertionTimesExpBeforeIAT
	// assertionTimesOutsideSkew means exp, iat or nbf is beyond the margin.
	assertionTimesOutsideSkew
)

// clientAssertionTimesAcceptable applies the exp, iat and nbf margins. exp
// must be positive and not before iat. A non-positive iat or nbf counts as
// absent. It compares whole seconds and never adds to a claim, so a huge claim
// cannot overflow. A claim outside the margin is reported before the exp and
// iat order. How far exp may be ahead of now is not judged here but in
// ValidateClientAssertionExp.
func clientAssertionTimesAcceptable(claims jwt.Claims, now time.Time) assertionTimesVerdict {
	if claims.Expiry == nil {
		return assertionTimesNoExp
	}
	nowSec := now.Unix()
	skewSec := int64(clientAssertionClockSkew / time.Second)

	exp := claims.Expiry.Time().Unix()
	if exp <= 0 {
		return assertionTimesNoExp
	}
	if exp <= nowSec-skewSec {
		return assertionTimesOutsideSkew
	}

	if claims.IssuedAt != nil && claims.IssuedAt.Time().Unix() > 0 {
		iat := claims.IssuedAt.Time().Unix()
		if iat > nowSec+skewSec {
			return assertionTimesOutsideSkew
		}
		if exp < iat {
			return assertionTimesExpBeforeIAT
		}
	}
	if claims.NotBefore != nil && claims.NotBefore.Time().Unix() > nowSec+skewSec {
		return assertionTimesOutsideSkew
	}
	return assertionTimesOK
}
