// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	providerjose "authelia.com/provider/jose"
	"authelia.com/provider/oauth2"
	oauth2jwt "authelia.com/provider/oauth2/token/jwt"
	josev4 "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	servercrypto "github.com/stacklok/toolhive/pkg/authserver/server/crypto"
)

const assertionTestOtherClientID = "other-client"

// assertionHarness runs the real OAuth2 provider behind the clock skew strategy
// with a fake store, so a change in the provider's check order or messages fails
// these tests.
type assertionHarness struct {
	key      *ecdsa.PrivateKey
	otherKey *ecdsa.PrivateKey // signs for assertionTestOtherClientID
	store    *assertionStore
	strategy oauth2.ClientAuthenticationStrategy
	now      time.Time
}

func newAssertionClient(id string, key *ecdsa.PrivateKey) *oauth2.DefaultJARClient {
	return &oauth2.DefaultJARClient{
		DefaultClient: &oauth2.DefaultClient{ID: id},
		JSONWebKeys: &providerjose.JSONWebKeySet{Keys: []providerjose.JSONWebKey{{
			Key: &key.PublicKey, KeyID: assertionTestKeyID, Use: "sig", Algorithm: "ES256",
		}}},
		TokenEndpointAuthMethod:     "private_key_jwt",
		TokenEndpointAuthSigningAlg: "ES256",
	}
}

func newAssertionHarness(t *testing.T, mutateClient func(*oauth2.DefaultJARClient)) *assertionHarness {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	client := newAssertionClient(assertionTestClientID, key)
	if mutateClient != nil {
		mutateClient(client)
	}
	store := &assertionStore{
		seen:   map[string]struct{}{},
		setExp: map[string]time.Time{},
		clients: map[string]oauth2.Client{
			assertionTestClientID:      client,
			assertionTestOtherClientID: newAssertionClient(assertionTestOtherClientID, otherKey),
		},
	}
	cfg := &oauth2.Config{
		Issuer:                               assertionTestIssuer,
		EndpointURLs:                         oauth2.EndpointURLs{Token: assertionTestTokenURL},
		DisableClientAssertionIssuerAudience: true,
		JWTClockSkew:                         -1,
	}
	cfg.JWTStrategy = &oauth2jwt.DefaultStrategy{Config: cfg}
	h := &assertionHarness{key: key, otherKey: otherKey, store: store, now: time.Now()}
	now := func() time.Time { return h.now }
	wrapped := newClientAssertionExpiryStore(store, now)
	defaultStrategy := &oauth2.DefaultClientAuthenticationStrategy{Store: wrapped, Config: cfg}
	h.strategy = newClientAssertionErrorStrategy(newClientAssertionAudienceStrategy(
		newClientAssertionClockSkewStrategy(defaultStrategy, wrapped, now, true),
		cfg.Issuer))
	return h
}

func (h *assertionHarness) claims(jti string) jwt.Claims {
	return jwt.Claims{
		Issuer:   assertionTestClientID,
		Subject:  assertionTestClientID,
		Audience: jwt.Audience{assertionTestIssuer},
		ID:       jti,
		IssuedAt: jwt.NewNumericDate(h.now),
		Expiry:   jwt.NewNumericDate(h.now.Add(time.Minute)),
	}
}

// skewIAT sets iat 30s ahead, which the provider refuses, so the assertion goes through the fallback.
func (h *assertionHarness) skewIAT(c *jwt.Claims) {
	c.IssuedAt = jwt.NewNumericDate(h.now.Add(30 * time.Second))
}

// authenticate signs the default claims, after mutate, and runs the strategy.
// extra sets further form values.
func (h *assertionHarness) authenticate(
	t *testing.T, jti string, mutate func(*jwt.Claims), extra url.Values,
) (oauth2.Client, error) {
	t.Helper()
	claims := h.claims(jti)
	if mutate != nil {
		mutate(&claims)
	}
	return h.authenticateAssertion(t, signAssertion(t, h.key, assertionTestKeyID, claims), extra)
}

func (h *assertionHarness) authenticateAssertion(
	t *testing.T, assertion string, extra url.Values,
) (oauth2.Client, error) {
	t.Helper()
	form := url.Values{
		"client_assertion_type": {privateKeyJWTAssertionType},
		"client_assertion":      {assertion},
	}
	for k, v := range extra {
		form[k] = v
	}
	req := httptest.NewRequest(http.MethodPost, assertionTestTokenURL, strings.NewReader(form.Encode()))
	ctx := context.Background()
	client, _, err := h.strategy.AuthenticateClient(ctx, req, form, (&oauth2.Config{}).GetTokenEndpointClientAuthStrategy(ctx))
	return client, err
}

func requireInvalidClient(t *testing.T, err error) *oauth2.RFC6749Error {
	t.Helper()
	var rfcErr *oauth2.RFC6749Error
	require.ErrorAs(t, err, &rfcErr)
	assert.Equal(t, oauth2.ErrInvalidClient.ErrorField, rfcErr.ErrorField)
	assert.Equal(t, http.StatusUnauthorized, rfcErr.CodeField)
	return rfcErr
}

func TestClientAssertionClockSkew(t *testing.T) {
	t.Parallel()

	const (
		timeHint    = "check the iat, nbf and exp values"
		expiredHint = "has expired or has no 'exp'"
		aheadHint   = "must be at most"
		orderHint   = "'exp' before its 'iat'"
	)
	at := func(h *assertionHarness, offset time.Duration) *jwt.NumericDate {
		return jwt.NewNumericDate(h.now.Add(offset))
	}
	// shifted sets iat to now+offset with the default one minute lifetime.
	shifted := func(offset time.Duration) func(h *assertionHarness, c *jwt.Claims) {
		return func(h *assertionHarness, c *jwt.Claims) {
			c.IssuedAt = at(h, offset)
			c.Expiry = at(h, offset+time.Minute)
		}
	}
	maxAhead := ClientAssertionMaxExpiryAhead

	tests := []struct {
		name   string
		mutate func(h *assertionHarness, c *jwt.Claims)
		extra  url.Values
		// wantOK means authentication succeeds, and a second use of the same
		// assertion is refused as a replay. Otherwise wantHint is a substring
		// of the refusal's hint.
		wantOK   bool
		wantHint string
	}{
		{name: "iat 60s ahead", mutate: shifted(60 * time.Second), wantOK: true},
		{name: "iat 61s ahead", mutate: shifted(61 * time.Second), wantHint: timeHint},
		{
			name: "iat outside the margin is reported before an exp too far ahead",
			mutate: func(h *assertionHarness, c *jwt.Claims) {
				c.IssuedAt = at(h, 61*time.Second)
				c.Expiry = at(h, maxAhead+time.Second)
			},
			wantHint: timeHint,
		},
		{
			name: "exp outside the margin is reported as a time error",
			mutate: func(h *assertionHarness, c *jwt.Claims) {
				c.Expiry = at(h, -2*time.Minute)
				c.IssuedAt = at(h, -3*time.Minute)
			},
			wantHint: timeHint,
		},
		{
			name: "exp 59s ago",
			mutate: func(h *assertionHarness, c *jwt.Claims) {
				c.IssuedAt = at(h, -3*time.Minute)
				c.Expiry = at(h, -59*time.Second)
			},
			wantOK: true,
		},
		{
			name: "exp 60s ago",
			mutate: func(h *assertionHarness, c *jwt.Claims) {
				c.IssuedAt = at(h, -3*time.Minute)
				c.Expiry = at(h, -60*time.Second)
			},
			wantHint: timeHint,
		},
		{
			name:   "nbf 60s ahead",
			mutate: func(h *assertionHarness, c *jwt.Claims) { c.NotBefore = at(h, 60*time.Second) },
			wantOK: true,
		},
		{
			name:     "nbf 61s ahead",
			mutate:   func(h *assertionHarness, c *jwt.Claims) { c.NotBefore = at(h, 61*time.Second) },
			wantHint: timeHint,
		},
		{
			name: "exp one second beyond the maximum ahead with a skewed iat",
			mutate: func(h *assertionHarness, c *jwt.Claims) {
				c.IssuedAt = at(h, 30*time.Second)
				c.Expiry = at(h, maxAhead+time.Second)
			},
			wantHint: aheadHint,
		},
		{
			name: "exp at the maximum ahead with a skewed iat",
			mutate: func(h *assertionHarness, c *jwt.Claims) {
				c.IssuedAt = at(h, 30*time.Second)
				c.Expiry = at(h, maxAhead)
			},
			wantOK: true,
		},
		{
			name: "a long lifetime is allowed while exp stays inside the maximum ahead",
			mutate: func(h *assertionHarness, c *jwt.Claims) {
				c.IssuedAt = at(h, -2*time.Minute)
				c.Expiry = at(h, 30*time.Second+MaxAssertionLifespan)
				c.NotBefore = at(h, 30*time.Second)
			},
			wantOK: true,
		},
		{
			name: "exp before iat",
			mutate: func(h *assertionHarness, c *jwt.Claims) {
				c.IssuedAt = at(h, 30*time.Second)
				c.Expiry = at(h, 20*time.Second)
			},
			wantHint: orderHint,
		},
		{
			name: "exp of zero with a skewed iat",
			mutate: func(h *assertionHarness, c *jwt.Claims) {
				h.skewIAT(c)
				c.Expiry = jwt.NewNumericDate(time.Unix(0, 0))
			},
			wantHint: expiredHint,
		},
		{
			name: "missing iat with exp inside the maximum ahead",
			mutate: func(h *assertionHarness, c *jwt.Claims) {
				c.IssuedAt = nil
				c.Expiry = at(h, MaxAssertionLifespan-10*time.Second)
			},
			wantOK: true,
		},
		{
			name: "missing iat with exp beyond the maximum ahead and a skewed nbf",
			mutate: func(h *assertionHarness, c *jwt.Claims) {
				c.IssuedAt = nil
				c.NotBefore = at(h, 30*time.Second)
				c.Expiry = at(h, maxAhead+time.Second)
			},
			wantHint: aheadHint,
		},
		{
			name: "missing iat with a skewed nbf",
			mutate: func(h *assertionHarness, c *jwt.Claims) {
				c.IssuedAt = nil
				c.NotBefore = at(h, 30*time.Second)
			},
			wantOK: true,
		},
		{
			name: "iat of zero is treated as absent",
			mutate: func(h *assertionHarness, c *jwt.Claims) {
				c.IssuedAt = jwt.NewNumericDate(time.Unix(0, 0))
				c.NotBefore = at(h, 30*time.Second)
				c.Expiry = at(h, 2*time.Minute)
			},
			wantOK: true,
		},
		{
			name: "skewed assertion with another issuer",
			mutate: func(h *assertionHarness, c *jwt.Claims) {
				h.skewIAT(c)
				c.Issuer = "someone-else"
			},
			wantHint: "Claim 'iss'",
		},
		{
			name: "skewed assertion with another subject",
			mutate: func(h *assertionHarness, c *jwt.Claims) {
				h.skewIAT(c)
				c.Subject = "someone-else"
			},
			extra: url.Values{"client_id": {assertionTestClientID}},
			// Authelia rejects mismatched form client_id vs assertion sub before
			// claim validation, using uniform invalid_client hint (details in DebugField).
			wantHint: "required credentials",
		},
		{
			name: "skewed assertion without a jti",
			mutate: func(h *assertionHarness, c *jwt.Claims) {
				h.skewIAT(c)
				c.ID = ""
			},
			wantHint: "Claim 'jti'",
		},
		{
			name:   "skewed assertion with the client_id in the form",
			mutate: (*assertionHarness).skewIAT,
			extra:  url.Values{"client_id": {assertionTestClientID}},
			wantOK: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newAssertionHarness(t, nil)
			jti := "jti-" + tt.name
			mutate := func(c *jwt.Claims) { tt.mutate(h, c) }

			client, err := h.authenticate(t, jti, mutate, tt.extra)
			if !tt.wantOK {
				require.Error(t, err)
				rfcErr := requireInvalidClient(t, err)
				assert.Contains(t, rfcErr.HintField, tt.wantHint)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, assertionTestClientID, client.GetID())

			claims := h.claims(jti)
			mutate(&claims)
			assert.Equal(t, ClientAssertionRetainUntil(claims.Expiry.Time()), h.store.setExp[jti],
				"the backend is handed the replay marker deadline, not the bare exp")

			_, err = h.authenticate(t, jti, mutate, tt.extra)
			require.Error(t, err)
			requireInvalidClient(t, err)
		})
	}
}

// signRawAssertion signs a payload built from a map, so that aud can be a
// string, an array or absent, which jwt.Claims cannot express.
func (h *assertionHarness) signRawAssertion(t *testing.T, jti string, skewed bool, aud any, withAud bool) string {
	t.Helper()
	iat := h.now
	if skewed {
		iat = h.now.Add(30 * time.Second)
	}
	payload := map[string]any{
		"iss": assertionTestClientID, "sub": assertionTestClientID, "jti": jti,
		"iat": iat.Unix(), "exp": h.now.Add(time.Minute).Unix(),
	}
	if withAud {
		payload["aud"] = aud
	}
	signer, err := josev4.NewSigner(
		josev4.SigningKey{Algorithm: josev4.ES256, Key: h.key},
		(&josev4.SignerOptions{}).WithType("JWT").WithHeader(josev4.HeaderKey("kid"), assertionTestKeyID))
	require.NoError(t, err)
	token, err := jwt.Signed(signer).Claims(payload).Serialize()
	require.NoError(t, err)
	return token
}

func TestClientAssertionAudience(t *testing.T) {
	t.Parallel()

	const audienceHint = "must hold only the authorization server's issuer '" + assertionTestIssuer + "'"

	tests := []struct {
		name    string
		aud     any
		withAud bool
		wantOK  bool
	}{
		{name: "the issuer as a string", aud: assertionTestIssuer, withAud: true, wantOK: true},
		{name: "the issuer in a one-element array", aud: []string{assertionTestIssuer}, withAud: true, wantOK: true},
		{name: "the token endpoint URL as a string", aud: assertionTestTokenURL, withAud: true},
		{name: "another string", aud: "https://elsewhere.example.com", withAud: true},
		{name: "an empty string", aud: "", withAud: true},
		{name: "a number", aud: 42, withAud: true},
		{name: "an array holding a number", aud: []any{42}, withAud: true},
		{name: "the issuer and another value in an array", aud: []string{assertionTestIssuer, "x"}, withAud: true},
		{name: "the token endpoint URL in an array", aud: []string{assertionTestTokenURL}, withAud: true},
		{name: "the issuer and the token endpoint URL in an array", aud: []string{assertionTestIssuer, assertionTestTokenURL}, withAud: true},
		{name: "an empty array", aud: []string{}, withAud: true},
		{name: "a null aud", aud: nil, withAud: true},
		{name: "a missing aud"},
	}
	paths := []struct {
		name   string
		skewed bool
	}{
		{name: "on the provider's path"},
		{name: "through the clock skew recovery", skewed: true},
	}

	for _, path := range paths {
		for _, tt := range tests {
			t.Run(path.name+" "+tt.name, func(t *testing.T) {
				t.Parallel()
				h := newAssertionHarness(t, nil)
				assertion := h.signRawAssertion(t, "jti-aud", path.skewed, tt.aud, tt.withAud)

				client, err := h.authenticateAssertion(t, assertion, nil)
				if tt.wantOK {
					require.NoError(t, err)
					assert.Equal(t, assertionTestClientID, client.GetID())
					return
				}
				require.Error(t, err)
				assert.Nil(t, client)
				assert.Contains(t, requireInvalidClient(t, err).HintField, audienceHint)
				assert.Zero(t, h.store.validCalls, "a refused assertion must not burn a reservation")
				assert.Empty(t, h.store.seen)
			})
		}
	}

	t.Run("an assertion that cannot be read is refused", func(t *testing.T) {
		t.Parallel()
		h := newAssertionHarness(t, nil)

		_, err := h.authenticateAssertion(t, "not-a-jwt", nil)

		require.Error(t, err)
		assert.Contains(t, requireInvalidClient(t, err).HintField, "could not be read")
	})
}

// TestClientAssertionAudience_UnreadableEncodings pins that an assertion
// go-jose v4 cannot read is refused, even when fosite's go-jose v3 reads and
// verifies it. v3 strips spaces and tabs and trims base64 padding where v4 does not,
// so deferring such a token to fosite would let an aud array through.
func TestClientAssertionAudience_UnreadableEncodings(t *testing.T) {
	t.Parallel()

	withPadding := func(token string) string {
		parts := strings.Split(token, ".")
		parts[1] += "="
		return strings.Join(parts, ".")
	}
	withSpace := func(token string) string {
		parts := strings.Split(token, ".")
		parts[1] = parts[1][:10] + " " + parts[1][10:]
		return strings.Join(parts, ".")
	}
	withTab := func(token string) string {
		parts := strings.Split(token, ".")
		parts[2] = "\t" + parts[2]
		return strings.Join(parts, ".")
	}

	tests := []struct {
		name    string
		aud     any
		rewrite func(string) string
	}{
		{name: "array with a padded segment", aud: []string{assertionTestIssuer, "x"}, rewrite: withPadding},
		{name: "array with an embedded space", aud: []string{assertionTestIssuer, "x"}, rewrite: withSpace},
		{name: "one-element array with a padded segment", aud: []string{assertionTestIssuer}, rewrite: withPadding},
		{name: "one-element array with a tab", aud: []string{assertionTestIssuer}, rewrite: withTab},
		{name: "the issuer string with a padded segment", aud: assertionTestIssuer, rewrite: withPadding},
	}
	for _, skewed := range []bool{false, true} {
		for _, tt := range tests {
			t.Run(fmt.Sprintf("skewed=%t %s", skewed, tt.name), func(t *testing.T) {
				t.Parallel()
				h := newAssertionHarness(t, nil)
				assertion := tt.rewrite(h.signRawAssertion(t, "jti-enc", skewed, tt.aud, true))

				client, err := h.authenticateAssertion(t, assertion, nil)

				require.Error(t, err)
				assert.Nil(t, client)
				assert.Contains(t, requireInvalidClient(t, err).HintField, "could not be read")
				assert.Empty(t, h.store.seen)
			})
		}
	}
}

// TestClientAssertionAudienceStrategy pins that the audience strategy refuses
// before any strategy below it runs, including one the caller supplied, and
// that it lets every other kind of request through untouched. The signature is
// never checked here, so the assertions are not signed.
func TestClientAssertionAudienceStrategy(t *testing.T) {
	t.Parallel()

	enc := base64.RawURLEncoding
	unsigned := func(payload string) string {
		return enc.EncodeToString([]byte(`{"alg":"ES256"}`)) + "." +
			enc.EncodeToString([]byte(payload)) + "." + enc.EncodeToString([]byte("sig"))
	}
	assertionForm := func(assertion string) url.Values {
		return url.Values{
			"client_id":             {assertionTestClientID},
			"client_assertion_type": {privateKeyJWTAssertionType},
			"client_assertion":      {assertion},
		}
	}

	tests := []struct {
		name     string
		form     url.Values
		wantNext bool
		wantHint string
	}{
		{
			name:     "the issuer as aud reaches the next strategy",
			form:     assertionForm(unsigned(`{"aud":"` + assertionTestIssuer + `"}`)),
			wantNext: true,
		},
		{
			name:     "the token endpoint URL as aud never reaches the next strategy",
			form:     assertionForm(unsigned(`{"aud":"` + assertionTestTokenURL + `"}`)),
			wantHint: "must hold only the authorization server's issuer",
		},
		{
			name:     "a payload that is not a JSON object is refused as unreadable",
			form:     assertionForm(unsigned(`not json`)),
			wantHint: "could not be read",
		},
		{
			name:     "a request without a client assertion passes through",
			form:     url.Values{"client_id": {assertionTestClientID}, "client_secret": {"s"}},
			wantNext: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var nextCalls int
			want := &oauth2.DefaultClient{ID: assertionTestClientID}
			strategy := newClientAssertionAudienceStrategy(&stubClientAuthStrategy{
				authFunc: func(context.Context, *http.Request, url.Values, oauth2.EndpointClientAuthStrategy) (oauth2.Client, string, error) {
					nextCalls++
					return want, "private_key_jwt", nil
				},
			}, assertionTestIssuer)

			client, _, err := strategy.AuthenticateClient(
				context.Background(), httptest.NewRequest(http.MethodPost, "/oauth/token", nil), tt.form, nil,
			)

			if tt.wantNext {
				require.NoError(t, err)
				assert.Same(t, want, client)
				assert.Equal(t, 1, nextCalls)
				return
			}
			require.Error(t, err)
			assert.Nil(t, client)
			assert.Contains(t, requireInvalidClient(t, err).HintField, tt.wantHint)
			assert.Zero(t, nextCalls)
		})
	}
}

func TestClientAssertionClockSkew_FallbackRefusals(t *testing.T) {
	t.Parallel()

	t.Run("a jti used before is refused inside the margin", func(t *testing.T) {
		t.Parallel()
		h := newAssertionHarness(t, nil)
		h.store.seen["jti-used"] = struct{}{}

		_, err := h.authenticate(t, "jti-used", func(c *jwt.Claims) {
			c.IssuedAt = jwt.NewNumericDate(h.now.Add(-90 * time.Second))
			c.Expiry = jwt.NewNumericDate(h.now.Add(-30 * time.Second))
		}, nil)
		require.Error(t, err)
		assert.Contains(t, requireInvalidClient(t, err).HintField, "MUST only be used once")
	})

	t.Run("an exp too far ahead is refused before the jti is reserved", func(t *testing.T) {
		t.Parallel()
		h := newAssertionHarness(t, nil)

		_, err := h.authenticate(t, "jti-ahead", func(c *jwt.Claims) {
			h.skewIAT(c)
			c.Expiry = jwt.NewNumericDate(h.now.Add(ClientAssertionMaxExpiryAhead + time.Second))
		}, nil)
		require.Error(t, err)
		assert.Contains(t, requireInvalidClient(t, err).HintField, "must be at most")
		assert.Zero(t, h.store.validCalls, "a refused assertion must not burn a reservation")
		assert.Empty(t, h.store.seen)
	})

	t.Run("a failed client lookup does not burn the jti", func(t *testing.T) {
		t.Parallel()
		h := newAssertionHarness(t, nil)
		h.store.getClientErr = errors.New("database unavailable")

		_, err := h.authenticate(t, "jti-lookup", h.skewIAT, nil)
		require.Error(t, err)
		assert.NotContains(t, requireInvalidClient(t, err).HintField, "iat", "the lookup failure must not blame the timestamps")
		require.Equal(t, 2, h.store.getClientCalls, "provider's lookup and the fallback's lookup")
		assert.Zero(t, h.store.validCalls, "the jti must not be reserved before the client is known")
		assert.Empty(t, h.store.seen)
	})

	t.Run("the time claims are judged again after a slow jti check", func(t *testing.T) {
		t.Parallel()
		h := newAssertionHarness(t, nil)
		h.store.onValid = func() { h.now = h.now.Add(40 * time.Second) }

		// exp is 30s ago, inside the margin when the fallback starts and 70s ago
		// once the lookup and the jti check have taken 40s.
		_, err := h.authenticate(t, "jti-slow", func(c *jwt.Claims) {
			c.IssuedAt = jwt.NewNumericDate(h.now.Add(-90 * time.Second))
			c.Expiry = jwt.NewNumericDate(h.now.Add(-30 * time.Second))
		}, nil)
		require.Error(t, err)
		assert.Contains(t, requireInvalidClient(t, err).HintField, "iat, nbf and exp")
		assert.Empty(t, h.store.seen, "nothing is recorded for an assertion past the margin")
	})

	t.Run("an over-long jti is refused as invalid, not as reused", func(t *testing.T) {
		t.Parallel()
		h := newAssertionHarness(t, nil)
		h.store.validErr = errors.New("jti exceeds maximum length of 256 bytes")

		_, err := h.authenticate(t, strings.Repeat("j", MaxAssertionJTILength+1), h.skewIAT, nil)
		require.Error(t, err)
		hint := requireInvalidClient(t, err).HintField
		assert.Contains(t, hint, "is invalid")
		assert.NotContains(t, hint, "only be used once")
	})

	t.Run("client B cannot present an assertion that names client A", func(t *testing.T) {
		t.Parallel()
		h := newAssertionHarness(t, nil)
		claims := h.claims("jti-forged")
		h.skewIAT(&claims)
		forged := signAssertion(t, h.otherKey, assertionTestKeyID, claims)

		_, err := h.authenticateAssertion(t, forged, url.Values{"client_id": {assertionTestOtherClientID}})
		require.Error(t, err)
		rfcErr := requireInvalidClient(t, err)
		assert.Contains(t, rfcErr.DebugField, "MUST identify the same client as the client assertion",
			"provider must refuse mismatched client_id before accepting or reserving the jti")
		assert.Zero(t, h.store.validCalls)
		assert.Empty(t, h.store.seen)
	})

	laterClients := []struct {
		name  string
		build func(h *assertionHarness) oauth2.Client
	}{
		{
			name: "a client that changed authentication method is refused",
			build: func(h *assertionHarness) oauth2.Client {
				changed := newAssertionClient(assertionTestClientID, h.key)
				changed.TokenEndpointAuthMethod = "client_secret_basic"
				return changed
			},
		},
		{
			name: "a client that is no longer an OpenID Connect client is refused",
			build: func(*assertionHarness) oauth2.Client {
				return &oauth2.DefaultClient{ID: assertionTestClientID}
			},
		},
	}
	for _, tt := range laterClients {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newAssertionHarness(t, nil)
			h.store.laterClient = tt.build(h)

			_, err := h.authenticate(t, "jti-changed", h.skewIAT, nil)
			require.Error(t, err)
			assert.Contains(t, requireInvalidClient(t, err).HintField, "private_key_jwt")
			require.Equal(t, 2, h.store.getClientCalls, "provider's lookup and the fallback's lookup")
			assert.Zero(t, h.store.validCalls)
			assert.Empty(t, h.store.seen)
		})
	}
}

func TestRecoverSkewedClientAssertion_UnreadableClaims(t *testing.T) {
	t.Parallel()

	store := &assertionStore{seen: map[string]struct{}{}, setExp: map[string]time.Time{}}
	providerErr := oauth2.ErrInvalidClient.WithHint("provider's time error")
	form := url.Values{"client_id": {assertionTestClientID}}

	client, err := recoverSkewedClientAssertion(
		context.Background(), store, form, "not-a-jwt", time.Now, providerErr)

	require.Error(t, err)
	assert.Nil(t, client)
	assert.Equal(t, "The 'client_assertion' claims could not be read.", requireInvalidClient(t, err).HintField)
	assert.Zero(t, store.getClientCalls)
	assert.Zero(t, store.validCalls)
	assert.Empty(t, store.seen)
}

func TestClientAssertionClockSkew_StorageFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		configure func(*assertionStore)
	}{
		{
			name: "jti check failure is a server error",
			configure: func(s *assertionStore) {
				s.validErr = errors.New("redis: connection refused")
				s.recordValidErr = true
			},
		},
		{
			name: "failure to record the jti is a server error",
			configure: func(s *assertionStore) {
				s.setErr = errors.New("redis: connection refused")
				s.recordSetErr = true
			},
		},
	}

	paths := []struct {
		name   string
		mutate func(h *assertionHarness) func(*jwt.Claims)
	}{
		{name: "through the fallback", mutate: func(h *assertionHarness) func(*jwt.Claims) { return h.skewIAT }},
		{name: "on the provider's own path", mutate: func(*assertionHarness) func(*jwt.Claims) { return nil }},
	}

	for _, tt := range tests {
		for _, path := range paths {
			t.Run(tt.name+" "+path.name, func(t *testing.T) {
				t.Parallel()
				h := newAssertionHarness(t, nil)
				tt.configure(h.store)

				_, err := h.authenticate(t, "jti-storage", path.mutate(h), nil)
				var rfcErr *oauth2.RFC6749Error
				require.ErrorAs(t, err, &rfcErr)
				assert.Equal(t, oauth2.ErrServerError.ErrorField, rfcErr.ErrorField)
				assert.Equal(t, http.StatusInternalServerError, rfcErr.CodeField)
			})
		}
	}
}

// TestClientAssertionClockSkew_ProviderOrder pins the order of the provider's
// checks that the fallback relies on: Decode(..., WithClient) verifies the
// signature against the client's JWKS before Claims.Valid checks time claims,
// and the fallback re-enforces auth method, signing algorithm, typ header, and
// RFC 8725 §3.12 request-object claim checks so an assertion with both a time
// problem and any of those problems is never accepted. A provider release that
// validates claims before verifying signatures fails this test.
func TestClientAssertionClockSkew_ProviderOrder(t *testing.T) {
	t.Parallel()

	expired := func(h *assertionHarness) func(*jwt.Claims) {
		return func(c *jwt.Claims) {
			c.IssuedAt = jwt.NewNumericDate(h.now.Add(-90 * time.Second))
			c.Expiry = jwt.NewNumericDate(h.now.Add(-30 * time.Second))
		}
	}

	tests := []struct {
		name         string
		mutateClient func(*oauth2.DefaultJARClient)
		claims       func(h *assertionHarness) func(*jwt.Claims)
		sign         func(t *testing.T, h *assertionHarness, claims jwt.Claims) string
		wantHint     string // expected hint for the non-time problem; empty skips the check
	}{
		{
			name: "bad signature and expired",
			// Authelia reports bad signature with a uniform HintField and puts
			// the specific signature failure in DebugField.
			wantHint: "required credentials",
			claims:   expired,
			sign: func(t *testing.T, _ *assertionHarness, claims jwt.Claims) string {
				t.Helper()
				other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
				return signAssertion(t, other, assertionTestKeyID, claims)
			},
		},
		{
			name:   "unknown kid and issued in the future",
			claims: func(h *assertionHarness) func(*jwt.Claims) { return h.skewIAT },
			sign: func(t *testing.T, h *assertionHarness, claims jwt.Claims) string {
				t.Helper()
				return signAssertion(t, h.key, "no-such-key", claims)
			},
		},
		{
			name: "client_secret client and issued in the future",
			mutateClient: func(c *oauth2.DefaultJARClient) {
				c.TokenEndpointAuthMethod = "client_secret_basic"
			},
			claims:   func(h *assertionHarness) func(*jwt.Claims) { return h.skewIAT },
			wantHint: "only supports client authentication method 'client_secret_basic'",
		},
		{
			name: "wrong signing algorithm and expired",
			mutateClient: func(c *oauth2.DefaultJARClient) {
				c.TokenEndpointAuthSigningAlg = "RS256"
			},
			claims:   expired,
			wantHint: "enforces signing algorithm",
		},
		{
			name:   "disallowed typ header and expired",
			claims: expired,
			sign: func(t *testing.T, h *assertionHarness, claims jwt.Claims) string {
				t.Helper()
				signer, err := josev4.NewSigner(
					josev4.SigningKey{Algorithm: josev4.ES256, Key: h.key},
					(&josev4.SignerOptions{}).WithType("at+jwt").WithHeader(josev4.HeaderKey("kid"), assertionTestKeyID))
				require.NoError(t, err)
				token, err := jwt.Signed(signer).Claims(claims).Serialize()
				require.NoError(t, err)
				return token
			},
			wantHint: "header 'typ' is not supported",
		},
		{
			name:   "empty typ header and expired",
			claims: expired,
			sign: func(t *testing.T, h *assertionHarness, claims jwt.Claims) string {
				t.Helper()
				signer, err := josev4.NewSigner(
					josev4.SigningKey{Algorithm: josev4.ES256, Key: h.key},
					(&josev4.SignerOptions{}).WithHeader(josev4.HeaderType, "").WithHeader(josev4.HeaderKey("kid"), assertionTestKeyID))
				require.NoError(t, err)
				token, err := jwt.Signed(signer).Claims(claims).Serialize()
				require.NoError(t, err)
				return token
			},
			wantHint: "header 'typ' is not supported",
		},
		{
			name:   "null typ header and expired",
			claims: expired,
			sign: func(t *testing.T, h *assertionHarness, claims jwt.Claims) string {
				t.Helper()
				signer, err := josev4.NewSigner(
					josev4.SigningKey{Algorithm: josev4.ES256, Key: h.key},
					(&josev4.SignerOptions{}).WithHeader(josev4.HeaderType, nil).WithHeader(josev4.HeaderKey("kid"), assertionTestKeyID))
				require.NoError(t, err)
				token, err := jwt.Signed(signer).Claims(claims).Serialize()
				require.NoError(t, err)
				return token
			},
			wantHint: "header 'typ' is not supported",
		},
		{
			name:   "authorization request claim response_type and expired",
			claims: expired,
			sign: func(t *testing.T, h *assertionHarness, claims jwt.Claims) string {
				t.Helper()
				signer, err := josev4.NewSigner(
					josev4.SigningKey{Algorithm: josev4.ES256, Key: h.key},
					(&josev4.SignerOptions{}).WithType("JWT").WithHeader(josev4.HeaderKey("kid"), assertionTestKeyID))
				require.NoError(t, err)
				token, err := jwt.Signed(signer).Claims(claims).Claims(map[string]any{"response_type": "code"}).Serialize()
				require.NoError(t, err)
				return token
			},
			wantHint: "client assertion is not valid",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newAssertionHarness(t, tt.mutateClient)
			claims := h.claims("jti-order")
			tt.claims(h)(&claims)
			assertion := signAssertion(t, h.key, assertionTestKeyID, claims)
			if tt.sign != nil {
				assertion = tt.sign(t, h, claims)
			}

			_, err := h.authenticateAssertion(t, assertion, nil)
			require.Error(t, err)
			rfcErr := requireInvalidClient(t, err)
			if tt.wantHint != "" {
				assert.Contains(t, rfcErr.HintField, tt.wantHint)
			}
			assert.Zero(t, h.store.validCalls, "the jti must not be checked for an unverified assertion")
			assert.Empty(t, h.store.seen)
		})
	}

	t.Run("skewed assertions accept case-insensitive and application-prefixed typ values", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name   string
			setTyp bool
			typ    string
		}{
			{name: "absent typ", setTyp: false},
			{name: "lowercase jwt", setTyp: true, typ: "jwt"},
			{name: "application/jwt", setTyp: true, typ: "application/jwt"},
			{name: "client-authentication+jwt", setTyp: true, typ: "client-authentication+jwt"},
			{name: "application/client-authentication+jwt", setTyp: true, typ: "application/client-authentication+jwt"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				h := newAssertionHarness(t, nil)
				claims := h.claims("jti-typ-" + tc.name)
				expired(h)(&claims)

				opts := (&josev4.SignerOptions{}).WithHeader(josev4.HeaderKey("kid"), assertionTestKeyID)
				if tc.setTyp {
					opts = opts.WithType(josev4.ContentType(tc.typ))
				}
				signer, err := josev4.NewSigner(josev4.SigningKey{Algorithm: josev4.ES256, Key: h.key}, opts)
				require.NoError(t, err)
				assertion, err := jwt.Signed(signer).Claims(claims).Serialize()
				require.NoError(t, err)

				client, err := h.authenticateAssertion(t, assertion, nil)
				require.NoError(t, err)
				assert.Equal(t, assertionTestClientID, client.GetID())
			})
		}
	})
}

// TestClientAssertionClockSkew_ProviderTimeBoundaries pins the time check
// boundaries of the OAuth2 provider that the fallback mirrors in
// clientAssertionTimesAcceptable. A provider release that moves a boundary
// fails this test, because the fallback would then accept or refuse a different
// set of assertions than it documents.
//
//nolint:paralleltest,tparallel // sequential on purpose: see the note above the loop
func TestClientAssertionClockSkew_ProviderTimeBoundaries(t *testing.T) {
	at := func(sec int64) *jwt.NumericDate { return jwt.NewNumericDate(time.Unix(sec, 0)) }

	tests := []struct {
		name   string
		mutate func(nowSec int64, c *jwt.Claims)
		wantOK bool
	}{
		// Authelia compares exp at nanosecond precision (now > exp), so an exp
		// equal to the truncated current second is already sub-second in the past
		// and rejected by the stock strategy (then recovered by ToolHive's skew
		// strategy).
		{name: "exp in the current second", mutate: func(nowSec int64, c *jwt.Claims) { c.Expiry = at(nowSec) }},
		{name: "exp one second past", mutate: func(nowSec int64, c *jwt.Claims) { c.Expiry = at(nowSec - 1) }},
		{name: "iat in the current second", mutate: func(nowSec int64, c *jwt.Claims) { c.IssuedAt = at(nowSec) }, wantOK: true},
		{name: "iat one second ahead", mutate: func(nowSec int64, c *jwt.Claims) { c.IssuedAt = at(nowSec + 1) }},
		{name: "nbf in the current second", mutate: func(nowSec int64, c *jwt.Claims) { c.NotBefore = at(nowSec) }, wantOK: true},
		{name: "nbf one second ahead", mutate: func(nowSec int64, c *jwt.Claims) { c.NotBefore = at(nowSec + 1) }},
	}

	// The subtests are not parallel: the provider reads the clock itself, so each
	// one must sign and call the provider inside one second, away from a rollover.
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newAssertionHarness(t, nil)
			cfg := &oauth2.Config{
				Issuer:                               assertionTestIssuer,
				EndpointURLs:                         oauth2.EndpointURLs{Token: assertionTestTokenURL},
				DisableClientAssertionIssuerAudience: true,
				JWTClockSkew:                         -1,
			}
			cfg.JWTStrategy = &oauth2jwt.DefaultStrategy{Config: cfg}
			providerStrategy := &oauth2.DefaultClientAuthenticationStrategy{Store: h.store, Config: cfg}

			const attempts = 5
			for attempt := 1; attempt <= attempts; attempt++ {
				for frac := time.Now().Nanosecond(); frac < 200_000_000 || frac > 700_000_000; frac = time.Now().Nanosecond() {
					time.Sleep(10 * time.Millisecond)
				}
				nowSec := time.Now().Unix()

				// A fresh jti per attempt: a successful attempt that is retried has
				// already recorded its jti.
				claims := h.claims(fmt.Sprintf("jti-boundary-%d", attempt))
				claims.IssuedAt = nil
				claims.Expiry = at(nowSec + 60)
				tt.mutate(nowSec, &claims)
				form := url.Values{
					"client_assertion_type": {privateKeyJWTAssertionType},
					"client_assertion":      {signAssertion(t, h.key, assertionTestKeyID, claims)},
				}
				req := httptest.NewRequest(http.MethodPost, assertionTestTokenURL, strings.NewReader(form.Encode()))

				ctx := context.Background()
				_, _, err := providerStrategy.AuthenticateClient(ctx, req, form, cfg.GetTokenEndpointClientAuthStrategy(ctx))

				if time.Now().Unix() != nowSec {
					if attempt == attempts {
						t.Skip("the clock crossed a second boundary on every attempt")
					}
					continue
				}
				if tt.wantOK {
					require.NoError(t, err)
					return
				}
				require.Error(t, err)
				assert.True(t, isClientAssertionTimeError(err), "provider returned %q", err)
				return
			}
		})
	}
}

// TestNewAuthorizationServer_ClientAssertionClockSkew pins that the provider
// installs the clock skew strategy inside the error mapping.
func TestNewAuthorizationServer_ClientAssertionClockSkew(t *testing.T) {
	t.Parallel()

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	config, err := NewAuthorizationServerConfig(&AuthorizationServerParams{
		Issuer:               assertionTestIssuer,
		AccessTokenLifespan:  time.Hour,
		RefreshTokenLifespan: 24 * time.Hour,
		AuthCodeLifespan:     10 * time.Minute,
		HMACSecrets:          servercrypto.NewHMACSecrets([]byte("test-secret-with-32-bytes-long!!")),
		SigningKeyID:         "key-1",
		SigningKeyAlgorithm:  "RS256",
		SigningKey:           rsaKey,
	})
	require.NoError(t, err)

	authenticate := func(t *testing.T, h *assertionHarness, config *AuthorizationServerConfig) error {
		t.Helper()
		provider, err := NewAuthorizationServer(config, h.store, nil)
		require.NoError(t, err)
		fositeProvider, ok := provider.(*oauth2.Fosite)
		require.True(t, ok)

		claims := h.claims("jti-provider")
		claims.IssuedAt = jwt.NewNumericDate(time.Now().Add(30 * time.Second))
		claims.Expiry = jwt.NewNumericDate(time.Now().Add(time.Minute))
		form := url.Values{
			"client_assertion_type": {privateKeyJWTAssertionType},
			"client_assertion":      {signAssertion(t, h.key, assertionTestKeyID, claims)},
		}
		req := httptest.NewRequest(http.MethodPost, assertionTestTokenURL, strings.NewReader(form.Encode()))
		_, _, err = fositeProvider.AuthenticateClient(context.Background(), req, form)
		return err
	}

	t.Run("an assertion issued 30s ahead authenticates", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, authenticate(t, newAssertionHarness(t, nil), config))
	})

	t.Run("a recorded jti store failure is a server error", func(t *testing.T) {
		t.Parallel()
		h := newAssertionHarness(t, nil)
		h.store.validErr = errors.New("redis: connection refused")
		h.store.recordValidErr = true

		var rfcErr *oauth2.RFC6749Error
		require.ErrorAs(t, authenticate(t, h, config), &rfcErr)
		assert.Equal(t, oauth2.ErrServerError.ErrorField, rfcErr.ErrorField)
	})

	t.Run("a caller-supplied strategy gets no recovery", func(t *testing.T) {
		t.Parallel()
		custom := *config
		customConfig := cloneOAuth2Config(config.Config)
		customConfig.ClientAuthenticationStrategy = &stubClientAuthStrategy{
			authFunc: func(context.Context, *http.Request, url.Values, oauth2.EndpointClientAuthStrategy) (oauth2.Client, string, error) {
				return nil, "", &oauth2jwt.ValidationError{Errors: oauth2jwt.ValidationErrorExpired}
			},
		}
		custom.Config = customConfig
		h := newAssertionHarness(t, nil)

		err := authenticate(t, h, &custom)

		requireInvalidClient(t, err)
		assert.Zero(t, h.store.getClientCalls)
		assert.Zero(t, h.store.validCalls)
		assert.Empty(t, h.store.seen)
	})
}
