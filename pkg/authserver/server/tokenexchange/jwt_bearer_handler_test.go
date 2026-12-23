// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"authelia.com/provider/oauth2"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corejose "github.com/stacklok/toolhive-core/jose"
	"github.com/stacklok/toolhive/pkg/authserver/internal/spiffetest"
	"github.com/stacklok/toolhive/pkg/authserver/server"
	"github.com/stacklok/toolhive/pkg/authserver/server/session"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

const testTokenEndpoint = "https://auth.example.com/oauth/token"

type testJWTBearerAssertionValidator struct {
	calls       int
	err         error
	claims      *ValidatedClaims
	gotDefaults []string
}

func (v *testJWTBearerAssertionValidator) ValidateJWTBearerAssertion(
	_ context.Context, _ string, defaultAudiences []string,
) (*ValidatedClaims, error) {
	v.calls++
	v.gotDefaults = defaultAudiences
	if v.err != nil {
		return nil, v.err
	}
	if v.claims != nil {
		return v.claims, nil
	}
	return &ValidatedClaims{}, nil
}

func newJWTBearerRequest(form map[string][]string) *oauth2.AccessRequest {
	req := oauth2.NewAccessRequest(&session.Session{})
	req.GrantTypes = oauth2.Arguments{oauthproto.GrantTypeJWTBearer}
	req.Form = form
	return req
}

// contextWithHTTPRequest mirrors what oauth2.NewAccessRequest stashes into
// context (see access_request_handler.go) so CanSkipClientAuth can inspect
// HTTP Basic auth the way it does at runtime.
func contextWithHTTPRequest(t *testing.T, basicUser, basicPass string) context.Context {
	t.Helper()
	httpReq := httptest.NewRequest(http.MethodPost, testTokenEndpoint, nil)
	if basicUser != "" || basicPass != "" {
		httpReq.SetBasicAuth(basicUser, basicPass)
	}
	return context.WithValue(context.Background(), oauth2.RequestContextKey, httpReq)
}

func signAssertionWithType(t *testing.T, tj *testJWKS, typ any) string {
	t.Helper()

	options := &jose.SignerOptions{}
	if typ != nil {
		options.WithHeader(jose.HeaderType, typ)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: tj.jwk}, options)
	require.NoError(t, err)
	raw, err := jwt.Signed(signer).Claims(validClaims()).Serialize()
	require.NoError(t, err)
	return raw
}

func TestJWTBearerHandler_MatchingAndClientAuth(t *testing.T) {
	t.Parallel()

	tj := newTestJWKS(t)
	validator := &testJWTBearerAssertionValidator{}
	h := newTestJWTBearerHandler(t, testIssuanceDeps(validator, nil))

	tests := []struct {
		name         string
		grantTypes   oauth2.Arguments
		assertion    string
		wantHandles  bool
		wantSkipAuth bool
	}{
		{
			name:         "plain assertion matches and skips client authentication",
			grantTypes:   oauth2.Arguments{oauthproto.GrantTypeJWTBearer},
			assertion:    signAssertionWithType(t, tj, nil),
			wantHandles:  true,
			wantSkipAuth: true,
		},
		{
			name:         "ID-JAG assertion is left for its bound handler",
			grantTypes:   oauth2.Arguments{oauthproto.GrantTypeJWTBearer},
			assertion:    signAssertionWithType(t, tj, corejose.JWTTypeIDJAG),
			wantHandles:  false,
			wantSkipAuth: false,
		},
		{
			// Routing compares the ID-JAG typ exactly (see server.AssertionType), so a
			// spec-equivalent spelling stays here and is refused later by
			// classifyAssertionType. Together with the matching case in
			// TestIDJAGHandler_MatchingAndClientAuth this keeps the two
			// matchers exact complements.
			name:         "media-type ID-JAG assertion stays with the plain handler",
			grantTypes:   oauth2.Arguments{oauthproto.GrantTypeJWTBearer},
			assertion:    signAssertionWithType(t, tj, "application/"+corejose.JWTTypeIDJAG),
			wantHandles:  true,
			wantSkipAuth: true,
		},
		{
			name:         "WAG assertion matches and skips client authentication",
			grantTypes:   oauth2.Arguments{oauthproto.GrantTypeJWTBearer},
			assertion:    signAssertionWithType(t, tj, corejose.JWTTypeWAG),
			wantHandles:  true,
			wantSkipAuth: true,
		},
		{
			name:         "other grant does not match",
			grantTypes:   oauth2.Arguments{"client_credentials"},
			assertion:    signAssertionWithType(t, tj, nil),
			wantHandles:  false,
			wantSkipAuth: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := newJWTBearerRequest(map[string][]string{"assertion": {tt.assertion}})
			req.GrantTypes = tt.grantTypes
			ctx := contextWithHTTPRequest(t, "", "")
			assert.Equal(t, tt.wantHandles, h.CanHandleTokenEndpointRequest(ctx, req))
			assert.Equal(t, tt.wantSkipAuth, h.CanSkipClientAuth(ctx, req))
		})
	}
}

// TestMediaTypeWAGRoutesToJWTBearerHandler pins that a WAG with a variant typ
// spelling stays with the plain handler, which needs no client authentication,
// and is never claimed by IDJAGHandler.
func TestMediaTypeWAGRoutesToJWTBearerHandler(t *testing.T) {
	t.Parallel()

	tj := newTestJWKS(t)
	plain := newTestJWTBearerHandler(t, testIssuanceDeps(&testJWTBearerAssertionValidator{}, nil))
	idJAG := newIDJAGTestHandler(t, &testJWTBearerAssertionValidator{}, &recordingAssertionConsumer{})

	assertion := signAssertionWithType(t, tj, "application/"+corejose.JWTTypeWAG)
	req := newJWTBearerRequest(map[string][]string{"assertion": {assertion}})
	ctx := contextWithHTTPRequest(t, "", "")

	assert.True(t, plain.CanHandleTokenEndpointRequest(ctx, req))
	assert.True(t, plain.CanSkipClientAuth(ctx, req))
	assert.False(t, idJAG.CanHandleTokenEndpointRequest(ctx, req))
}

func TestJWTBearerPolicyChecks_RejectsMalformedResourceURI(t *testing.T) {
	t.Parallel()

	now := time.Now()
	policy := &JWTBearerGrantPolicy{
		maxAssertionAge: time.Hour,
		SubjectBindings: []JWTBearerSubjectBinding{{
			Subject:          "external-subject",
			AllowedResources: []string{"not-a-uri"},
		}},
	}
	claims := &ValidatedClaims{
		Subject:  "external-subject",
		IssuedAt: now,
		Expiry:   now.Add(time.Minute),
	}

	err := runJWTBearerPolicy(url.Values{"resource": {"not-a-uri"}}, claims, policy)
	require.Error(t, err)
	assert.ErrorIs(t, err, server.ErrInvalidTarget)
}

func TestJWTBearerHandler_AssertionFormAndType(t *testing.T) {
	t.Parallel()

	tj := newTestJWKS(t)
	tests := []struct {
		name           string
		assertions     []string
		wantCalls      int
		wantErrContain string // substring of the reason, for refusals without a reason code
		wantDesc       string // exact error_description of an invalid_grant refusal
		wantErrIs      error
	}{
		{
			// A handler with no trusted issuers fails closed after validating
			// the assertion. wantCalls == 1 proves form/type validation passed
			// and the validator ran.
			name:       "single plain assertion is validated but a handler with no issuers fails closed",
			assertions: []string{signAssertionWithType(t, tj, nil)},
			wantCalls:  1,
			wantDesc:   "invalid_assertion: The JWT bearer assertion issuer is not enabled for this grant.",
			wantErrIs:  oauth2.ErrInvalidGrant,
		},
		{
			name:           "missing assertion is rejected",
			wantErrContain: "required exactly once",
			wantErrIs:      oauth2.ErrInvalidRequest,
		},
		{
			name:           "empty assertion is rejected",
			assertions:     []string{""},
			wantErrContain: "required exactly once",
			wantErrIs:      oauth2.ErrInvalidRequest,
		},
		{
			name:           "repeated assertion is rejected",
			assertions:     []string{"first", "second"},
			wantErrContain: "required exactly once",
			wantErrIs:      oauth2.ErrInvalidRequest,
		},
		{
			// RFC 7523: JWT-validity failures (malformed, unsupported
			// signature/typ) are invalid_grant, not invalid_request — that
			// code is reserved for malformed request parameters.
			name:       "malformed assertion is rejected",
			assertions: []string{"not-a-jwt"},
			wantDesc:   "invalid_assertion: The assertion is not a valid signed JWT.",
			wantErrIs:  oauth2.ErrInvalidGrant,
		},
		{
			name:       "non string typ is rejected",
			assertions: []string{signAssertionWithType(t, tj, 1)},
			wantDesc:   "invalid_assertion: The assertion JOSE typ header must be a string.",
			wantErrIs:  oauth2.ErrInvalidGrant,
		},
		{
			name:       "unknown typ is rejected",
			assertions: []string{signAssertionWithType(t, tj, "application/example+jwt")},
			wantDesc:   "invalid_assertion: The assertion JOSE typ header is not supported.",
			wantErrIs:  oauth2.ErrInvalidGrant,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			validator := &testJWTBearerAssertionValidator{}
			h := newTestJWTBearerHandler(t, testIssuanceDeps(validator, nil))
			req := newJWTBearerRequest(map[string][]string{"assertion": tt.assertions})

			err := h.HandleTokenEndpointRequest(context.Background(), req)
			if tt.wantErrIs == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tt.wantErrIs)
			}
			if tt.wantDesc != "" {
				requireRefusal(t, err, "invalid_grant", tt.wantDesc)
			}
			if tt.wantErrContain != "" {
				var rfcErr *oauth2.RFC6749Error
				require.True(t, errors.As(err, &rfcErr), "expected fosite RFC6749Error")
				assert.Contains(t, rfcErr.Reason(), tt.wantErrContain)
			}
			assert.Equal(t, tt.wantCalls, validator.calls)
		})
	}
}

func TestNewJWTBearerIssuanceHandler_ValidatorAndEndpoint(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		validator JWTBearerAssertionValidator
		endpoint  string
		wantErr   string
	}{
		{name: "nil validator", endpoint: testTokenEndpoint, wantErr: "must not be nil"},
		{name: "empty endpoint", validator: &testJWTBearerAssertionValidator{}, wantErr: "must not be empty"},
		{name: "invalid endpoint", validator: &testJWTBearerAssertionValidator{}, endpoint: "://", wantErr: "is invalid"},
		{name: "valid", validator: &testJWTBearerAssertionValidator{}, endpoint: testTokenEndpoint},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			deps := testIssuanceDeps(tt.validator, nil)
			deps.tokenEndpoint = tt.endpoint
			h, err := newJWTBearerIssuanceHandler(deps)
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				assert.Nil(t, h)
				return
			}
			require.NoError(t, err)
			assert.NotNil(t, h)
		})
	}
}

func TestJWTBearerHandler_CanSkipClientAuthRejectsFormCredentials(t *testing.T) {
	t.Parallel()

	tj := newTestJWKS(t)
	h := newTestJWTBearerHandler(t, testIssuanceDeps(&testJWTBearerAssertionValidator{}, nil))

	tests := []struct {
		name      string
		form      url.Values
		basicUser string
		basicPass string
		noReqCtx  bool
		want      bool
	}{
		{name: "credential-free assertion", form: url.Values{"assertion": {signAssertionWithType(t, tj, nil)}}, want: true},
		{name: "client ID", form: url.Values{"assertion": {signAssertionWithType(t, tj, nil)}, "client_id": {"client"}}},
		// A bare client_id forces client authentication for a WAG too.
		{name: "WAG with client ID", form: url.Values{"assertion": {signAssertionWithType(t, tj, corejose.JWTTypeWAG)}, "client_id": {"client"}}},
		{name: "client secret", form: url.Values{"assertion": {signAssertionWithType(t, tj, nil)}, "client_secret": {"secret"}}},
		{name: "client assertion", form: url.Values{"assertion": {signAssertionWithType(t, tj, nil)}, "client_assertion": {"credential"}}},
		{name: "client assertion type", form: url.Values{"assertion": {signAssertionWithType(t, tj, nil)}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}}},
		// CanSkipClientAuth reads url.Values.Get, so blank form values do not
		// constitute credentials at this Fosite handler seam.
		{name: "blank form credential values", form: url.Values{"assertion": {signAssertionWithType(t, tj, nil)}, "client_id": {""}, "client_secret": {""}, "client_assertion": {""}, "client_assertion_type": {""}}, want: true},
		// Regression coverage for the Basic-auth bypass: fosite discards the
		// AuthenticateClient error only when CanSkipClientAuth is true, and it
		// falls back to HTTP Basic auth when no form credentials are present.
		{name: "HTTP Basic auth present with no form credentials", form: url.Values{"assertion": {signAssertionWithType(t, tj, nil)}}, basicUser: "client", basicPass: "secret", want: false},
		// Regression coverage: an empty-username Basic credential (e.g.
		// "Basic base64(\":secret\")") is a syntactically valid RFC 7617 header
		// and must not be mistaken for "no credentials supplied".
		{name: "HTTP Basic auth with empty username", form: url.Values{"assertion": {signAssertionWithType(t, tj, nil)}}, basicUser: "", basicPass: "secret", want: false},
		{name: "no HTTP request in context fails closed", form: url.Values{"assertion": {signAssertionWithType(t, tj, nil)}}, noReqCtx: true, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := newJWTBearerRequest(tt.form)
			ctx := context.Background()
			if !tt.noReqCtx {
				ctx = contextWithHTTPRequest(t, tt.basicUser, tt.basicPass)
			}
			assert.Equal(t, tt.want, h.CanSkipClientAuth(ctx, req))
		})
	}
}

// runJWTBearerPolicy runs the three policy checks in sequence for table tests.
func runJWTBearerPolicy(form url.Values, claims *ValidatedClaims, policy *JWTBearerGrantPolicy) error {
	if err := checkAssertionMaxAge(claims, policy); err != nil {
		return err
	}
	resource, err := requestedResource(form)
	if err != nil {
		return err
	}
	if err := checkSubjectBinding(claims, policy, resource); err != nil {
		return plainBindingRefusal(err)
	}
	return nil
}

func TestJWTBearerPolicyChecks_ResourceAndPolicyErrors(t *testing.T) {
	t.Parallel()

	now := time.Now()
	claims := &ValidatedClaims{Subject: "subject", IssuedAt: now, Expiry: now.Add(time.Minute)}
	policy := &JWTBearerGrantPolicy{maxAssertionAge: time.Hour, SubjectBindings: []JWTBearerSubjectBinding{{
		Subject: "subject", AllowedResources: []string{"https://mcp.example.com"},
	}}}
	tests := []struct {
		name     string
		form     url.Values
		claims   *ValidatedClaims
		want     error
		wantCode string
		wantDesc string
		wantHint string
	}{
		{name: "missing resource", form: url.Values{}, claims: claims, want: oauth2.ErrInvalidRequest},
		{name: "repeated resource", form: url.Values{"resource": {"https://mcp.example.com", "https://mcp.example.com"}}, claims: claims, want: oauth2.ErrInvalidRequest},
		{
			name:     "unauthorized resource",
			form:     url.Values{"resource": {"https://other.example.com"}},
			claims:   claims,
			wantCode: "invalid_target",
		},
		{name: "unbound subject", form: url.Values{"resource": {"https://mcp.example.com"}}, claims: &ValidatedClaims{Subject: "other", IssuedAt: now, Expiry: now.Add(time.Minute)}, want: oauth2.ErrInvalidGrant,
			// The plain grant keeps fosite's invalid_grant text: no reason code.
			wantHint: "The JWT bearer assertion subject is not configured for this grant."},
		{name: "assertion too old", form: url.Values{"resource": {"https://mcp.example.com"}}, claims: &ValidatedClaims{Subject: "subject", IssuedAt: now.Add(-2 * time.Hour), Expiry: now}, want: oauth2.ErrInvalidGrant,
			wantDesc: "invalid_assertion: The JWT bearer assertion exceeds the configured maximum age."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := runJWTBearerPolicy(tt.form, tt.claims, policy)
			require.Error(t, err)
			if tt.wantCode != "" {
				var oauthErr *oauth2.RFC6749Error
				require.True(t, errors.As(err, &oauthErr))
				assert.Equal(t, tt.wantCode, oauthErr.ErrorField)
				return
			}
			assert.ErrorIs(t, err, tt.want)
			if tt.wantDesc != "" {
				requireRefusal(t, err, "invalid_grant", tt.wantDesc)
			}
			if tt.wantHint != "" {
				var oauthErr *oauth2.RFC6749Error
				require.ErrorAs(t, err, &oauthErr)
				assert.Equal(t, tt.wantHint, oauthErr.HintField)
			}
		})
	}
}

func TestClassifyAssertionType_RejectsUntrustedAlgorithms(t *testing.T) {
	t.Parallel()

	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"subject"}`)) + "."
	hmacSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte("01234567890123456789012345678901")}, nil)
	require.NoError(t, err)
	hmacToken, err := jwt.Signed(hmacSigner).Claims(validClaims()).Serialize()
	require.NoError(t, err)

	for name, raw := range map[string]string{"alg none": none, "HS256": hmacToken} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := classifyAssertionType(raw)
			requireRefusal(t, err, "invalid_grant", "invalid_assertion: The assertion is not a valid signed JWT.")
		})
	}
}

func TestClassifyAssertionType_Typ(t *testing.T) {
	t.Parallel()

	tj := newTestJWKS(t)
	tests := []struct {
		name       string
		typ        any
		wantAccept bool
		wantForm   JWTBearerAssertionType
	}{
		{name: "absent typ is accepted", typ: nil, wantAccept: true, wantForm: JWTBearerAssertionTypeJWTBearer},
		{name: "empty typ is accepted", typ: "", wantAccept: true, wantForm: JWTBearerAssertionTypeJWTBearer},
		{name: "JWT typ is accepted", typ: "JWT", wantAccept: true, wantForm: JWTBearerAssertionTypeJWTBearer},
		{name: "exact WAG typ is a WAG", typ: corejose.JWTTypeWAG, wantAccept: true, wantForm: JWTBearerAssertionTypeWAG},
		// A WAG typ is matched per RFC 7515 Section 4.1.9, so a spec-equivalent
		// spelling is a WAG; anything that is not the same type is refused.
		{
			name: "media-type WAG typ is a WAG", typ: "application/" + corejose.JWTTypeWAG,
			wantAccept: true, wantForm: JWTBearerAssertionTypeWAG,
		},
		{name: "upper-case WAG typ is a WAG", typ: "OAUTH-WAG+JWT", wantAccept: true, wantForm: JWTBearerAssertionTypeWAG},
		{
			name: "mixed-case media-type WAG typ is a WAG", typ: "Application/OAuth-WAG+JWT",
			wantAccept: true, wantForm: JWTBearerAssertionTypeWAG,
		},
		{name: "WAG typ with a suffix is refused", typ: corejose.JWTTypeWAG + "x", wantAccept: false},
		{name: "WAG typ under another media-type prefix is refused", typ: "text/" + corejose.JWTTypeWAG, wantAccept: false},
		{name: "bare application/ prefix is refused", typ: "application/", wantAccept: false},
		{name: "doubled application/ prefix is refused", typ: "application/application/" + corejose.JWTTypeWAG, wantAccept: false},
		// IDJAGHandler claims the exact ID-JAG typ, so the plain handler never
		// sees one. If it did, redeeming it here would skip the client
		// authentication IDJAGHandler requires.
		{name: "ID-JAG typ is refused", typ: corejose.JWTTypeIDJAG, wantAccept: false},
		// Redemption compares the ID-JAG typ exactly: a spec-equivalent
		// spelling is not routed to IDJAGHandler and must not be redeemed here.
		{name: "media-type ID-JAG typ is refused", typ: "application/" + corejose.JWTTypeIDJAG, wantAccept: false},
		{name: "upper-case ID-JAG typ is refused", typ: "OAUTH-ID-JAG+JWT", wantAccept: false},
		// An access token from this server must not be accepted as a JWT-bearer assertion.
		{name: "at+jwt typ is refused", typ: "at+jwt", wantAccept: false},
		{name: "media-type at+jwt typ is refused", typ: "application/at+jwt", wantAccept: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			form, err := classifyAssertionType(signAssertionWithType(t, tj, tt.typ))
			if tt.wantAccept {
				require.NoError(t, err)
				assert.Equal(t, tt.wantForm, form)
				return
			}
			require.Error(t, err)
			assert.Empty(t, form)
			requireRefusal(t, err, "invalid_grant", "invalid_assertion: The assertion JOSE typ header is not supported.")
		})
	}
}

type assertionConsumerStorage struct{ storage.Storage }

func (assertionConsumerStorage) ConsumeAssertionJWT(context.Context, string, string, string, time.Time) error {
	return nil
}

func TestAssertionJWTConsumer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		build   func(t *testing.T) oauth2.Storage
		wantErr string
	}{
		{
			name:    "bare storage without the capability fails",
			build:   func(*testing.T) oauth2.Storage { return storageWithoutAssertionConsumer{} },
			wantErr: "does not implement",
		},
		{
			name:  "storage implementing the capability directly succeeds",
			build: func(*testing.T) oauth2.Storage { return assertionConsumerStorage{} },
		},
		{
			// CIMDStorageDecorator itself always implements
			// storage.AssertionJWTConsumer (it forwards one level down to
			// whatever it wraps), so it satisfies the interface here
			// regardless of what its wrapped backend supports -- a wrapped
			// backend lacking the capability only surfaces as an error when
			// ConsumeAssertionJWT is actually called (see
			// TestCIMDStorageDecorator_ConsumeAssertionJWTFailsClosedWithoutBackendCapability
			// in the storage package).
			name: "CIMD decorator satisfies the interface via its own forwarding method",
			build: func(t *testing.T) oauth2.Storage {
				t.Helper()
				decorated, err := storage.NewCIMDStorageDecorator(storageWithoutAssertionConsumer{},
					storage.CIMDDecoratorConfig{Enabled: true, CacheMaxSize: 1, FallbackTTL: time.Minute})
				require.NoError(t, err)
				return decorated
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			consumer, err := assertionJWTConsumer(tt.build(t))
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				assert.Nil(t, consumer)
				return
			}
			require.NoError(t, err)
			assert.NotNil(t, consumer)
		})
	}
}

// TestAssertionJWTConsumer_ForwardsThroughFullSPIFFEDecoratorChain is an
// end-to-end positive proof, against the real production chain shape
// (SPIFFEStorageDecorator wrapping CIMDStorageDecorator wrapping
// MemoryStorage), that JWT-bearer replay protection still resolves and
// functions correctly after the storage.Unwrap bypass fix (PR #6474 review).
// It does not by itself distinguish "forwarded one level at a time" from
// "unwrapped straight to the base" -- both reach the same MemoryStorage here.
// The actual regression gate for that distinction is the
// "CIMD decorator satisfies the interface via its own forwarding method"
// subtest of TestAssertionJWTConsumer above, which uses a backend that only
// a correct one-level forward (not a full Unwrap) can resolve.
func TestAssertionJWTConsumer_ForwardsThroughFullSPIFFEDecoratorChain(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	base := storage.NewMemoryStorage()
	t.Cleanup(func() { _ = base.Close() })

	cimdDecorated, err := storage.NewCIMDStorageDecorator(base, storage.CIMDDecoratorConfig{
		Enabled: true, CacheMaxSize: 1, FallbackTTL: time.Minute,
	})
	require.NoError(t, err)

	spiffeClient := spiffetest.Client(t)
	chain, err := storage.NewSPIFFEStorageDecorator(
		ctx, cimdDecorated, map[string]oauth2.Client{spiffeClient.GetID(): spiffeClient})
	require.NoError(t, err)

	consumer, err := assertionJWTConsumer(chain)
	require.NoError(t, err)

	exp := time.Now().Add(time.Hour)
	require.NoError(t, consumer.ConsumeAssertionJWT(ctx, "jwt-bearer", "https://issuer.example", "chain-jti", exp))
	require.ErrorIs(t,
		consumer.ConsumeAssertionJWT(ctx, "jwt-bearer", "https://issuer.example", "chain-jti", exp),
		oauth2.ErrJTIKnown)
}

type storageWithoutAssertionConsumer struct{ storage.Storage }

func TestAssertionReplayKey(t *testing.T) {
	t.Parallel()

	tj := newTestJWKS(t)
	claims := validClaims()
	claims.ID = ""
	sign := func(key jose.JSONWebKey, c jwt.Claims) string {
		t.Helper()
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key.Key}, nil)
		require.NoError(t, err)
		raw, err := jwt.Signed(signer).Claims(c).Serialize()
		require.NoError(t, err)
		return raw
	}

	first := sign(tj.jwk, claims)
	second := sign(newTestJWKS(t).jwk, claims)
	firstParts := strings.Split(first, ".")
	secondParts := strings.Split(second, ".")
	require.Equal(t, firstParts[:2], secondParts[:2])
	require.NotEqual(t, firstParts[2], secondParts[2])

	changed := claims
	changed.Subject = "another-subject"
	differentPayload := sign(tj.jwk, changed)
	key := func(raw, jti string) string {
		t.Helper()
		segments, err := canonicalAssertionSegments(raw)
		require.NoError(t, err)
		return assertionReplayKey(segments, jti)
	}
	assert.Equal(t, key(first, ""), key(second, ""),
		"valid signatures of the same protected header and payload must share one replay slot")
	assert.NotEqual(t, key(first, ""), key(differentPayload, ""))
	assert.Equal(t, "issuer-jti", key(first, "issuer-jti"))
	assert.Equal(t, "issuer-jti", key(differentPayload, "issuer-jti"))
	assert.NotEqual(t, assertionReplayKey([2][]byte{[]byte("ab"), []byte("c")}, ""),
		assertionReplayKey([2][]byte{[]byte("a"), []byte("bc")}, ""))
}

func TestJWTBearerHandler_RejectsNoncanonicalCompactAssertion(t *testing.T) {
	t.Parallel()

	tj := newTestJWKS(t)
	var parts []string
	for n := range 16 {
		options := (&jose.SignerOptions{}).WithHeader("pad", strings.Repeat("x", n))
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: tj.jwk}, options)
		require.NoError(t, err)
		raw, err := jwt.Signed(signer).Claims(validClaims()).Claims(map[string]any{"pad": strings.Repeat("x", n)}).Serialize()
		require.NoError(t, err)
		candidate := strings.Split(raw, ".")
		if len(candidate[0])%4 != 0 && len(candidate[1])%4 != 0 {
			parts = candidate
			break
		}
	}
	require.Len(t, parts, 3, "need non-multiple-of-three protected header and payload")
	_, err := classifyAssertionType(strings.Join(parts, "."))
	require.NoError(t, err)

	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for i, segment := range []string{"header", "payload", "signature"} {
		t.Run(segment, func(t *testing.T) {
			t.Parallel()
			decoded, err := base64.RawURLEncoding.DecodeString(parts[i])
			require.NoError(t, err)
			require.NotZero(t, len(decoded)%3)
			last := strings.IndexByte(alphabet, parts[i][len(parts[i])-1])
			require.GreaterOrEqual(t, last, 0)
			unusedBits := 2
			if len(decoded)%3 == 1 {
				unusedBits = 4
			}
			mask := (1 << unusedBits) - 1
			require.Zero(t, last&mask)
			noncanonical := parts[i][:len(parts[i])-1] + string(alphabet[last+1])
			altered, err := base64.RawURLEncoding.DecodeString(noncanonical)
			require.NoError(t, err)
			require.Equal(t, decoded, altered)

			for _, tc := range []struct {
				name  string
				value string
			}{
				{name: "CRLF", value: parts[i] + "\r\n"},
				{name: "invalid character", value: parts[i] + "!"},
				{name: "noncanonical bits", value: noncanonical},
				{name: "padding", value: base64.URLEncoding.EncodeToString(decoded)},
			} {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					modified := append([]string(nil), parts...)
					modified[i] = tc.value
					validator := &testJWTBearerAssertionValidator{}
					handler := newTestJWTBearerHandler(t, testIssuanceDeps(validator, nil))
					err := handler.HandleTokenEndpointRequest(context.Background(), newJWTBearerRequest(
						map[string][]string{"assertion": {strings.Join(modified, ".")}}))
					requireRefusal(t, err, "invalid_grant", "invalid_assertion: The assertion is not a valid signed JWT.")
					assert.Zero(t, validator.calls, "noncanonical JWT must be rejected before validation")
				})
			}
		})
	}
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{name: "two segments", raw: strings.Join(parts[:2], ".")},
		{name: "four segments", raw: strings.Join(parts, ".") + ".extra"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			validator := &testJWTBearerAssertionValidator{}
			handler := newTestJWTBearerHandler(t, testIssuanceDeps(validator, nil))
			err := handler.HandleTokenEndpointRequest(context.Background(), newJWTBearerRequest(
				map[string][]string{"assertion": {tc.raw}}))
			requireRefusal(t, err, "invalid_grant", "invalid_assertion: The assertion is not a valid signed JWT.")
			assert.Zero(t, validator.calls)
		})
	}
}

func TestNewJWTBearerIssuanceHandler_RejectsMissingDependencies(t *testing.T) {
	t.Parallel()

	validator := &testJWTBearerAssertionValidator{}
	tests := []struct {
		name     string
		consumer storage.AssertionJWTConsumer
		wantErr  string
	}{
		{name: "missing replay consumer", wantErr: "storage must implement"},
		{name: "missing issuance dependencies", consumer: &recordingAssertionConsumer{}, wantErr: "issuance dependencies must not be nil"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h, err := newJWTBearerIssuanceHandler(issuanceDeps{validator: validator, tokenEndpoint: testTokenEndpoint, consumer: tt.consumer})
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
			assert.Nil(t, h)
		})
	}
}

func TestJWTBearerHandler_MaxAgeIsCheckedBeforeResource(t *testing.T) {
	t.Parallel()

	const (
		issuer   = "https://idp.example.com"
		subject  = "ext-user"
		resource = "https://mcp.example.com"
	)
	resolvedIssuers, err := ResolveJWTBearerGrantPolicies([]TrustedIssuer{{
		IssuerURL:              issuer,
		AllowedDelegateClients: []string{anyDelegateClient},
		JWTBearerGrant: &JWTBearerGrantPolicy{
			MaxAssertionAge: time.Hour.String(),
			SubjectBindings: []JWTBearerSubjectBinding{
				{Subject: subject, AllowedResources: []string{resource}},
			},
		},
	}})
	require.NoError(t, err)

	now := time.Now()
	validator := &testJWTBearerAssertionValidator{claims: &ValidatedClaims{
		Issuer:   issuer,
		Subject:  subject,
		JWTID:    "jti-order-test",
		IssuedAt: now.Add(-2 * time.Hour),
		Expiry:   now.Add(time.Minute),
	}}
	deps := testIssuanceDeps(validator, resolvedIssuers)
	deps.consumer = &recordingAssertionConsumer{}
	handler := newTestJWTBearerHandler(t, deps)

	req := oauth2.NewAccessRequest(&session.Session{})
	req.GrantTypes = oauth2.Arguments{oauthproto.GrantTypeJWTBearer}
	req.Form = map[string][]string{"assertion": {signAssertionWithType(t, newTestJWKS(t), nil)}}

	err = handler.HandleTokenEndpointRequest(context.Background(), req)
	requireRefusal(t, err, "invalid_grant", "invalid_assertion: The JWT bearer assertion exceeds the configured maximum age.")
	assert.NotErrorIs(t, err, oauth2.ErrInvalidRequest)
}

// TestJWTBearerHandler_ResourceClaimIsNotADefault pins plain RFC 7523: only the
// ID-JAG handler falls back to a resource claim.
func TestJWTBearerHandler_ResourceClaimIsNotADefault(t *testing.T) {
	t.Parallel()

	const (
		issuer   = "https://idp.example.com"
		subject  = "ext-user"
		resource = "https://mcp.example.com"
	)
	resolvedIssuers, err := ResolveJWTBearerGrantPolicies([]TrustedIssuer{{
		IssuerURL:              issuer,
		AllowedDelegateClients: []string{anyDelegateClient},
		JWTBearerGrant: &JWTBearerGrantPolicy{
			MaxAssertionAge: time.Hour.String(),
			SubjectBindings: []JWTBearerSubjectBinding{
				{Subject: subject, AllowedResources: []string{resource}},
			},
		},
	}})
	require.NoError(t, err)

	now := time.Now()
	validator := &testJWTBearerAssertionValidator{claims: &ValidatedClaims{
		Issuer:   issuer,
		Subject:  subject,
		JWTID:    "jti-claim-default",
		IssuedAt: now,
		Expiry:   now.Add(time.Minute),
		Extra:    map[string]any{"resource": resource},
	}}
	deps := testIssuanceDeps(validator, resolvedIssuers)
	deps.consumer = &recordingAssertionConsumer{}
	handler := newTestJWTBearerHandler(t, deps)

	req := oauth2.NewAccessRequest(&session.Session{})
	req.GrantTypes = oauth2.Arguments{oauthproto.GrantTypeJWTBearer}
	req.Form = map[string][]string{"assertion": {signAssertionWithType(t, newTestJWKS(t), nil)}}

	err = handler.HandleTokenEndpointRequest(context.Background(), req)
	require.Error(t, err)
	assert.ErrorIs(t, err, oauth2.ErrInvalidRequest)
	var oauthErr *oauth2.RFC6749Error
	require.True(t, errors.As(err, &oauthErr))
	assert.Equal(t, requestedResourceHint, oauthErr.HintField)
}

func TestBindingRefusalMappers_PassUnrecognisedErrorsThrough(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mapper func(error) error
	}{
		{name: "plain grant mapper returns an unrecognised error unchanged", mapper: plainBindingRefusal},
		{name: "ID-JAG mapper returns an unrecognised error unchanged", mapper: idJAGBindingRefusal},
		{name: "WAG mapper returns an unrecognised error unchanged", mapper: wagBindingRefusal},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			other := errors.New("other")

			got := tt.mapper(other)

			require.ErrorIs(t, got, other)
			assert.Same(t, other, got)
		})
	}
}

func TestCheckBindings(t *testing.T) {
	t.Parallel()

	const (
		resourceA = "https://a.example.com"
		resourceB = "https://b.example.com"
	)
	claimBinding := func(name, value string, resources ...string) JWTBearerSubjectBinding {
		return JWTBearerSubjectBinding{Claim: &JWTBearerClaimMatch{Name: name, Value: value}, AllowedResources: resources}
	}
	subjectBinding := JWTBearerSubjectBinding{Subject: "agent", AllowedResources: []string{resourceA}}
	rolesBinding := claimBinding("roles", "db", resourceA)
	scopedBinding := func(name, value string, scopes []string, resources ...string) JWTBearerSubjectBinding {
		b := claimBinding(name, value, resources...)
		b.Scopes = scopes
		return b
	}

	tests := []struct {
		name       string
		subject    string
		claims     map[string]any
		bindings   []JWTBearerSubjectBinding
		resource   string
		allowClaim bool
		want       error
		wantScopes []string
	}{
		{name: "subject binding lists the resource", subject: "agent", bindings: []JWTBearerSubjectBinding{subjectBinding}, resource: resourceA, allowClaim: true},
		{name: "subject binding without the resource", subject: "agent", bindings: []JWTBearerSubjectBinding{subjectBinding}, resource: resourceB, allowClaim: true, want: errResourceUnbound},
		{name: "no binding matches", subject: "other", bindings: []JWTBearerSubjectBinding{subjectBinding}, resource: resourceA, allowClaim: true, want: errSubjectUnbound},
		{name: "claim string equals the value", claims: map[string]any{"roles": "db"}, bindings: []JWTBearerSubjectBinding{rolesBinding}, resource: resourceA, allowClaim: true},
		{name: "claim array contains the value", claims: map[string]any{"roles": []any{"web", "db"}}, bindings: []JWTBearerSubjectBinding{rolesBinding}, resource: resourceA, allowClaim: true},
		{name: "claim typed string array contains the value", claims: map[string]any{"roles": []string{"db"}}, bindings: []JWTBearerSubjectBinding{rolesBinding}, resource: resourceA, allowClaim: true},
		{name: "claim array without the value", claims: map[string]any{"roles": []any{"web"}}, bindings: []JWTBearerSubjectBinding{rolesBinding}, resource: resourceA, allowClaim: true, want: errSubjectUnbound},
		{name: "mixed-type array never matches", claims: map[string]any{"roles": []any{"db", 5.0}}, bindings: []JWTBearerSubjectBinding{rolesBinding}, resource: resourceA, allowClaim: true, want: errSubjectUnbound},
		{name: "number is not converted to a string", claims: map[string]any{"level": 5.0}, bindings: []JWTBearerSubjectBinding{claimBinding("level", "5", resourceA)}, resource: resourceA, allowClaim: true, want: errSubjectUnbound},
		{name: "boolean never matches", claims: map[string]any{"admin": true}, bindings: []JWTBearerSubjectBinding{claimBinding("admin", "true", resourceA)}, resource: resourceA, allowClaim: true, want: errSubjectUnbound},
		{name: "object never matches", claims: map[string]any{"roles": map[string]any{"db": "db"}}, bindings: []JWTBearerSubjectBinding{rolesBinding}, resource: resourceA, allowClaim: true, want: errSubjectUnbound},
		{name: "null never matches", claims: map[string]any{"roles": nil}, bindings: []JWTBearerSubjectBinding{rolesBinding}, resource: resourceA, allowClaim: true, want: errSubjectUnbound},
		{name: "absent claim never matches", claims: map[string]any{}, bindings: []JWTBearerSubjectBinding{rolesBinding}, resource: resourceA, allowClaim: true, want: errSubjectUnbound},
		{name: "claim name compares case-sensitively", claims: map[string]any{"Roles": "db"}, bindings: []JWTBearerSubjectBinding{rolesBinding}, resource: resourceA, allowClaim: true, want: errSubjectUnbound},
		{name: "claim value compares case-sensitively", claims: map[string]any{"roles": "DB"}, bindings: []JWTBearerSubjectBinding{rolesBinding}, resource: resourceA, allowClaim: true, want: errSubjectUnbound},
		{
			name:   "matching bindings combine: only the second lists the resource",
			claims: map[string]any{"roles": []any{"db", "web"}},
			bindings: []JWTBearerSubjectBinding{
				claimBinding("roles", "db", resourceA), claimBinding("roles", "web", resourceB),
			},
			resource: resourceB, allowClaim: true,
		},
		{
			name:    "subject and claim bindings combine",
			subject: "agent",
			claims:  map[string]any{"roles": "db"},
			bindings: []JWTBearerSubjectBinding{
				subjectBinding, claimBinding("roles", "db", resourceB),
			},
			resource: resourceB, allowClaim: true,
		},
		{
			name:   "a non-matching binding's resources do not count",
			claims: map[string]any{"roles": "db"},
			bindings: []JWTBearerSubjectBinding{
				claimBinding("roles", "db", resourceA), claimBinding("roles", "web", resourceB),
			},
			resource: resourceB, allowClaim: true, want: errResourceUnbound,
		},
		{name: "subject binding still matches without allowClaim", subject: "agent", bindings: []JWTBearerSubjectBinding{rolesBinding, subjectBinding}, resource: resourceA},
		{
			name:   "ceiling is the scopes of the binding listing the resource, never another resource's",
			claims: map[string]any{"roles": "db"},
			bindings: []JWTBearerSubjectBinding{
				scopedBinding("roles", "db", []string{"tickets:read", "comments:write"}, resourceA),
				scopedBinding("roles", "db", []string{"logs:read"}, resourceB),
			},
			resource: resourceA, allowClaim: true, wantScopes: []string{"tickets:read", "comments:write"},
		},
		{
			name:   "ceiling unions overlapping scopes in binding order without duplicates",
			claims: map[string]any{"roles": []any{"db", "closers"}},
			bindings: []JWTBearerSubjectBinding{
				scopedBinding("roles", "db", []string{"tickets:read", "comments:write"}, resourceA),
				scopedBinding("roles", "closers", []string{"comments:write", "tickets:close"}, resourceA),
			},
			resource: resourceA, allowClaim: true, wantScopes: []string{"tickets:read", "comments:write", "tickets:close"},
		},
		{
			name:   "a non-matching binding's scopes are never included",
			claims: map[string]any{"roles": "db"},
			bindings: []JWTBearerSubjectBinding{
				scopedBinding("roles", "db", []string{"tickets:read"}, resourceA),
				scopedBinding("roles", "closers", []string{"tickets:close"}, resourceA),
			},
			resource: resourceA, allowClaim: true, wantScopes: []string{"tickets:read"},
		},
		{
			name:   "a matching binding without the resource contributes no scopes",
			claims: map[string]any{"roles": "db"},
			bindings: []JWTBearerSubjectBinding{
				scopedBinding("roles", "db", []string{"tickets:read"}, resourceA),
				scopedBinding("roles", "db", []string{"tickets:close"}, resourceB),
			},
			resource: resourceB, allowClaim: true, wantScopes: []string{"tickets:close"},
		},
		{name: "bindings without scopes give an empty ceiling", claims: map[string]any{"roles": "db"}, bindings: []JWTBearerSubjectBinding{rolesBinding}, resource: resourceA, allowClaim: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			claims := &ValidatedClaims{Subject: tt.subject, Claims: tt.claims}
			policy := &JWTBearerGrantPolicy{SubjectBindings: tt.bindings}

			ceiling, err := checkBindings(claims, policy, tt.resource, tt.allowClaim)

			if tt.want == nil {
				require.NoError(t, err)
				assert.Equal(t, tt.wantScopes, ceiling)
				return
			}
			assert.Empty(t, ceiling)
			require.ErrorIs(t, err, tt.want)
		})
	}
}

// TestCheckSubjectBinding_IgnoresClaimBindings pins that the plain and ID-JAG
// paths never evaluate a claim binding, even one the assertion would match.
func TestCheckSubjectBinding_IgnoresClaimBindings(t *testing.T) {
	t.Parallel()

	claims := &ValidatedClaims{Subject: "agent", Claims: map[string]any{"sub": "agent", "roles": "db"}}
	policy := &JWTBearerGrantPolicy{SubjectBindings: []JWTBearerSubjectBinding{{
		Claim: &JWTBearerClaimMatch{Name: "roles", Value: "db"}, AllowedResources: []string{"https://a.example.com"},
	}}}

	require.ErrorIs(t, checkSubjectBinding(claims, policy, "https://a.example.com"), errSubjectUnbound)
}
