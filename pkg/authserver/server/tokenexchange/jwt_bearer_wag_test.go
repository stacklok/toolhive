// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"

	"authelia.com/provider/oauth2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/authserver/claimnames"
	"github.com/stacklok/toolhive/pkg/authserver/server/session"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

const (
	wagTestTenantClaim = "tenant"
	wagTestTenant      = "acme"
	wagTestSubject     = "agent-7f3a"
	wagTestJTI         = "wag-jti"
	wagTestRole        = "databases-team"
)

// wagTestIssuers returns the resolved test issuer with the given assertion
// types. With exactly [wag] its only binding is the claim binding
// roles=databases-team; otherwise it keeps testRedemptionIssuer's subject
// binding, since claim bindings need exactly [wag].
func wagTestIssuers(t *testing.T, types ...JWTBearerAssertionType) []TrustedIssuer {
	t.Helper()
	issuer := testRedemptionIssuer(idJAGTestIssuer, nil, types...)
	if len(types) == 1 && types[0] == JWTBearerAssertionTypeWAG {
		issuer.JWTBearerGrant.SubjectBindings = []JWTBearerSubjectBinding{{
			Claim:            &JWTBearerClaimMatch{Name: "roles", Value: wagTestRole},
			AllowedResources: []string{idJAGTestResource},
		}}
	}
	resolved, err := ResolveJWTBearerGrantPolicies([]TrustedIssuer{issuer})
	require.NoError(t, err)
	return resolved
}

// validWAGClaims returns the verified claims of a WAG the [wag] test issuer
// accepts for idJAGTestResource.
func validWAGClaims(subject string) *ValidatedClaims {
	now := time.Now()
	return &ValidatedClaims{
		Issuer:   idJAGTestIssuer,
		Subject:  subject,
		JWTID:    wagTestJTI,
		Audience: []string{idJAGTestASIssuer},
		IssuedAt: now,
		Expiry:   now.Add(time.Minute),
		Claims: map[string]any{
			"iss":              idJAGTestIssuer,
			"sub":              subject,
			wagTestTenantClaim: wagTestTenant,
			"roles":            []any{"web-team", wagTestRole},
		},
		Extra: map[string]any{},
	}
}

type wagFixture struct {
	handler   *JWTBearerHandler
	validator *testJWTBearerAssertionValidator
	consumer  *recordingAssertionConsumer
}

func newWAGFixture(t *testing.T, claims *ValidatedClaims, issuers []TrustedIssuer) wagFixture {
	t.Helper()
	validator := &testJWTBearerAssertionValidator{claims: claims}
	consumer := &recordingAssertionConsumer{}
	deps := testIssuanceDeps(validator, issuers)
	deps.setASIssuer(idJAGTestASIssuer)
	deps.allowedAudiences = []string{idJAGTestResource}
	deps.consumer = consumer
	return wagFixture{handler: newTestJWTBearerHandler(t, deps), validator: validator, consumer: consumer}
}

func newWAGRequest(t *testing.T, typ any, resource ...string) *oauth2.AccessRequest {
	t.Helper()
	return newWAGRequestWithForm(t, typ, nil, resource...)
}

func newWAGRequestWithForm(t *testing.T, typ any, extra url.Values, resource ...string) *oauth2.AccessRequest {
	t.Helper()
	form := url.Values{"assertion": {signAssertionWithType(t, newTestJWKS(t), typ)}}
	for k, v := range extra {
		form[k] = v
	}
	if len(resource) > 0 {
		form["resource"] = resource
	}
	return newJWTBearerRequest(form)
}

func TestJWTBearerHandler_WAGIssuesToken(t *testing.T) {
	t.Parallel()

	// Agents the server has never seen are accepted on their first request:
	// only the platform's claims decide.
	for _, subject := range []string{wagTestSubject, "agent-never-seen"} {
		t.Run(subject, func(t *testing.T) {
			t.Parallel()
			claims := validWAGClaims(subject)
			claims.Claims["nickname"] = "db-bot"
			claims.Claims["act"] = map[string]any{"sub": "orchestrator"}
			claims.Extra["act"] = map[string]any{"sub": "orchestrator"}
			f := newWAGFixture(t, claims, wagTestIssuers(t, JWTBearerAssertionTypeWAG))
			req := newWAGRequest(t, oauthproto.JWTTypeWAG, idJAGTestResource)

			require.NoError(t, f.handler.HandleTokenEndpointRequest(context.Background(), req))

			assert.Equal(t, []string{testTokenEndpoint, idJAGTestASIssuer}, f.validator.gotDefaults,
				"a WAG's default audiences are the token endpoint and this server's issuer")
			assert.Equal(t, jwtBearerReplayPurpose, f.consumer.purpose)
			assert.Equal(t, idJAGTestIssuer, f.consumer.issuer)
			assert.Equal(t, wagTestJTI, f.consumer.key)
			assert.True(t, f.consumer.expiry.Equal(claims.Expiry),
				"replay storage must stay bounded by the WAG assertion expiry")

			issued, ok := req.GetSession().(*session.Session)
			require.True(t, ok)
			assert.Equal(t, idJAGTestIssuer+"#"+subject, issued.GetSubject())
			assert.WithinDuration(t, time.Now().Add(wagAccessTokenLifetime), issued.GetExpiresAt(oauth2.AccessToken), 10*time.Second,
				"the token lives for the fixed WAG lifetime, not the 1m WAG exp or the 1h server lifespan")
			clientID := req.GetClient().GetID()
			assert.Equal(t, jwtBearerClientID(idJAGTestIssuer, subject), clientID)
			assert.True(t, strings.HasPrefix(clientID, storage.SyntheticClientIDPrefix+"jwt-bearer-"))
			assert.Equal(t, true, issued.JWTClaims.Extra[claimnames.NoUpstreamSessionKey])
			for _, name := range []string{"act", "roles", "nickname"} {
				assert.NotContains(t, issued.JWTClaims.Extra, name, "platform claims are not copied into the token")
			}
			assert.Equal(t, oauth2.Arguments{idJAGTestResource}, req.GetGrantedAudience())
			assert.Empty(t, req.GetGrantedScopes())

			resp := oauth2.NewAccessResponse()
			require.NoError(t, f.handler.PopulateTokenEndpointResponse(context.Background(), req, resp))
			assert.NotEmpty(t, resp.GetAccessToken())
			assert.InDelta(t, int64(wagAccessTokenLifetime.Seconds()), resp.GetExtra("expires_in"), 10,
				"expires_in reports the fixed WAG lifetime")
			assert.Nil(t, resp.GetExtra("refresh_token"), "a WAG redemption issues no refresh token")
		})
	}
}

func TestJWTBearerHandler_WAGMediaTypeIsRedeemed(t *testing.T) {
	t.Parallel()

	f := newWAGFixture(t, validWAGClaims(wagTestSubject), wagTestIssuers(t, JWTBearerAssertionTypeWAG))
	req := newWAGRequest(t, "application/"+oauthproto.JWTTypeWAG, idJAGTestResource)

	require.NoError(t, f.handler.HandleTokenEndpointRequest(context.Background(), req))

	assert.Equal(t, wagTestJTI, f.consumer.key)
	assert.Equal(t, oauth2.Arguments{idJAGTestResource}, req.GetGrantedAudience())
}

// TestJWTBearerHandler_WAGSubjectBinding pins that a [wag] issuer may still
// bind an exact subject.
func TestJWTBearerHandler_WAGSubjectBinding(t *testing.T) {
	t.Parallel()

	issuer := testRedemptionIssuer(idJAGTestIssuer, nil, JWTBearerAssertionTypeWAG)
	issuers, err := ResolveJWTBearerGrantPolicies([]TrustedIssuer{issuer})
	require.NoError(t, err)
	claims := validWAGClaims(idJAGTestSubject)
	delete(claims.Claims, "roles")
	f := newWAGFixture(t, claims, issuers)

	require.NoError(t, f.handler.HandleTokenEndpointRequest(context.Background(),
		newWAGRequest(t, oauthproto.JWTTypeWAG, idJAGTestResource)))
}

func TestJWTBearerHandler_WAG(t *testing.T) {
	t.Parallel()

	const (
		notEnabled     = "invalid_assertion: The WAG assertion issuer is not enabled for this grant."
		resourceDenied = "resource_denied"
		// fosite prefixes its invalid_scope description to the hint.
		invalidScopeDesc = "The requested scope is invalid, unknown, or malformed. "
		// fosite prefixes its invalid_request description to the hint.
		invalidRequestDesc = "The request is missing a required parameter, includes an invalid parameter value, " +
			"includes a parameter more than once, or is otherwise malformed. "
	)
	wagOnly := []JWTBearerAssertionType{JWTBearerAssertionTypeWAG}
	scopedBindings := []JWTBearerSubjectBinding{{
		Claim:            &JWTBearerClaimMatch{Name: "roles", Value: wagTestRole},
		AllowedResources: []string{idJAGTestResource},
		Scopes:           []string{"tickets:read", "comments:write"},
	}}
	tests := []struct {
		name         string
		types        []JWTBearerAssertionType
		mutate       func(*ValidatedClaims)
		validatorErr error
		consumerErr  error
		typ          any
		resource     []string
		form         url.Values
		requested    []string
		bindings     []JWTBearerSubjectBinding
		wantScopes   oauth2.Arguments
		wantCode     string
		wantDesc     string
		wantErrIs    error
		wantConsumed bool
	}{
		{
			name:     "issuer with unset types does not accept a WAG",
			wantCode: "invalid_grant", wantDesc: notEnabled,
		},
		{
			name:     "issuer accepting only plain assertions does not accept a WAG",
			types:    []JWTBearerAssertionType{JWTBearerAssertionTypeJWTBearer},
			wantCode: "invalid_grant", wantDesc: notEnabled,
		},
		{
			name:     "plain assertion to a [wag]-only issuer",
			types:    wagOnly,
			typ:      "JWT",
			wantCode: "invalid_grant",
			wantDesc: "invalid_assertion: The JWT bearer assertion issuer is not enabled for this grant.",
		},
		{
			name:         "assertion that fails verification",
			types:        wagOnly,
			validatorErr: errors.New("bad signature"),
			wantCode:     "invalid_grant",
			wantDesc:     "invalid_assertion: The WAG assertion is invalid or could not be verified.",
		},
		{
			name:     "multi-valued aud",
			types:    wagOnly,
			mutate:   func(c *ValidatedClaims) { c.Audience = []string{idJAGTestASIssuer, testTokenEndpoint} },
			wantCode: "invalid_grant",
			wantDesc: "invalid_assertion: The WAG assertion aud must name exactly one audience.",
		},
		{
			name:  "cnf claim",
			types: wagOnly,
			mutate: func(c *ValidatedClaims) {
				c.Claims["cnf"] = map[string]any{"jkt": "thumbprint"}
				c.Extra["cnf"] = map[string]any{"jkt": "thumbprint"}
			},
			wantCode: "invalid_grant",
			wantDesc: "invalid_assertion: The WAG assertion must not carry a 'cnf' claim.",
		},
		{
			name:     "authorization_details claim",
			types:    wagOnly,
			mutate:   func(c *ValidatedClaims) { c.Claims[authorizationDetailsParam] = []any{} },
			wantCode: "invalid_grant",
			wantDesc: "invalid_assertion: The assertion must not carry an 'authorization_details' claim.",
		},
		{
			name:     "missing jti",
			types:    wagOnly,
			mutate:   func(c *ValidatedClaims) { c.JWTID = "" },
			wantCode: "invalid_grant",
			wantDesc: "invalid_assertion: The WAG assertion must carry a 'jti' claim.",
		},
		{
			name:     "lifetime longer than max_assertion_age",
			types:    wagOnly,
			mutate:   func(c *ValidatedClaims) { c.IssuedAt = time.Now().Add(-2 * time.Hour) },
			wantCode: "invalid_grant",
			wantDesc: "invalid_assertion: The JWT bearer assertion exceeds the configured maximum age.",
		},
		{
			name:      "missing resource",
			types:     wagOnly,
			resource:  []string{},
			wantErrIs: oauth2.ErrInvalidRequest,
		},
		{
			name:      "repeated resource is refused rather than taking the first value",
			types:     wagOnly,
			resource:  []string{idJAGTestResource, idJAGTestResource},
			wantErrIs: oauth2.ErrInvalidRequest,
		},
		{
			name:     "authorization_details parameter",
			types:    wagOnly,
			form:     url.Values{authorizationDetailsParam: {"[]"}},
			wantCode: "invalid_authorization_details", wantDesc: "parameter_not_allowed",
		},
		{
			name:     "repeated authorization_details parameter",
			types:    wagOnly,
			form:     url.Values{authorizationDetailsParam: {"[]", "[]"}},
			wantCode: "invalid_request", wantDesc: "The authorization_details parameter must not be repeated.",
		},
		{
			name:     "repeated scope parameter",
			types:    wagOnly,
			bindings: scopedBindings,
			form:     url.Values{"scope": {"tickets:read", "tickets:close"}},
			wantCode: "invalid_request", wantDesc: invalidRequestDesc + "The scope parameter must not be repeated.",
		},
		{
			name:     "empty scope parameter followed by another",
			types:    wagOnly,
			bindings: scopedBindings,
			form:     url.Values{"scope": {"", "tickets:close"}},
			wantCode: "invalid_request", wantDesc: invalidRequestDesc + "The scope parameter must not be repeated.",
		},
		{
			name:     "claim value does not match",
			types:    wagOnly,
			mutate:   func(c *ValidatedClaims) { c.Claims["roles"] = []any{"web-team"} },
			wantCode: "invalid_target", wantDesc: resourceDenied,
		},
		{
			name:     "claim absent",
			types:    wagOnly,
			mutate:   func(c *ValidatedClaims) { delete(c.Claims, "roles") },
			wantCode: "invalid_target", wantDesc: resourceDenied,
		},
		{
			name:  "nickname never stands in for the bound claim",
			types: wagOnly,
			mutate: func(c *ValidatedClaims) {
				delete(c.Claims, "roles")
				c.Claims["nickname"] = wagTestRole
			},
			wantCode: "invalid_target", wantDesc: resourceDenied,
		},
		{
			name:     "resource not listed by the matching binding",
			types:    wagOnly,
			resource: []string{"https://other.example.com"},
			wantCode: "invalid_target", wantDesc: resourceDenied,
		},
		{
			name:     "scope claim that is an array",
			types:    wagOnly,
			mutate:   func(c *ValidatedClaims) { c.Claims["scope"] = []any{"tickets:read"} },
			wantCode: "invalid_grant",
			wantDesc: "invalid_assertion: The WAG assertion scope claim must be a string.",
		},
		{
			name:      "requested scope outside the binding scopes",
			types:     wagOnly,
			bindings:  scopedBindings,
			requested: []string{"tickets:close"},
			wantCode:  "invalid_scope",
			wantDesc:  invalidScopeDesc + "The requested scope 'tickets:close' is not permitted for this grant.",
		},
		{
			name:      "requested scope against bindings without scopes",
			types:     wagOnly,
			requested: []string{"tickets:read"},
			wantCode:  "invalid_scope",
			wantDesc:  invalidScopeDesc + "The requested scope 'tickets:read' is not permitted for this grant.",
		},
		{
			name:     "scope claim outside the binding scopes and no request",
			types:    wagOnly,
			bindings: scopedBindings,
			mutate:   func(c *ValidatedClaims) { c.Claims["scope"] = "tickets:close" },
			wantCode: "invalid_scope",
			wantDesc: invalidScopeDesc + "The WAG scope claim leaves no scope to grant.",
		},
		{
			name:         "no requested scope grants the binding scopes",
			types:        wagOnly,
			bindings:     scopedBindings,
			wantScopes:   oauth2.Arguments{"tickets:read", "comments:write"},
			wantConsumed: true,
		},
		{
			name:         "scope claim narrows the binding scopes",
			types:        wagOnly,
			bindings:     scopedBindings,
			mutate:       func(c *ValidatedClaims) { c.Claims["scope"] = "tickets:read logs:read" },
			wantScopes:   oauth2.Arguments{"tickets:read"},
			wantConsumed: true,
		},
		{
			name:         "scp is not read for a WAG",
			types:        wagOnly,
			bindings:     scopedBindings,
			mutate:       func(c *ValidatedClaims) { c.Claims["scp"] = []any{"tickets:read"}; c.Scopes = "tickets:read" },
			wantScopes:   oauth2.Arguments{"tickets:read", "comments:write"},
			wantConsumed: true,
		},
		{
			name:         "requested scope inside the ceiling is granted",
			types:        wagOnly,
			bindings:     scopedBindings,
			requested:    []string{"comments:write"},
			wantScopes:   oauth2.Arguments{"comments:write"},
			wantConsumed: true,
		},
		{
			name:         "replayed assertion",
			types:        wagOnly,
			consumerErr:  oauth2.ErrJTIKnown,
			wantCode:     "invalid_grant",
			wantDesc:     "invalid_assertion: The JWT bearer assertion has already been used.",
			wantConsumed: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			claims := validWAGClaims(wagTestSubject)
			if tt.mutate != nil {
				tt.mutate(claims)
			}
			issuers := wagTestIssuers(t, tt.types...)
			if tt.bindings != nil {
				issuers[0].JWTBearerGrant.SubjectBindings = tt.bindings
			}
			f := newWAGFixture(t, claims, issuers)
			f.validator.err = tt.validatorErr
			f.consumer.err = tt.consumerErr
			typ := tt.typ
			if typ == nil {
				typ = oauthproto.JWTTypeWAG
			}
			resource := tt.resource
			if resource == nil {
				resource = []string{idJAGTestResource}
			}

			req := newWAGRequestWithForm(t, typ, tt.form, resource...)
			req.SetRequestedScopes(tt.requested)

			err := f.handler.HandleTokenEndpointRequest(context.Background(), req)

			switch {
			case tt.wantErrIs != nil:
				require.ErrorIs(t, err, tt.wantErrIs)
			case tt.wantCode != "":
				requireRefusal(t, err, tt.wantCode, tt.wantDesc)
			default:
				require.NoError(t, err)
				assert.Equal(t, tt.wantScopes, req.GetGrantedScopes())
			}
			if tt.wantConsumed {
				assert.Equal(t, wagTestJTI, f.consumer.key)
			} else {
				assert.Empty(t, f.consumer.key, "a refused assertion must not be consumed")
			}
		})
	}
}

// TestJWTBearerHandler_WAGLogsMatchedBindings pins the Debug line that names
// the bindings which admitted a WAG: configuration labels only, never the
// assertion's sub or claim values, and no line for a refused WAG.
//
//nolint:paralleltest // slog.SetDefault is process-wide, so this test cannot run in parallel.
func TestJWTBearerHandler_WAGLogsMatchedBindings(t *testing.T) {
	const otherResource = "https://other.example.com"
	issuer := testRedemptionIssuer(idJAGTestIssuer, nil, JWTBearerAssertionTypeWAG)
	issuer.JWTBearerGrant.SubjectBindings = []JWTBearerSubjectBinding{
		{Subject: wagTestSubject, AllowedResources: []string{idJAGTestResource}},
		{
			Claim: &JWTBearerClaimMatch{Name: "roles", Value: wagTestRole}, AllowedResources: []string{idJAGTestResource},
			Scopes: []string{"tickets:read"},
		},
		// Matches the WAG (web-team) but does not list the resource.
		{Claim: &JWTBearerClaimMatch{Name: "roles", Value: "web-team"}, AllowedResources: []string{otherResource}},
	}
	issuers, err := ResolveJWTBearerGrantPolicies([]TrustedIssuer{issuer})
	require.NoError(t, err)

	tests := []struct {
		name         string
		resource     string
		wantBindings []string // nil means no line
	}{
		{
			name:         "redeemed",
			resource:     idJAGTestResource,
			wantBindings: []string{"subject_bindings[0]", `subject_bindings[1] claim "roles"="databases-team"`},
		},
		{name: "refused", resource: "https://unbound.example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf syncBuffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
			t.Cleanup(func() { slog.SetDefault(prev) })

			f := newWAGFixture(t, validWAGClaims(wagTestSubject), issuers)
			_ = f.handler.HandleTokenEndpointRequest(context.Background(),
				newWAGRequest(t, oauthproto.JWTTypeWAG, tt.resource))

			var lines []map[string]any
			for _, raw := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
				var line map[string]any
				if raw == "" || json.Unmarshal([]byte(raw), &line) != nil || line["msg"] != "WAG redeemed" {
					continue
				}
				lines = append(lines, line)
			}
			if tt.wantBindings == nil {
				assert.Empty(t, lines)
				return
			}
			require.Len(t, lines, 1)
			line := lines[0]
			assert.Equal(t, idJAGTestIssuer, line["issuer"])
			assert.Equal(t, tt.resource, line["resource"])
			assert.Equal(t, jwtBearerClientID(idJAGTestIssuer, wagTestSubject), line["client_id"])
			var got []string
			for _, b := range line["bindings"].([]any) {
				got = append(got, b.(string))
			}
			assert.Equal(t, tt.wantBindings, got)
			assert.Equal(t, []any{"tickets:read"}, line["scopes"])
			assert.NotContains(t, buf.String(), wagTestSubject, "the assertion's sub is never logged")
			assert.NotContains(t, buf.String(), "web-team", "claim values from the assertion are never logged")
		})
	}
}

func TestJWTBearerHandler_WAGTenantClaim(t *testing.T) {
	t.Parallel()

	const notEnabled = "invalid_assertion: The WAG assertion issuer is not enabled for this grant."
	subjectOnly := func(t *testing.T) []TrustedIssuer {
		t.Helper()
		issuer := testRedemptionIssuer(idJAGTestIssuer, nil, JWTBearerAssertionTypeWAG)
		issuer.JWTBearerGrant.SubjectBindings = []JWTBearerSubjectBinding{
			{Subject: wagTestSubject, AllowedResources: []string{idJAGTestResource}},
		}
		resolved, err := ResolveJWTBearerGrantPolicies([]TrustedIssuer{issuer})
		require.NoError(t, err)
		return resolved
	}
	singleTenant := func(t *testing.T) []TrustedIssuer {
		t.Helper()
		issuers := wagTestIssuers(t, JWTBearerAssertionTypeWAG)
		issuers[0].JWTBearerGrant.TenantClaim = nil
		issuers[0].JWTBearerGrant.SingleTenantIssuer = true
		return issuers
	}
	setTenant := func(v any) func(*ValidatedClaims) {
		return func(c *ValidatedClaims) { c.Claims[wagTestTenantClaim] = v }
	}

	tests := []struct {
		name     string
		issuers  func(*testing.T) []TrustedIssuer
		mutate   func(*ValidatedClaims)
		wantOK   bool
		wantDesc string
	}{
		{name: "matching tenant redeems", wantOK: true},
		{name: "other tenant", mutate: setTenant("evil")},
		{name: "array containing the tenant", mutate: setTenant([]any{wagTestTenant})},
		{name: "wrong case", mutate: setTenant("ACME")},
		{name: "leading space", mutate: setTenant(" acme")},
		{name: "tenant claim missing", mutate: func(c *ValidatedClaims) { delete(c.Claims, wagTestTenantClaim) }},
		{name: "tenant claim is a number", mutate: setTenant(float64(7))},
		{
			name: "other tenant before the authorization_details claim",
			mutate: func(c *ValidatedClaims) {
				c.Claims[wagTestTenantClaim] = "evil"
				c.Claims[authorizationDetailsParam] = []any{}
			},
		},
		{
			name:   "other tenant before the missing jti",
			mutate: func(c *ValidatedClaims) { c.Claims[wagTestTenantClaim] = "evil"; c.JWTID = "" },
		},
		{name: "subject binding is gated", issuers: subjectOnly, mutate: setTenant("evil")},
		{name: "subject binding with matching tenant", issuers: subjectOnly, wantOK: true},
		{name: "single-tenant issuer needs no claim", issuers: singleTenant, mutate: func(c *ValidatedClaims) {
			delete(c.Claims, wagTestTenantClaim)
		}, wantOK: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			claims := validWAGClaims(wagTestSubject)
			if tt.mutate != nil {
				tt.mutate(claims)
			}
			build := tt.issuers
			if build == nil {
				build = func(t *testing.T) []TrustedIssuer {
					t.Helper()
					return wagTestIssuers(t, JWTBearerAssertionTypeWAG)
				}
			}
			f := newWAGFixture(t, claims, build(t))

			err := f.handler.HandleTokenEndpointRequest(context.Background(),
				newWAGRequest(t, oauthproto.JWTTypeWAG, idJAGTestResource))

			if tt.wantOK {
				require.NoError(t, err)
				assert.Equal(t, wagTestJTI, f.consumer.key)
				return
			}
			requireRefusal(t, err, "invalid_grant", notEnabled)
			assert.Empty(t, f.consumer.key, "a refused assertion must not be consumed")
		})
	}
}

// TestJWTBearerHandler_WAGTenantRefusalLog pins that the tenant refusal names
// the configured claim and never a value from the assertion.
//
//nolint:paralleltest // slog.SetDefault is process-wide, so this test cannot run in parallel.
func TestJWTBearerHandler_WAGTenantRefusalLog(t *testing.T) {
	var buf syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	claims := validWAGClaims(wagTestSubject)
	claims.Claims[wagTestTenantClaim] = "evil-tenant"
	f := newWAGFixture(t, claims, wagTestIssuers(t, JWTBearerAssertionTypeWAG))
	// Two refusals from the same issuer: the first is logged at Warn, later
	// ones at Debug, so a misbehaving platform cannot flood the log.
	for range 2 {
		_ = f.handler.HandleTokenEndpointRequest(context.Background(),
			newWAGRequest(t, oauthproto.JWTTypeWAG, idJAGTestResource))
	}

	var levels []any
	for _, raw := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var line map[string]any
		if raw == "" || json.Unmarshal([]byte(raw), &line) != nil || line["reason"] != reasonTenantMismatch {
			continue
		}
		levels = append(levels, line["level"])
		assert.Equal(t, "Assertion refused", line["msg"])
		assert.Equal(t, idJAGTestIssuer, line["issuer"])
		assert.Equal(t, wagTestTenantClaim, line["tenant_claim"])
	}
	assert.Equal(t, []any{"WARN", "DEBUG"}, levels)
	assert.NotContains(t, buf.String(), "evil-tenant", "claim values from the assertion are never logged")
	assert.NotContains(t, buf.String(), wagTestSubject, "the assertion's sub is never logged")
}

func TestWAGGrantedScopes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		requested       []string
		ceiling         []string
		asserted        []string
		assertedPresent bool
		want            []string
		wantScope       string
		wantEmptyGrant  bool
	}{
		{name: "no request grants the ceiling", ceiling: []string{"a", "b"}, want: []string{"a", "b"}},
		{name: "asserted narrows the ceiling", ceiling: []string{"a", "b"}, asserted: []string{"a", "c"}, assertedPresent: true, want: []string{"a"}},
		{name: "present empty asserted leaves no scope", ceiling: []string{"a", "b"}, assertedPresent: true, wantEmptyGrant: true},
		{
			name: "asserted only outside the ceiling leaves no scope", ceiling: []string{"a", "b"},
			asserted: []string{"c"}, assertedPresent: true, wantEmptyGrant: true,
		},
		{name: "requested inside the ceiling", requested: []string{"a"}, ceiling: []string{"a", "b"}, want: []string{"a"}},
		{name: "duplicate requested is granted once", requested: []string{"a", "a"}, ceiling: []string{"a", "b"}, want: []string{"a"}},
		{name: "requested outside the ceiling", requested: []string{"c"}, ceiling: []string{"a", "b"}, wantScope: "c"},
		{
			name: "requested outside the asserted scopes", requested: []string{"b"}, ceiling: []string{"a", "b"},
			asserted: []string{"a"}, assertedPresent: true, wantScope: "b",
		},
		{name: "empty ceiling and no request", want: []string{}},
		{name: "empty ceiling with a request", requested: []string{"a"}, wantScope: "a"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := wagGrantedScopes(tt.requested, tt.ceiling, tt.asserted, tt.assertedPresent)

			if tt.wantEmptyGrant {
				require.ErrorIs(t, err, oauth2.ErrInvalidScope)
				var rfc *oauth2.RFC6749Error
				require.ErrorAs(t, err, &rfc)
				assert.Contains(t, rfc.HintField, "leaves no scope")
				return
			}
			if tt.wantScope != "" {
				require.ErrorIs(t, err, oauth2.ErrInvalidScope)
				var rfc *oauth2.RFC6749Error
				require.ErrorAs(t, err, &rfc)
				assert.Contains(t, rfc.HintField, "'"+tt.wantScope+"'")
				return
			}
			require.NoError(t, err)
			assert.ElementsMatch(t, tt.want, got)
			assert.Len(t, got, len(tt.want))
		})
	}
}

func TestAssertedScopes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		claims      map[string]any
		want        []string
		wantPresent bool
		wantErr     bool
	}{
		{name: "absent", claims: map[string]any{}},
		{name: "space-separated string", claims: map[string]any{"scope": "a b"}, want: []string{"a", "b"}, wantPresent: true},
		{name: "empty string is present and empty", claims: map[string]any{"scope": ""}, wantPresent: true},
		{name: "array", claims: map[string]any{"scope": []any{"a"}}, wantErr: true},
		{name: "number", claims: map[string]any{"scope": 5.0}, wantErr: true},
		{name: "null", claims: map[string]any{"scope": nil}, wantErr: true},
		{name: "object", claims: map[string]any{"scope": map[string]any{}}, wantErr: true},
		{name: "scp alone is ignored", claims: map[string]any{"scp": []any{"a"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, present, err := assertedScopes(&ValidatedClaims{Claims: tt.claims, Scopes: "from-scp"})

			if tt.wantErr {
				requireRefusal(t, err, "invalid_grant", "invalid_assertion: The WAG assertion scope claim must be a string.")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantPresent, present)
			assert.ElementsMatch(t, tt.want, got)
		})
	}
}
