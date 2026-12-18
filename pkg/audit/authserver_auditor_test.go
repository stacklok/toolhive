// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive-core/audit/audittest"
	"github.com/stacklok/toolhive/pkg/authserver/authaudit"
)

const (
	authServerTestIssuer = "https://auth.example.com"
	authServerTestUser   = "user-123"
	authServerTestClient = "client-abc"
)

// newAuthServerTestAuditor returns an auth server auditor for cfg writing to
// the returned buffer, closed when the test ends.
func newAuthServerTestAuditor(t *testing.T, cfg *Config) (*AuthServerAuditor, *syncBuffer) {
	t.Helper()
	logger, buf := newHandlerLogger()
	auditor, err := NewAuthServerAuditor(cfg, WithLogger(logger))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, auditor.Close()) })
	return auditor, buf
}

// authServerTestRequest returns a token request from 192.0.2.10 whose context
// carries a request id.
func authServerTestRequest() *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
	req.RemoteAddr = "192.0.2.10:4711"
	return req.WithContext(coreaudit.ContextWithRequestID(req.Context(), "req-1"))
}

func authServerTestUserActor() coreaudit.Actor {
	return coreaudit.NewUserActor(authServerTestUser, authServerTestIssuer,
		coreaudit.WithActorClientID(authServerTestClient))
}

// tokenIssued records the success event the token endpoint writes for an
// issued access token.
func tokenIssued(
	a *AuthServerAuditor, r *http.Request, eventType string, actor coreaudit.Actor, jti string, details map[string]string,
) {
	a.Record(r.Context(), r, authaudit.Event{
		Type: eventType, Outcome: OutcomeSuccess, Actor: actor,
		Target: coreaudit.Target{Type: authaudit.TargetTypeAccessToken, ID: jti, Extra: details},
	})
}

// tokenRefused records the refusal the token endpoint writes.
func tokenRefused(a *AuthServerAuditor, r *http.Request, eventType string, actor coreaudit.Actor, reason string) {
	a.Record(r.Context(), r, authaudit.Event{
		Type: eventType, Outcome: OutcomeDenied, Actor: actor,
		Target: coreaudit.Target{Type: authaudit.TargetTypeTokenEndpoint}, Reason: reason,
	})
}

// tokenFailed records the server_error the token endpoint writes.
func tokenFailed(a *AuthServerAuditor, r *http.Request, eventType string, actor coreaudit.Actor) {
	a.Record(r.Context(), r, authaudit.Event{
		Type: eventType, Outcome: OutcomeError, Actor: actor,
		Target: coreaudit.Target{Type: authaudit.TargetTypeTokenEndpoint}, Reason: "server_error",
	})
}

func TestNewAuthServerAuditor(t *testing.T) {
	t.Parallel()

	logger, _ := newHandlerLogger()
	logFile := filepath.Join(t.TempDir(), "audit.log")
	tests := []struct {
		name    string
		config  *Config
		opts    []Option
		wantErr string
	}{
		{name: "nil config uses the default", config: nil, opts: []Option{WithLogger(logger)}},
		{name: "log file without a logger", config: &Config{LogFile: logFile}},
		{
			name:    "logger and log file",
			config:  &Config{LogFile: logFile},
			opts:    []Option{WithLogger(logger)},
			wantErr: "set only one",
		},
		{
			name:    "config that fails Validate",
			config:  &Config{EventTypes: []string{"auth_server.unknown"}},
			opts:    []Option{WithLogger(logger)},
			wantErr: "invalid audit config: unknown event type: auth_server.unknown",
		},
		{
			name:    "negative max data size",
			config:  &Config{MaxDataSize: -1},
			opts:    []Option{WithLogger(logger)},
			wantErr: "invalid audit config",
		},
		{
			name:    "actor resolver",
			config:  &Config{},
			opts:    []Option{WithLogger(logger), WithActorResolver(coreaudit.ContextActorResolver)},
			wantErr: "WithActorResolver does not apply",
		},
		{
			name:   "subject enricher",
			config: &Config{},
			opts: []Option{WithLogger(logger), WithSubjectEnricher(
				func(context.Context) map[string]string { return nil })},
			wantErr: "WithSubjectEnricher does not apply",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			auditor, err := NewAuthServerAuditor(tt.config, tt.opts...)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.Nil(t, auditor)
				return
			}
			require.NoError(t, err)
			require.NoError(t, auditor.Close())
			require.NoError(t, auditor.Close(), "Close is idempotent")
		})
	}

	t.Run("the caller's config is not modified", func(t *testing.T) {
		t.Parallel()
		cfg := &Config{}
		auditor, err := NewAuthServerAuditor(cfg, WithLogger(logger))
		require.NoError(t, err)
		t.Cleanup(func() { _ = auditor.Close() })
		assert.Zero(t, cfg.MaxDataSize, "Validate runs on a copy")
	})
}

func TestAuthServerAuditor_NilWritesNothing(t *testing.T) {
	t.Parallel()

	var auditor *AuthServerAuditor
	req := authServerTestRequest()
	assert.NotPanics(t, func() {
		tokenIssued(auditor, req, EventTypeAuthServerTokenIssue, authServerTestUserActor(), "jti", nil)
		tokenRefused(auditor, req, EventTypeAuthServerTokenIssue, coreaudit.NewAnonymousActor(), "invalid_grant")
		tokenFailed(auditor, req, EventTypeAuthServerTokenIssue, authServerTestUserActor())
		auditor.Record(req.Context(), nil, authaudit.Event{Type: EventTypeAuthServerUserCreate})
	})
	assert.NoError(t, auditor.Close())
}

func TestAuthServerAuditor_Events(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		log          func(*AuthServerAuditor, *http.Request)
		wantOutcome  string
		wantReason   any
		wantSubjects map[string]any
		wantTarget   map[string]any
		wantSource   map[string]any
		// wantOpen is whether the event carries the open endpoint mark.
		wantOpen bool
		// wantSuppressed is the suppressed_repeats count, absent when zero.
		wantSuppressed int
	}{
		{
			name: "issued",
			log: func(a *AuthServerAuditor, r *http.Request) {
				tokenIssued(a, r, EventTypeAuthServerTokenIssue, authServerTestUserActor(), "jti-1",
					map[string]string{"grant_type": "authorization_code", "scope": "openid"})
			},
			wantOutcome: OutcomeSuccess,
			wantSubjects: map[string]any{
				coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindUser),
				SubjectKeyUserID:                  authServerTestUser,
				coreaudit.SubjectKeyIssuer:        authServerTestIssuer,
				coreaudit.SubjectKeyClientID:      authServerTestClient,
			},
			wantTarget: map[string]any{
				"type": "access_token", "id": "jti-1", "grant_type": "authorization_code", "scope": "openid",
			},
			wantSource: map[string]any{"type": SourceTypeNetwork, "value": "192.0.2.10"},
		},
		{
			name: "refused anonymously",
			log: func(a *AuthServerAuditor, r *http.Request) {
				tokenRefused(a, r, EventTypeAuthServerTokenIssue,
					coreaudit.NewAnonymousActor(coreaudit.WithActorClientID("claimed")), "invalid_grant")
			},
			wantOutcome: OutcomeDenied,
			wantReason:  "invalid_grant",
			wantSubjects: map[string]any{
				coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous),
				coreaudit.SubjectKeyClientID:      "claimed",
			},
			wantTarget: map[string]any{"type": "token_endpoint", "id": ""},
			// A refusal never records the client's address.
			wantSource: map[string]any{"type": SourceTypeLocal},
		},
		{
			name: "failed for a user",
			log: func(a *AuthServerAuditor, r *http.Request) {
				tokenFailed(a, r, EventTypeAuthServerTokenRefresh, authServerTestUserActor())
			},
			wantOutcome: OutcomeError,
			wantReason:  "server_error",
			wantSubjects: map[string]any{
				coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindUser),
				SubjectKeyUserID:                  authServerTestUser,
				coreaudit.SubjectKeyIssuer:        authServerTestIssuer,
				coreaudit.SubjectKeyClientID:      authServerTestClient,
			},
			wantTarget: map[string]any{"type": "token_endpoint", "id": ""},
			wantSource: map[string]any{"type": SourceTypeNetwork, "value": "192.0.2.10"},
		},
		{
			// Every anonymous event goes through the limiter, so an error
			// without a known user records no client address either.
			name: "failed anonymously",
			log: func(a *AuthServerAuditor, r *http.Request) {
				tokenFailed(a, r, EventTypeAuthServerTokenRefresh,
					coreaudit.NewAnonymousActor(coreaudit.WithActorClientID("claimed")))
			},
			wantOutcome: OutcomeError,
			wantReason:  "server_error",
			wantSubjects: map[string]any{
				coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous),
				coreaudit.SubjectKeyClientID:      "claimed",
			},
			wantTarget: map[string]any{"type": "token_endpoint", "id": ""},
			wantSource: map[string]any{"type": SourceTypeLocal},
		},
		{
			name: "an invalid reason is left out",
			log: func(a *AuthServerAuditor, r *http.Request) {
				tokenRefused(a, r, EventTypeAuthServerTokenIssue, authServerTestUserActor(), "Not A Token")
			},
			wantOutcome: OutcomeDenied,
			wantSubjects: map[string]any{
				coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindUser),
				SubjectKeyUserID:                  authServerTestUser,
				coreaudit.SubjectKeyIssuer:        authServerTestIssuer,
				coreaudit.SubjectKeyClientID:      authServerTestClient,
			},
			wantTarget: map[string]any{"type": "token_endpoint", "id": ""},
			wantSource: map[string]any{"type": SourceTypeLocal},
		},
		{
			name: "recorded failure for a user",
			log: func(a *AuthServerAuditor, r *http.Request) {
				a.Record(r.Context(), r, authaudit.Event{
					Type: EventTypeAuthServerUpstreamLoginComplete, Outcome: OutcomeFailure,
					Actor:  authServerTestUserActor(),
					Target: coreaudit.Target{Type: "upstream_login", Extra: map[string]string{"leg": "connect"}},
					Reason: "upstream_error",
				})
			},
			wantOutcome: OutcomeFailure,
			wantReason:  "upstream_error",
			wantSubjects: map[string]any{
				coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindUser),
				SubjectKeyUserID:                  authServerTestUser,
				coreaudit.SubjectKeyIssuer:        authServerTestIssuer,
				coreaudit.SubjectKeyClientID:      authServerTestClient,
			},
			wantTarget: map[string]any{"type": "upstream_login", "id": "", "leg": "connect"},
			wantSource: map[string]any{"type": SourceTypeNetwork, "value": "192.0.2.10"},
		},
		{
			// An upstream refresh can outlive its request, so it is recorded
			// without one and gets the builder's local source.
			name: "recorded without a request",
			log: func(a *AuthServerAuditor, r *http.Request) {
				a.Record(r.Context(), nil, authaudit.Event{
					Type: EventTypeAuthServerUpstreamTokenRefresh, Outcome: OutcomeSuccess,
					Actor:  authServerTestUserActor(),
					Target: coreaudit.Target{Type: "upstream_session", ID: "tsid-1"},
				})
			},
			wantOutcome: OutcomeSuccess,
			wantSubjects: map[string]any{
				coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindUser),
				SubjectKeyUserID:                  authServerTestUser,
				coreaudit.SubjectKeyIssuer:        authServerTestIssuer,
				coreaudit.SubjectKeyClientID:      authServerTestClient,
			},
			wantTarget: map[string]any{"type": "upstream_session", "id": "tsid-1"},
			wantSource: map[string]any{"type": SourceTypeLocal},
		},
		{
			// A bounded repeat carries the count of the identical events the
			// server did not write.
			name: "failure with suppressed repeats",
			log: func(a *AuthServerAuditor, r *http.Request) {
				a.Record(r.Context(), nil, authaudit.Event{
					Type: EventTypeAuthServerUpstreamTokenRefresh, Outcome: OutcomeFailure,
					Actor:             authServerTestUserActor(),
					Target:            coreaudit.Target{Type: "upstream_session", ID: "tsid-1"},
					Reason:            "upstream_unavailable",
					SuppressedRepeats: 41,
				})
			},
			wantOutcome: OutcomeFailure,
			wantReason:  "upstream_unavailable",
			wantSubjects: map[string]any{
				coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindUser),
				SubjectKeyUserID:                  authServerTestUser,
				coreaudit.SubjectKeyIssuer:        authServerTestIssuer,
				coreaudit.SubjectKeyClientID:      authServerTestClient,
			},
			wantTarget:     map[string]any{"type": "upstream_session", "id": "tsid-1"},
			wantSource:     map[string]any{"type": SourceTypeLocal},
			wantSuppressed: 41,
		},
		{
			// An open endpoint's success is not a refusal: the limiter writes
			// it straight through, with the connection's address.
			name: "anonymous success on an open endpoint",
			log: func(a *AuthServerAuditor, r *http.Request) {
				a.Record(r.Context(), r, authaudit.Event{
					Type: EventTypeAuthServerClientRegister, Outcome: OutcomeSuccess,
					Actor:        coreaudit.NewAnonymousActor(),
					Target:       coreaudit.Target{Type: "client", ID: "client-1"},
					OpenEndpoint: true,
				})
			},
			wantOutcome:  OutcomeSuccess,
			wantSubjects: map[string]any{coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous)},
			wantTarget:   map[string]any{"type": "client", "id": "client-1"},
			wantSource:   map[string]any{"type": SourceTypeNetwork, "value": "192.0.2.10"},
			wantOpen:     true,
		},
		{
			// The mark only lets an anonymous actor record a success; a
			// known actor's event on an open endpoint is written without it.
			name: "service account success on an open endpoint",
			log: func(a *AuthServerAuditor, r *http.Request) {
				a.Record(r.Context(), r, authaudit.Event{
					Type: EventTypeAuthServerDeviceAuthorizationRequest, Outcome: OutcomeSuccess,
					Actor:        coreaudit.NewServiceAccountActor("confidential-client"),
					Target:       coreaudit.Target{Type: "device_request", ID: "digest-1"},
					OpenEndpoint: true,
				})
			},
			wantOutcome: OutcomeSuccess,
			wantSubjects: map[string]any{
				coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindServiceAccount),
				SubjectKeyUserID:                  "confidential-client",
			},
			wantTarget: map[string]any{"type": "device_request", "id": "digest-1"},
			wantSource: map[string]any{"type": SourceTypeNetwork, "value": "192.0.2.10"},
		},
		{
			// A refusal on an open endpoint is an ordinary anonymous refusal:
			// the mark is not written even when the caller set it.
			name: "anonymous refusal on an open endpoint",
			log: func(a *AuthServerAuditor, r *http.Request) {
				a.Record(r.Context(), r, authaudit.Event{
					Type: EventTypeAuthServerClientRegister, Outcome: OutcomeDenied,
					Actor:        coreaudit.NewAnonymousActor(),
					Target:       coreaudit.Target{Type: "client"},
					Reason:       "rate_limited",
					OpenEndpoint: true,
				})
			},
			wantOutcome:  OutcomeDenied,
			wantReason:   "rate_limited",
			wantSubjects: map[string]any{coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous)},
			wantTarget:   map[string]any{"type": "client", "id": ""},
			wantSource:   map[string]any{"type": SourceTypeLocal},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			auditor, buf := newAuthServerTestAuditor(t, &Config{})
			tt.log(auditor, authServerTestRequest())

			event := requireOneEvent(t, decodeLines(t, buf.String()))
			assert.Equal(t, tt.wantOutcome, event["outcome"])
			assert.Equal(t, ComponentAuthServer, event["component"])
			assert.Equal(t, tt.wantSubjects, event["subjects"])
			assert.Equal(t, tt.wantTarget, event["target"])
			source := eventMap(t, event, "source")
			for key, want := range tt.wantSource {
				assert.Equal(t, want, source[key], "source.%s", key)
			}
			if tt.wantSource["type"] == SourceTypeLocal {
				assert.NotEqual(t, "192.0.2.10", source["value"], "a local source never records RemoteAddr")
			}
			extra := eventExtra(t, event)
			assert.Equal(t, "req-1", extra[MetadataExtraKeyRequestID])
			assert.Equal(t, tt.wantReason, extra[coreaudit.MetadataExtraKeyReason])
			if tt.wantSuppressed > 0 {
				assert.EqualValues(t, tt.wantSuppressed, extra[MetadataExtraKeySuppressedRepeats])
			} else {
				assert.NotContains(t, extra, MetadataExtraKeySuppressedRepeats)
			}
			if tt.wantOpen {
				assert.Equal(t, true, extra[coreaudit.MetadataExtraKeyOpenEndpoint])
			} else {
				assert.NotContains(t, extra, coreaudit.MetadataExtraKeyOpenEndpoint)
			}
			audittest.NewChecker().AssertConforms(t, []byte(buf.String()))
		})
	}
}

func TestAuthServerAuditor_Filtering(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		config *Config
		want   []string
	}{
		{
			name:   "no filter",
			config: &Config{},
			want:   []string{EventTypeAuthServerTokenIssue, EventTypeAuthServerTokenRefresh},
		},
		{
			name:   "excluded type",
			config: &Config{ExcludeEventTypes: []string{EventTypeAuthServerTokenIssue}},
			want:   []string{EventTypeAuthServerTokenRefresh},
		},
		{
			name:   "type absent from a non-empty EventTypes",
			config: &Config{EventTypes: []string{EventTypeAuthServerTokenRefresh, EventTypeMCPToolCall}},
			want:   []string{EventTypeAuthServerTokenRefresh},
		},
		{
			name: "exclusion wins over inclusion",
			config: &Config{
				EventTypes:        []string{EventTypeAuthServerTokenIssue},
				ExcludeEventTypes: []string{EventTypeAuthServerTokenIssue},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			auditor, buf := newAuthServerTestAuditor(t, tt.config)
			for _, eventType := range []string{EventTypeAuthServerTokenIssue, EventTypeAuthServerTokenRefresh} {
				req := authServerTestRequest()
				tokenIssued(auditor, req, eventType, authServerTestUserActor(), "jti", nil)
				tokenRefused(auditor, req, eventType, coreaudit.NewAnonymousActor(), "invalid_grant")
				tokenFailed(auditor, req, eventType, authServerTestUserActor())
			}

			var got []string
			for _, event := range decodeLines(t, buf.String()) {
				eventType, _ := event["type"].(string)
				got = append(got, eventType)
			}
			var want []string
			for _, eventType := range tt.want {
				want = append(want, eventType, eventType, eventType)
			}
			assert.Equal(t, want, got)
		})
	}
}

// authServerRecordedEventTypes are the auth server event types beyond token
// issue and refresh, listed by hand so that dropping one from
// authServerEventTypes fails a test.
var authServerRecordedEventTypes = []string{
	EventTypeAuthServerTokenExchange,
	EventTypeAuthServerUserCreate,
	EventTypeAuthServerUpstreamLoginComplete,
	EventTypeAuthServerAuthCodeIssue,
	EventTypeAuthServerAuthorizationRequest,
	EventTypeAuthServerConsentDecide,
	EventTypeAuthServerClientRegister,
	EventTypeAuthServerDeviceAuthorizationRequest,
	EventTypeAuthServerDeviceAuthorizationApprove,
	EventTypeAuthServerUpstreamTokenRefresh,
	EventTypeAuthServerGrantRevoke,
}

func TestAuthServerEventTypes_PassValidate(t *testing.T) {
	t.Parallel()

	assert.ElementsMatch(t,
		append([]string{EventTypeAuthServerTokenIssue, EventTypeAuthServerTokenRefresh}, authServerRecordedEventTypes...),
		authServerEventTypes,
		"authServerEventTypes holds exactly the auth server's event types")

	for _, eventType := range authServerRecordedEventTypes {
		t.Run(eventType, func(t *testing.T) {
			t.Parallel()
			for _, cfg := range []Config{
				{EventTypes: []string{eventType}},
				{ExcludeEventTypes: []string{eventType}},
			} {
				assert.NoError(t, cfg.Validate(),
					"EventTypes %v, ExcludeEventTypes %v", cfg.EventTypes, cfg.ExcludeEventTypes)
			}
		})
	}
}

func TestAuthServerAuditor_RecordFiltering(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		config *Config
		want   []string
	}{
		{
			name:   "type absent from a non-empty EventTypes",
			config: &Config{EventTypes: []string{EventTypeAuthServerGrantRevoke}},
			want:   []string{EventTypeAuthServerGrantRevoke},
		},
		{
			name:   "excluded type",
			config: &Config{ExcludeEventTypes: []string{EventTypeAuthServerGrantRevoke}},
			want:   []string{EventTypeAuthServerUserCreate},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			auditor, buf := newAuthServerTestAuditor(t, tt.config)
			req := authServerTestRequest()
			for _, eventType := range []string{EventTypeAuthServerUserCreate, EventTypeAuthServerGrantRevoke} {
				auditor.Record(req.Context(), req, authaudit.Event{
					Type: eventType, Outcome: OutcomeSuccess,
					Actor:  authServerTestUserActor(),
					Target: coreaudit.Target{Type: "user", ID: authServerTestUser},
				})
			}

			var got []string
			for _, event := range decodeLines(t, buf.String()) {
				eventType, _ := event["type"].(string)
				got = append(got, eventType)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestAuthServerAuditor_DelegationDepth pins that Record applies the config's
// MaxDelegationDepth to an event's delegation chain, as the MCP auditors do,
// without changing the caller's chain.
func TestAuthServerAuditor_DelegationDepth(t *testing.T) {
	t.Parallel()

	one := 1
	auditor, buf := newAuthServerTestAuditor(t, &Config{MaxDelegationDepth: &one})
	chain := &coreaudit.DelegationChain{
		Chain: []coreaudit.DelegatedActor{{Subject: "agent-1"}, {Subject: "agent-2"}},
	}
	req := authServerTestRequest()
	auditor.Record(req.Context(), req, authaudit.Event{
		Type: EventTypeAuthServerTokenExchange, Outcome: OutcomeSuccess,
		Actor:      authServerTestUserActor(),
		Target:     coreaudit.Target{Type: authaudit.TargetTypeAccessToken, ID: "jti-1"},
		Delegation: chain,
	})

	event := requireOneEvent(t, decodeLines(t, buf.String()))
	delegation := eventMap(t, event, "delegation")
	hops, ok := delegation["chain"].([]any)
	require.True(t, ok, "delegation.chain must be a list")
	require.Len(t, hops, 1, "the chain must be capped at MaxDelegationDepth")
	assert.Equal(t, "agent-1", hops[0].(map[string]any)["sub"])
	assert.Equal(t, true, delegation["truncated"])
	assert.EqualValues(t, 1, delegation["omitted"])

	require.Len(t, chain.Chain, 2, "the caller's chain must not be changed")
	assert.False(t, chain.Truncated)
	assert.Zero(t, chain.Omitted)
	audittest.NewChecker().AssertConforms(t, []byte(buf.String()))
}

func TestAuthServerAuditor_Component(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name      string
		component string
		want      string
	}{
		{name: "default", want: ComponentAuthServer},
		{name: "configured", component: "custom-component", want: "custom-component"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			logger, buf := newHandlerLogger()
			auditor, err := NewAuthServerAuditor(&Config{Component: tt.component}, WithLogger(logger))
			require.NoError(t, err)
			closeAuditor := sync.OnceValue(auditor.Close)
			t.Cleanup(func() { _ = closeAuditor() })

			req := authServerTestRequest()
			tokenIssued(auditor, req, EventTypeAuthServerTokenIssue, authServerTestUserActor(), "jti", nil)
			// The second identical refusal in the window is suppressed and
			// counted in the summary the auditor's own limiter writes when
			// the auditor closes.
			for range 2 {
				tokenRefused(auditor, req, EventTypeAuthServerTokenRefresh, authServerTestUserActor(), "invalid_target")
			}
			require.NoError(t, closeAuditor())

			events := decodeLines(t, buf.String())
			require.Len(t, events, 3, "the issue event, the first refusal and the summary")
			for _, event := range events {
				assert.Equal(t, tt.want, event["component"])
			}
			assert.InDelta(t, 1, eventExtra(t, events[2])[coreaudit.MetadataExtraKeySuppressed], 0)
		})
	}
}

func TestAuthServerAuditor_CallerLimiter(t *testing.T) {
	t.Parallel()

	logger, buf := newHandlerLogger()
	limiter := coreaudit.NewRefusalLimiter(logger, "caller-limiter")
	closeLimiter := sync.OnceValue(limiter.Close)
	t.Cleanup(func() { _ = closeLimiter() })
	auditor, err := NewAuthServerAuditor(&Config{}, WithLogger(logger), WithRefusalLimiter(limiter))
	require.NoError(t, err)

	req := authServerTestRequest()
	for range 2 {
		tokenRefused(auditor, req, EventTypeAuthServerTokenIssue, authServerTestUserActor(), "invalid_grant")
	}
	require.NoError(t, auditor.Close())
	require.Len(t, decodeLines(t, buf.String()), 1, "closing the auditor leaves the caller's limiter open")

	require.NoError(t, closeLimiter())
	events := decodeLines(t, buf.String())
	require.Len(t, events, 2, "the caller's limiter writes the summary when the caller closes it")
	assert.Equal(t, "caller-limiter", events[1]["component"])
}

func TestAuthServerAuditor_AnonymousEventsAreBounded(t *testing.T) {
	t.Parallel()

	auditor, buf := newAuthServerTestAuditor(t, &Config{})
	req := authServerTestRequest()
	const flood = 3 * coreaudit.AnonymousRefusalBudget
	for range flood {
		tokenRefused(auditor, req, EventTypeAuthServerTokenIssue, coreaudit.NewAnonymousActor(), "invalid_client")
		tokenFailed(auditor, req, EventTypeAuthServerTokenIssue, coreaudit.NewAnonymousActor())
	}
	// The budget counts lines, the overflow summary the limiter writes when
	// the window closes included.
	assert.Len(t, decodeLines(t, buf.String()), coreaudit.AnonymousRefusalBudget-1,
		"anonymous refusals and errors share the limiter's anonymous budget")
}

// TestAuthServerAuditor_OpenEndpointSuccessIsNotBounded pins that an
// anonymous success on an open endpoint does not spend the anonymous budget:
// past a flood of refusals that exhausts it, every success is still written.
func TestAuthServerAuditor_OpenEndpointSuccessIsNotBounded(t *testing.T) {
	t.Parallel()

	auditor, buf := newAuthServerTestAuditor(t, &Config{})
	req := authServerTestRequest()
	for range 2 * coreaudit.AnonymousRefusalBudget {
		tokenRefused(auditor, req, EventTypeAuthServerTokenIssue, coreaudit.NewAnonymousActor(), "invalid_client")
	}
	const successes = 10
	for range successes {
		auditor.Record(req.Context(), req, authaudit.Event{
			Type: EventTypeAuthServerClientRegister, Outcome: OutcomeSuccess,
			Actor: coreaudit.NewAnonymousActor(), Target: coreaudit.Target{Type: "client", ID: "client-1"},
			OpenEndpoint: true,
		})
	}
	var written int
	for _, event := range decodeLines(t, buf.String()) {
		if event["type"] == EventTypeAuthServerClientRegister {
			written++
		}
	}
	assert.Equal(t, successes, written, "open-endpoint successes are written past the exhausted budget")
}
