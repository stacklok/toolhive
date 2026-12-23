// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive-core/audit/audittest"
	"github.com/stacklok/toolhive/pkg/audit"
)

// TestConnectCallback_Audit drives the audit call sites of the connect entry
// point's two legs: the identity leg (connectCallback) and the provider leg
// (connectProviderLeg), each on success, a failed code exchange and an upstream
// error. A connect record names no client, so no event names one.
func TestConnectCallback_Audit(t *testing.T) {
	t.Parallel()

	anonymous := map[string]any{coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous)}
	tests := []struct {
		name string
		// providerLeg sends the callback of the provider leg, whose record
		// carries the user the identity leg resolved; otherwise the callback
		// of the identity leg.
		providerLeg bool
		// setup configures the upstream that answers the callback.
		setup func(idp *mockIDPProvider)
		// query is the callback query before state.
		query    string
		wantCode int
		// wantUser means the actor is the linked user; otherwise it is
		// anonymous.
		wantUser    bool
		wantOutcome string
		wantReason  any
		wantTarget  map[string]any
	}{
		{
			name:        "identity leg signs the linked user in",
			query:       "code=idp-code",
			wantCode:    http.StatusSeeOther,
			wantUser:    true,
			wantOutcome: audit.OutcomeSuccess,
			wantTarget:  map[string]any{"type": "upstream_login", "id": "", "upstream_provider": "provider-1", "leg": "sign_in"},
		},
		{
			name:        "identity leg code exchange fails",
			setup:       func(idp *mockIDPProvider) { idp.exchangeErr = errors.New("upstream token endpoint down") },
			query:       "code=idp-code",
			wantCode:    http.StatusOK,
			wantOutcome: audit.OutcomeDenied,
			wantReason:  "exchange_failed",
			wantTarget:  map[string]any{"type": "upstream_login", "id": "", "upstream_provider": "provider-1"},
		},
		{
			name:        "identity leg upstream error",
			query:       "error=access_denied",
			wantCode:    http.StatusOK,
			wantOutcome: audit.OutcomeDenied,
			wantReason:  "upstream_error",
			wantTarget:  map[string]any{"type": "upstream_login", "id": "", "upstream_provider": "provider-1"},
		},
		{
			name:        "provider leg connects the upstream",
			providerLeg: true,
			setup:       func(idp *mockIDPProvider) { setProviderTokens(idp, "connect-refresh") },
			query:       "code=provider-code",
			wantCode:    http.StatusOK,
			wantUser:    true,
			wantOutcome: audit.OutcomeSuccess,
			wantTarget:  map[string]any{"type": "upstream_login", "id": "", "upstream_provider": "provider-2", "leg": "connect"},
		},
		{
			name:        "provider leg code exchange fails",
			providerLeg: true,
			setup:       func(idp *mockIDPProvider) { idp.exchangeErr = errors.New("upstream token endpoint down") },
			query:       "code=provider-code",
			wantCode:    http.StatusOK,
			wantUser:    true,
			wantOutcome: audit.OutcomeFailure,
			wantReason:  "exchange_failed",
			wantTarget:  map[string]any{"type": "upstream_login", "id": "", "upstream_provider": "provider-2", "leg": "connect"},
		},
		{
			name:        "provider leg upstream error",
			providerLeg: true,
			query:       "error=access_denied",
			wantCode:    http.StatusOK,
			wantUser:    true,
			wantOutcome: audit.OutcomeFailure,
			wantReason:  "upstream_error",
			wantTarget:  map[string]any{"type": "upstream_login", "id": "", "upstream_provider": "provider-2", "leg": "connect"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var (
				h      *Handler
				answer *mockIDPProvider
				send   func() *httptest.ResponseRecorder
			)
			if tt.providerLeg {
				handler, state, idp2 := newProviderLegHandler(t)
				cookie := seedProviderLegPending(t, state)
				h, answer = handler, idp2
				send = func() *httptest.ResponseRecorder {
					return serveProviderLeg(h, cookie, tt.query+"&state=leg-state")
				}
			} else {
				handler, state, idp1 := newConnectTestHandler(t, true)
				seedLinkedUser(state)
				cookie := seedConnectPending(t, state)
				h, answer = handler, idp1
				send = func() *httptest.ResponseRecorder {
					rec := httptest.NewRecorder()
					h.CallbackHandler(rec, newCallbackRequest(tt.query+"&state=connect-state", cookie))
					return rec
				}
			}
			if tt.setup != nil {
				tt.setup(answer)
			}
			log := withTestAuditor(t, h, &audit.Config{})

			rec := send()
			require.Equal(t, tt.wantCode, rec.Code, rec.Body.String())

			events := log.events(t)
			require.Len(t, events, 1, log.String())
			event := events[0]
			assert.Equal(t, audit.EventTypeAuthServerUpstreamLoginComplete, event["type"])
			assert.Equal(t, tt.wantOutcome, event["outcome"])
			assert.Equal(t, tt.wantReason, eventExtra(t, event)[coreaudit.MetadataExtraKeyReason])
			wantSubjects := anonymous
			if tt.wantUser {
				wantSubjects = map[string]any{
					coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindUser),
					coreaudit.SubjectKeyUserID:        "linked-user",
					coreaudit.SubjectKeyIssuer:        h.config.GetAccessTokenIssuer(),
				}
			}
			assert.Equal(t, wantSubjects, eventObject(t, event, "subjects"), "a connect names no client")
			assert.Equal(t, tt.wantTarget, eventObject(t, event, "target"))
			audittest.NewChecker().AssertConforms(t, []byte(log.String()))
		})
	}
}

// TestConnectHandler_Audit checks the connect start's authorization request
// events, by the anonymous actor naming no client: a success with the connect
// flag and the provider it connects, a rate_limited refusal, an error when
// the upstream start fails (both naming no authorization, since nothing was
// stored), and no event for a provider that cannot be connected.
func TestConnectHandler_Audit(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name  string
		query string
		// prepare changes the handler and its upstream before the request.
		prepare     func(h *Handler, idp *mockIDPProvider)
		wantCode    int
		wantEvent   bool
		wantOutcome string
		wantReason  any
		// wantStored is whether the event names the stored authorization.
		wantStored bool
	}{
		{name: "connectable provider", query: "provider=provider-2", wantCode: http.StatusSeeOther,
			wantEvent: true, wantOutcome: audit.OutcomeSuccess, wantStored: true},
		{name: "unknown provider", query: "provider=nope", wantCode: http.StatusOK},
		{
			name:  "rate limited",
			query: "provider=provider-2",
			prepare: func(h *Handler, _ *mockIDPProvider) {
				h.connectLimiter = rate.NewLimiter(0, 0)
			},
			wantCode: http.StatusTooManyRequests, wantEvent: true,
			wantOutcome: audit.OutcomeDenied, wantReason: "rate_limited",
		},
		{
			name:  "upstream start fails",
			query: "provider=provider-2",
			prepare: func(_ *Handler, idp *mockIDPProvider) {
				idp.authURLErr = errors.New("upstream unavailable")
			},
			wantCode: http.StatusInternalServerError, wantEvent: true,
			wantOutcome: audit.OutcomeError, wantReason: "server_error",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h, state, idp := newConnectTestHandler(t, true)
			if tt.prepare != nil {
				tt.prepare(h, idp)
			}
			log := withTestAuditor(t, h, &audit.Config{})

			rec := httptest.NewRecorder()
			h.Routes().ServeHTTP(rec, newCallbackRequestAt(ConnectPath, tt.query))
			require.Equal(t, tt.wantCode, rec.Code, rec.Body.String())
			if !tt.wantEvent {
				assert.Empty(t, log.String())
				return
			}

			wantTarget := map[string]any{
				"type":             "pending_authorization",
				"id":               "",
				"connect":          "true",
				"connect_provider": "provider-2",
			}
			if tt.wantStored {
				require.Len(t, state.pendingAuths, 1)
				for _, pending := range state.pendingAuths {
					wantTarget["id"] = pending.SessionID
				}
				wantTarget["upstream_provider"] = "provider-1"
			} else {
				assert.Empty(t, state.pendingAuths)
			}
			events := log.events(t)
			require.Len(t, events, 1, log.String())
			event := events[0]
			assert.Equal(t, audit.EventTypeAuthServerAuthorizationRequest, event["type"])
			assert.Equal(t, tt.wantOutcome, event["outcome"])
			assert.Equal(t, map[string]any{coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous)},
				eventObject(t, event, "subjects"), "a connect names no client")
			assert.Equal(t, wantTarget, eventObject(t, event, "target"))
			extra := eventExtra(t, event)
			assert.Equal(t, tt.wantReason, extra[coreaudit.MetadataExtraKeyReason])
			if tt.wantOutcome == audit.OutcomeSuccess {
				assert.Equal(t, true, extra[coreaudit.MetadataExtraKeyOpenEndpoint])
			} else {
				assert.NotContains(t, extra, coreaudit.MetadataExtraKeyOpenEndpoint)
			}
			audittest.NewChecker().AssertConforms(t, []byte(log.String()))
		})
	}
}
