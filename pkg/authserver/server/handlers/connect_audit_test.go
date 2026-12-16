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
