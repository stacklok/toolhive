// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"authelia.com/provider/oauth2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/time/rate"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive-core/audit/audittest"
	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/authserver/server"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

const (
	auditDeviceConfidentialClient = "confidential-device-client"
	auditDevicePublicClient       = "public-device-client"
	// auditDeviceNoGrantClient is a confidential client not allowed the
	// device_code grant.
	auditDeviceNoGrantClient = "no-grant-client"
	auditDeviceSecret        = "s3cret-value"
)

// newAuditedDeviceAuthorizationHandler returns a device-flow handler with a
// confidential and a public device client, and a confidential client without
// the device_code grant, whose auditor writes to the returned log.
func newAuditedDeviceAuthorizationHandler(t *testing.T) (*Handler, *auditLog) {
	t.Helper()
	secret, err := oauth2.NewBCryptClientSecretPlain(auditDeviceSecret, bcrypt.MinCost)
	require.NoError(t, err)
	stor := storage.NewMemoryStorage()
	t.Cleanup(func() { _ = stor.Close() })
	ctx := context.Background()
	for _, client := range []*oauth2.DefaultClient{
		{ID: auditDeviceConfidentialClient, ClientSecret: secret, GrantTypes: []string{oauthproto.GrantTypeDeviceCode},
			Scopes: []string{"openid"}},
		{ID: auditDevicePublicClient, GrantTypes: []string{oauthproto.GrantTypeDeviceCode},
			Scopes: []string{"openid"}, Public: true},
		{ID: auditDeviceNoGrantClient, ClientSecret: secret,
			GrantTypes: []string{oauthproto.GrantTypeAuthorizationCode}, Scopes: []string{"openid"}},
	} {
		require.NoError(t, stor.RegisterClient(ctx, client))
	}
	fositeConfig := &oauth2.Config{}
	h, err := NewHandler(oauth2.New(stor, fositeConfig), &server.AuthorizationServerConfig{
		Config:            fositeConfig,
		ScopesSupported:   []string{"openid"},
		DeviceFlowEnabled: true,
	}, stor, nil)
	require.NoError(t, err)
	return h, withTestAuditor(t, h, &audit.Config{})
}

// failingDeviceStorage is device code storage whose every store fails.
type failingDeviceStorage struct {
	*storage.MemoryStorage
}

func (failingDeviceStorage) StoreDeviceRequest(context.Context, *storage.DeviceRequest) error {
	return errors.New("storage unavailable")
}

// postDeviceAuthorization sends form to h's device authorization endpoint
// with a request id on the context and returns the response.
func postDeviceAuthorization(h *Handler, form url.Values) *httptest.ResponseRecorder {
	return postDeviceAuthorizationBody(h, form.Encode())
}

// postDeviceAuthorizationBody is postDeviceAuthorization with a raw
// form-encoded body.
func postDeviceAuthorizationBody(h *Handler, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/oauth/device_authorization", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(coreaudit.ContextWithRequestID(req.Context(), auditTestRequestID))
	rec := httptest.NewRecorder()
	h.DeviceAuthorizationHandler(rec, req)
	return rec
}

func TestDeviceAuthorization_Audit(t *testing.T) {
	t.Parallel()

	anonymous := func(clientID string) map[string]any {
		subjects := map[string]any{coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous)}
		if clientID != "" {
			subjects[coreaudit.SubjectKeyClientID] = clientID
		}
		return subjects
	}
	serviceAccount := func(clientID string) map[string]any {
		return map[string]any{
			coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindServiceAccount),
			coreaudit.SubjectKeyUserID:        clientID,
		}
	}
	tests := []struct {
		name string
		form url.Values
		// limited empties the device authorization limiter first.
		limited bool
		// rawBody, when set, is sent instead of form.
		rawBody string
		// prepare changes the handler before the request.
		prepare      func(t *testing.T, h *Handler)
		wantCode     int
		wantOutcome  string
		wantReason   any
		wantSubjects map[string]any
	}{
		{
			name:         "public client",
			form:         url.Values{"client_id": {auditDevicePublicClient}, "scope": {"openid"}},
			wantCode:     http.StatusOK,
			wantOutcome:  audit.OutcomeSuccess,
			wantSubjects: anonymous(auditDevicePublicClient),
		},
		{
			name: "confidential client",
			form: url.Values{"client_id": {auditDeviceConfidentialClient}, "client_secret": {auditDeviceSecret},
				"scope": {"openid"}},
			wantCode:     http.StatusOK,
			wantOutcome:  audit.OutcomeSuccess,
			wantSubjects: serviceAccount(auditDeviceConfidentialClient),
		},
		{
			name:         "missing client id",
			form:         url.Values{"scope": {"openid"}},
			wantCode:     http.StatusBadRequest,
			wantOutcome:  audit.OutcomeDenied,
			wantReason:   "invalid_request",
			wantSubjects: anonymous(""),
		},
		{
			name: "wrong client secret",
			form: url.Values{"client_id": {auditDeviceConfidentialClient}, "client_secret": {"wrong"},
				"scope": {"openid"}},
			wantCode:     http.StatusUnauthorized,
			wantOutcome:  audit.OutcomeDenied,
			wantReason:   "invalid_client",
			wantSubjects: anonymous(auditDeviceConfidentialClient),
		},
		{
			name: "client without the device_code grant",
			form: url.Values{"client_id": {auditDeviceNoGrantClient}, "client_secret": {auditDeviceSecret},
				"scope": {"openid"}},
			wantCode:     http.StatusBadRequest,
			wantOutcome:  audit.OutcomeDenied,
			wantReason:   "unauthorized_client",
			wantSubjects: serviceAccount(auditDeviceNoGrantClient),
		},
		{
			name:         "unsupported scope",
			form:         url.Values{"client_id": {auditDevicePublicClient}, "scope": {"admin"}},
			wantCode:     http.StatusBadRequest,
			wantOutcome:  audit.OutcomeDenied,
			wantReason:   "invalid_scope",
			wantSubjects: anonymous(auditDevicePublicClient),
		},
		{
			name:         "malformed body",
			rawBody:      "client_id=%zz",
			wantCode:     http.StatusBadRequest,
			wantOutcome:  audit.OutcomeDenied,
			wantReason:   "invalid_request",
			wantSubjects: anonymous(""),
		},
		{
			name: "CIMD fetch limiter refuses the client lookup",
			form: url.Values{"client_id": {auditTestCIMDClientID}, "scope": {"openid"}},
			prepare: func(t *testing.T, h *Handler) {
				t.Helper()
				mem := storage.NewMemoryStorage()
				t.Cleanup(func() { _ = mem.Close() })
				h.provider = oauth2.New(cimdRateLimitedStorage{MemoryStorage: mem}, &oauth2.Config{})
			},
			wantCode:     http.StatusTooManyRequests,
			wantOutcome:  audit.OutcomeDenied,
			wantReason:   "cimd_rate_limited",
			wantSubjects: anonymous(auditTestCIMDClientID),
		},
		{
			name: "storing the device request fails",
			form: url.Values{"client_id": {auditDeviceConfidentialClient}, "client_secret": {auditDeviceSecret},
				"scope": {"openid"}},
			prepare: func(t *testing.T, h *Handler) {
				t.Helper()
				mem := storage.NewMemoryStorage()
				t.Cleanup(func() { _ = mem.Close() })
				h.deviceStorage = failingDeviceStorage{MemoryStorage: mem}
			},
			wantCode:     http.StatusInternalServerError,
			wantOutcome:  audit.OutcomeError,
			wantReason:   "server_error",
			wantSubjects: serviceAccount(auditDeviceConfidentialClient),
		},
		{
			name:         "rate limited",
			form:         url.Values{"client_id": {auditDevicePublicClient}, "scope": {"openid"}},
			limited:      true,
			wantCode:     http.StatusTooManyRequests,
			wantOutcome:  audit.OutcomeDenied,
			wantReason:   "rate_limited",
			wantSubjects: anonymous(auditDevicePublicClient),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h, log := newAuditedDeviceAuthorizationHandler(t)
			if tt.limited {
				h.deviceAuthorizationLimiter = rate.NewLimiter(0, 0)
			}
			if tt.prepare != nil {
				tt.prepare(t, h)
			}

			body := tt.form.Encode()
			if tt.rawBody != "" {
				body = tt.rawBody
			}
			rec := postDeviceAuthorizationBody(h, body)
			require.Equal(t, tt.wantCode, rec.Code, rec.Body.String())

			events := log.events(t)
			require.Len(t, events, 1, log.String())
			event := events[0]
			assert.Equal(t, audit.EventTypeAuthServerDeviceAuthorizationRequest, event["type"])
			assert.Equal(t, tt.wantOutcome, event["outcome"])
			assert.Equal(t, tt.wantSubjects, eventObject(t, event, "subjects"))
			extra := eventExtra(t, event)
			assert.Equal(t, tt.wantReason, extra[coreaudit.MetadataExtraKeyReason])
			if tt.wantOutcome == audit.OutcomeSuccess {
				var body map[string]any
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
				deviceCode, _ := body["device_code"].(string)
				require.NotEmpty(t, deviceCode)
				assert.Equal(t, map[string]any{"type": "device_request", "id": deviceRequestID(deviceCode), "scope": "openid"},
					eventObject(t, event, "target"))
			} else {
				assert.Equal(t, map[string]any{"type": "device_request", "id": ""}, eventObject(t, event, "target"))
			}
			wantOpen := tt.wantOutcome == audit.OutcomeSuccess &&
				tt.wantSubjects[coreaudit.SubjectKeyPrincipalKind] == string(coreaudit.PrincipalKindAnonymous)
			if wantOpen {
				assert.Equal(t, true, extra[coreaudit.MetadataExtraKeyOpenEndpoint])
			} else {
				assert.NotContains(t, extra, coreaudit.MetadataExtraKeyOpenEndpoint)
			}
			audittest.NewChecker().AssertConforms(t, []byte(log.String()))
		})
	}
}

// TestDeviceAuthorization_Audit_NoSecrets issues a device request and checks
// that its event contains neither the device code nor the user code, nor the
// client secret the request authenticated with.
func TestDeviceAuthorization_Audit_NoSecrets(t *testing.T) {
	t.Parallel()
	h, log := newAuditedDeviceAuthorizationHandler(t)

	rec := postDeviceAuthorization(h, url.Values{
		"client_id": {auditDeviceConfidentialClient}, "client_secret": {auditDeviceSecret}, "scope": {"openid"},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var body map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	deviceCode, _ := body["device_code"].(string)
	userCode, _ := body["user_code"].(string)
	require.NotEmpty(t, deviceCode)
	require.NotEmpty(t, userCode)

	require.Len(t, log.events(t), 1, log.String())
	written := log.String()
	for name, secret := range map[string]string{
		"device code":           deviceCode,
		"user code":             userCode,
		"user code, unhyphened": strings.ReplaceAll(userCode, "-", ""),
		"client secret":         auditDeviceSecret,
	} {
		assert.NotContains(t, written, secret, "the audit log must not contain the %s", name)
	}
	audittest.NewChecker(audittest.WithSecrets(deviceCode, userCode, auditDeviceSecret)).
		AssertConforms(t, []byte(written))
}

// TestDeviceClientActor pins the actor of a device authorization request by
// each kind of authenticated client. A SPIFFE client is its workload's
// service account, so workloads that share a wildcard association's client
// id stay apart, in the log and in the refusal limiter's per-actor keys.
func TestDeviceClientActor(t *testing.T) {
	t.Parallel()

	h := &Handler{config: &server.AuthorizationServerConfig{Config: &oauth2.Config{Issuer: actorTestIssuer}}}
	tests := []struct {
		name   string
		client oauth2.Client
		want   coreaudit.Actor
	}{
		{
			name:   "SPIFFE workload",
			client: actorTestSPIFFEClient(t),
			want: coreaudit.NewServiceAccountActor(actorTestSPIFFEID,
				coreaudit.WithActorIssuer(actorTestIssuer), coreaudit.WithActorClientID(actorTestAssociationID)),
		},
		{
			name:   "confidential client",
			client: &oauth2.DefaultClient{ID: auditDeviceConfidentialClient, Public: false},
			want:   coreaudit.NewServiceAccountActor(auditDeviceConfidentialClient),
		},
		{
			name:   "public client",
			client: &oauth2.DefaultClient{ID: auditDevicePublicClient, Public: true},
			want:   coreaudit.NewAnonymousActor(coreaudit.WithActorClientID(auditDevicePublicClient)),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, h.deviceClientActor(tt.client))
		})
	}
}
