// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/authserver"
)

// minimalEmbeddedAuthServerConfig returns an embedded auth server config in
// development mode (ephemeral keys) with a pure OAuth2 upstream, so building
// it does no network I/O.
func minimalEmbeddedAuthServerConfig() *authserver.RunConfig {
	return &authserver.RunConfig{
		SchemaVersion:    authserver.CurrentSchemaVersion,
		Issuer:           "http://localhost:8080",
		AllowedAudiences: []string{"https://mcp.example.com"},
		Upstreams: []authserver.UpstreamRunConfig{{
			Name: "upstream",
			Type: authserver.UpstreamProviderTypeOAuth2,
			OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
				AuthorizationEndpoint: "https://idp.example.com/authorize",
				TokenEndpoint:         "https://idp.example.com/token",
				ClientID:              "upstream-client",
				RedirectURI:           "http://localhost:8080/oauth/callback",
			},
		}},
	}
}

func TestRunner_EmbeddedAuthServerAudit(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name      string
		withAudit bool
	}{
		{name: "audit enabled", withAudit: true},
		{name: "audit not enabled"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			logFile := filepath.Join(t.TempDir(), "audit.log")
			config := &RunConfig{EmbeddedAuthServerConfig: minimalEmbeddedAuthServerConfig()}
			if tt.withAudit {
				config.AuditConfig = &audit.Config{LogFile: logFile}
			}
			r := &Runner{Config: config}
			require.NoError(t, r.newEmbeddedAuthServer(context.Background()))
			t.Cleanup(r.closeEmbeddedAuthServer)

			// A code exchange for an unknown client is refused, and audited
			// when audit is on.
			req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(url.Values{
				"grant_type": {"authorization_code"}, "client_id": {"unknown-client"}, "code": {"x"},
			}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rec := httptest.NewRecorder()
			r.embeddedAuthServer.Handler().ServeHTTP(rec, req)
			require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())

			if !tt.withAudit {
				assert.Nil(t, r.authServerAuditor, "without audit the auth server gets no auditor")
				assert.NoFileExists(t, logFile)
				return
			}
			require.NotNil(t, r.authServerAuditor)
			data, err := os.ReadFile(logFile)
			require.NoError(t, err)
			assert.Contains(t, string(data), `"type":"`+audit.EventTypeAuthServerTokenIssue+`"`)
			assert.Contains(t, string(data), `"component":"`+audit.ComponentAuthServer+`"`)
		})
	}
}

func TestRunner_EmbeddedAuthServerAuditConfigInvalid(t *testing.T) {
	t.Parallel()

	r := &Runner{Config: &RunConfig{
		EmbeddedAuthServerConfig: minimalEmbeddedAuthServerConfig(),
		AuditConfig:              &audit.Config{EventTypes: []string{"not_an_event_type"}},
	}}
	err := r.newEmbeddedAuthServer(context.Background())
	require.ErrorContains(t, err, "failed to create embedded auth server auditor")
	assert.Nil(t, r.embeddedAuthServer)
}
