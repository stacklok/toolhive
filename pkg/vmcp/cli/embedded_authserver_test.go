// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package cli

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
	authserverconfig "github.com/stacklok/toolhive/pkg/authserver"
)

// minimalAuthServerRunConfig returns an embedded auth server config in
// development mode (ephemeral keys) with a pure OAuth2 upstream, so building
// it does no network I/O.
func minimalAuthServerRunConfig() *authserverconfig.RunConfig {
	return &authserverconfig.RunConfig{
		SchemaVersion:    authserverconfig.CurrentSchemaVersion,
		Issuer:           "http://localhost:8080",
		AllowedAudiences: []string{"https://mcp.example.com"},
		Upstreams: []authserverconfig.UpstreamRunConfig{{
			Name: "upstream",
			Type: authserverconfig.UpstreamProviderTypeOAuth2,
			OAuth2Config: &authserverconfig.OAuth2UpstreamRunConfig{
				AuthorizationEndpoint: "https://idp.example.com/authorize",
				TokenEndpoint:         "https://idp.example.com/token",
				ClientID:              "upstream-client",
				RedirectURI:           "http://localhost:8080/oauth/callback",
			},
		}},
	}
}

func TestNewEmbeddedAuthServer_Audit(t *testing.T) {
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
			var auditConfig *audit.Config
			if tt.withAudit {
				auditConfig = &audit.Config{Component: "vmcp-server", LogFile: logFile}
			}
			server, auditor, err := newEmbeddedAuthServer(
				context.Background(), minimalAuthServerRunConfig(), "127.0.0.1", auditConfig)
			require.NoError(t, err)
			t.Cleanup(func() {
				assert.NoError(t, server.Close())
				assert.NoError(t, auditor.Close())
			})

			// A refresh for an unknown client is refused, and audited when
			// audit is on.
			req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(url.Values{
				"grant_type": {"refresh_token"}, "client_id": {"unknown-client"}, "refresh_token": {"x"},
			}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rec := httptest.NewRecorder()
			server.Handler().ServeHTTP(rec, req)
			require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())

			if !tt.withAudit {
				assert.Nil(t, auditor, "without audit the auth server gets no auditor")
				assert.NoFileExists(t, logFile)
				return
			}
			require.NotNil(t, auditor)
			data, err := os.ReadFile(logFile)
			require.NoError(t, err)
			assert.Contains(t, string(data), `"type":"`+audit.EventTypeAuthServerTokenRefresh+`"`)
			assert.Contains(t, string(data), `"component":"vmcp-server"`,
				"the audit config's component names the auth server's events too")
		})
	}
}

func TestNewEmbeddedAuthServer_InvalidAuditConfig(t *testing.T) {
	t.Parallel()

	server, auditor, err := newEmbeddedAuthServer(context.Background(), minimalAuthServerRunConfig(), "127.0.0.1",
		&audit.Config{ExcludeEventTypes: []string{"not_an_event_type"}})
	require.ErrorContains(t, err, "failed to create embedded auth server auditor")
	assert.Nil(t, server)
	assert.Nil(t, auditor)
}
