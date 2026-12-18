// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/oauth2-proxy/mockoidc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"

	v1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/pkg/audit"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/vmcp"
	authfactory "github.com/stacklok/toolhive/pkg/vmcp/auth/factory"
	"github.com/stacklok/toolhive/pkg/vmcp/auth/strategies"
	"github.com/stacklok/toolhive/pkg/vmcp/config"
	"github.com/stacklok/toolhive/pkg/vmcp/server"
)

func TestIntegration_AuditAdditionalSubjectClaims(t *testing.T) {
	t.Parallel()

	const subject, audience = "user-123", "https://gateway.example.test/mcp"
	idp, err := mockoidc.Run()
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, idp.Shutdown()) })
	incoming, _, _, err := authfactory.NewIncomingAuthMiddleware(t.Context(), &config.IncomingAuthConfig{
		Type: config.IncomingAuthTypeOIDC,
		OIDC: &config.OIDCConfig{
			Issuer: idp.Issuer(), JWKSURL: idp.JWKSEndpoint(), Audience: audience,
			InsecureAllowHTTP: true, JwksAllowPrivateIP: true, // loopback test issuer
		},
	}, "gateway", nil, nil, nil, "")
	require.NoError(t, err)
	backend := vmcp.Backend{ID: "backend", Name: "backend", BaseURL: startEchoPingBackend(t), TransportType: "streamable-http"}

	// Only the bearer token changes between calls; neither the subject nor
	// the ping request identifies which tenant should be recorded.
	tenants := []string{"tenant-a", "tenant-b", ""}
	var tokens []string
	expires := time.Now().Add(time.Hour).Unix()
	for _, tenant := range tenants {
		claims := jwt.MapClaims{
			"iss": idp.Issuer(), "sub": subject, "aud": audience, "exp": expires,
			"department": "unlisted",
		}
		if tenant != "" {
			claims["tenant_id"] = tenant
		}
		token, err := idp.Keypair.SignJWT(claims)
		require.NoError(t, err)
		tokens = append(tokens, token)
	}

	for _, tc := range []struct {
		name    string
		setting string
	}{
		{"configured", "additionalSubjectClaims: [tenant_id]"},
		{"default", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			logFile := filepath.Join(t.TempDir(), "audit.jsonl")
			var resource v1beta1.VirtualMCPServer
			manifest := fmt.Sprintf(`
spec:
  config:
    audit:
      enabled: true
      logFile: %q
      eventTypes: [mcp_tool_call]
      %s
`, logFile, tc.setting)
			require.NoError(t, yaml.UnmarshalStrict([]byte(manifest), &resource))
			handler := newCredentialVMCPConfigured(t, func(cfg *server.Config) {
				cfg.AuditConfig = resource.Spec.Config.Audit
			}, incoming, strategies.NewUnauthenticatedStrategy(), nil, backend)

			log, err := os.Open(logFile)
			require.NoError(t, err)
			defer log.Close()
			dec := json.NewDecoder(log)
			for i, tenant := range tenants {
				callAuditedPing(t, handler, tokens[i])
				var event audit.AuditEvent
				require.NoError(t, dec.Decode(&event))
				assert.Equal(t, audit.EventTypeMCPToolCall, event.Type)
				assert.Equal(t, "tools/call", event.Target[audit.TargetKeyMethod])
				assert.Equal(t, "ping", event.Target[audit.TargetKeyName])
				assert.Equal(t, subject, event.Subjects[audit.SubjectKeyUserID])
				assert.NotContains(t, event.Subjects, "department")
				if tc.setting != "" && tenant != "" {
					assert.Equal(t, tenant, event.Subjects["tenant_id"])
				} else {
					assert.NotContains(t, event.Subjects, "tenant_id")
				}
			}
			require.ErrorIs(t, dec.Decode(&audit.AuditEvent{}), io.EOF, "expected one event per call")
		})
	}
}

func callAuditedPing(t *testing.T, handler http.Handler, token string) {
	t.Helper()
	const body = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ping","arguments":{},` +
		`"_meta":{"io.modelcontextprotocol/protocolVersion":"` + mcpparser.MCPVersionModern + `","io.modelcontextprotocol/clientCapabilities":{}}}}`
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://localhost/mcp", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("MCP-Protocol-Version", mcpparser.MCPVersionModern)
	req.Header.Set("Mcp-Method", "tools/call")
	req.Header.Set("Mcp-Name", "ping")
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	result := toolCredentialResult(t, resp)
	require.False(t, result.IsError)
	require.Equal(t, []mcp.Content{&mcp.TextContent{Text: "pong"}}, result.Content)
}
