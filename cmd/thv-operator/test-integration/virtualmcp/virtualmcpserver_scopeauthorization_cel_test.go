// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"encoding/json"
	"fmt"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1/v1beta1test"
	"github.com/stacklok/toolhive/pkg/vmcp"
	vmcpconfig "github.com/stacklok/toolhive/pkg/vmcp/config"
)

func newVirtualMCPServerWithScopeAuthorization(name string) *mcpv1beta1.VirtualMCPServer {
	return v1beta1test.NewVirtualMCPServer(name, "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{
			Type:          "oidc",
			OIDCConfigRef: &mcpv1beta1.MCPOIDCConfigReference{Name: "scope-oidc", Audience: "scope-gateway", ResourceURL: "https://gateway.example/mcp"},
			ScopeAuthorization: &vmcpconfig.ScopeAuthorizationConfig{
				ScopeAuthorizationConfig: vmcp.ScopeAuthorizationConfig{
					Tools:             map[string]vmcp.OAuthScopeSet{"backend_write": {"write"}},
					ScopeImplications: map[string]vmcp.OAuthScopeSet{"admin": {"write"}},
				},
			},
		}),
	)
}

var _ = Describe("CEL and schema validation for VirtualMCPServer scope authorization",
	Label("k8s", "cel", "validation"), func() {
		for i, mode := range []string{"", "http", "tool-result", "auto"} {
			It(fmt.Sprintf("accepts response mode %q with an OIDC reference", mode), func() {
				server := newVirtualMCPServerWithScopeAuthorization(fmt.Sprintf("scope-mode-%d", i))
				server.Spec.IncomingAuth.ScopeAuthorization.ResponseMode = mode
				server.Spec.IncomingAuth.ScopeAuthorization.ToolResultClients = []vmcpconfig.ScopeClientProfile{
					{Name: "verified-client", Version: "1.0"},
					{Name: "verified-client", Version: "2.0"},
				}
				Expect(k8sClient.Create(ctx, server)).To(Succeed())
			})
		}

		It("preserves anonymous configurations without scope authorization", func() {
			server := newVirtualMCPServerWithScopeAuthorization("scope-omitted")
			server.Spec.IncomingAuth = &mcpv1beta1.IncomingAuthConfig{Type: "anonymous"}
			Expect(k8sClient.Create(ctx, server)).To(Succeed())
		})

		It("accepts an explicitly empty token header with scope authorization", func() {
			server := newVirtualMCPServerWithScopeAuthorization("scope-empty-token-header")
			raw, err := json.Marshal(server)
			Expect(err).NotTo(HaveOccurred())
			obj := &unstructured.Unstructured{}
			Expect(json.Unmarshal(raw, &obj.Object)).To(Succeed())
			obj.SetGroupVersionKind(mcpv1beta1.GroupVersion.WithKind("VirtualMCPServer"))
			// The typed client omits empty strings; keep the field present on the wire.
			Expect(unstructured.SetNestedField(obj.Object, "",
				"spec", "incomingAuth", "oidcConfigRef", "tokenHeader")).To(Succeed())

			Expect(k8sClient.Create(ctx, obj)).To(Succeed())
		})

		It("accepts an explicitly chosen internal resource and standard header", func() {
			server := newVirtualMCPServerWithScopeAuthorization("scope-internal-resource")
			server.Spec.IncomingAuth.OIDCConfigRef.ResourceURL = "http://scope.default.svc.cluster.local:8080/mcp"
			server.Spec.IncomingAuth.OIDCConfigRef.TokenHeader = "aUtHoRiZaTiOn"
			Expect(k8sClient.Create(ctx, server)).To(Succeed())
		})

		It("preserves default resources and proxy headers without a policy", func() {
			server := newVirtualMCPServerWithScopeAuthorization("scope-proxy-no-policy")
			server.Spec.IncomingAuth.ScopeAuthorization = nil
			server.Spec.IncomingAuth.OIDCConfigRef.ResourceURL = ""
			server.Spec.IncomingAuth.OIDCConfigRef.TokenHeader = "Cf-Access-Jwt-Assertion"
			Expect(k8sClient.Create(ctx, server)).To(Succeed())
		})

		It("counts Unicode client profile boundaries in characters", func() {
			server := newVirtualMCPServerWithScopeAuthorization("scope-unicode-boundary")
			server.Spec.IncomingAuth.ScopeAuthorization.ToolResultClients = []vmcpconfig.ScopeClientProfile{
				{Name: strings.Repeat("界", 128), Version: strings.Repeat("é", 128)},
				{Name: strings.Repeat("界", 50), Version: "1"},
			}
			Expect(k8sClient.Create(ctx, server)).To(Succeed())
		})

		for i, tc := range []struct {
			name   string
			mutate func(*mcpv1beta1.VirtualMCPServer)
			want   string
		}{
			{
				name:   "omitted resource with scope authorization",
				mutate: func(s *mcpv1beta1.VirtualMCPServer) { s.Spec.IncomingAuth.OIDCConfigRef.ResourceURL = "" },
				want:   "scope authorization requires explicit incomingAuth.oidcConfigRef.resourceUrl",
			},
			{
				name: "custom proxy token header",
				mutate: func(s *mcpv1beta1.VirtualMCPServer) {
					s.Spec.IncomingAuth.OIDCConfigRef.TokenHeader = "Cf-Access-Jwt-Assertion"
				},
				want: "scope authorization requires the Authorization token header",
			},
			{
				name: "overlong Unicode name",
				mutate: func(s *mcpv1beta1.VirtualMCPServer) {
					s.Spec.IncomingAuth.ScopeAuthorization.ToolResultClients = []vmcpconfig.ScopeClientProfile{{Name: strings.Repeat("界", 129), Version: "1"}}
				},
				want: "128",
			},
			{
				name: "overlong Unicode version",
				mutate: func(s *mcpv1beta1.VirtualMCPServer) {
					s.Spec.IncomingAuth.ScopeAuthorization.ToolResultClients = []vmcpconfig.ScopeClientProfile{{Name: "client", Version: strings.Repeat("é", 129)}}
				},
				want: "128",
			},
			{
				name: "Unicode whitespace client name",
				mutate: func(s *mcpv1beta1.VirtualMCPServer) {
					s.Spec.IncomingAuth.ScopeAuthorization.ToolResultClients = []vmcpconfig.ScopeClientProfile{{Name: "\u0085\u00a0", Version: "1"}}
				},
				want: "toolResultClients[0].name",
			},
			{
				name: "unknown response mode",
				mutate: func(s *mcpv1beta1.VirtualMCPServer) {
					s.Spec.IncomingAuth.ScopeAuthorization.ResponseMode = "guess"
				},
				want: "responseMode",
			},
			{
				name:   "anonymous authentication",
				mutate: func(s *mcpv1beta1.VirtualMCPServer) { s.Spec.IncomingAuth.Type = "anonymous" },
				want:   "scope authorization requires incomingAuth.type oidc",
			},
			{
				name: "optimizer configuration",
				mutate: func(s *mcpv1beta1.VirtualMCPServer) {
					s.Spec.Config.Optimizer = &vmcpconfig.OptimizerConfig{}
				},
				want: "scope authorization does not support optimizer",
			},
			{
				name: "embedding server reference",
				mutate: func(s *mcpv1beta1.VirtualMCPServer) {
					s.Spec.EmbeddingServerRef = &mcpv1beta1.EmbeddingServerRef{Name: "embedding"}
				},
				want: "scope authorization does not support optimizer",
			},
			{
				name: "enabled code mode",
				mutate: func(s *mcpv1beta1.VirtualMCPServer) {
					s.Spec.Config.CodeMode = &vmcpconfig.CodeModeConfig{Enabled: true}
				},
				want: "scope authorization does not support enabled code mode",
			},
			{
				name: "inline composite tools",
				mutate: func(s *mcpv1beta1.VirtualMCPServer) {
					s.Spec.Config.CompositeTools = []vmcpconfig.CompositeToolConfig{{
						Name: "workflow", Steps: []vmcpconfig.WorkflowStepConfig{},
					}}
				},
				want: "scope authorization does not support composite tools",
			},
			{
				name: "composite tool references",
				mutate: func(s *mcpv1beta1.VirtualMCPServer) {
					s.Spec.Config.CompositeToolRefs = []vmcpconfig.CompositeToolRef{{Name: "workflow"}}
				},
				want: "scope authorization does not support composite tools",
			},
			{
				name: "ignored embedded incoming authentication policy",
				mutate: func(s *mcpv1beta1.VirtualMCPServer) {
					s.Spec.Config.IncomingAuth = &vmcpconfig.IncomingAuthConfig{
						Type: "oidc", ScopeAuthorization: s.Spec.IncomingAuth.ScopeAuthorization,
					}
					s.Spec.IncomingAuth.ScopeAuthorization = nil
				},
				want: "set incomingAuth.scopeAuthorization instead of config.incomingAuth.scopeAuthorization",
			},
			{
				name: "duplicate client profile pairs",
				mutate: func(s *mcpv1beta1.VirtualMCPServer) {
					s.Spec.IncomingAuth.ScopeAuthorization.ToolResultClients = []vmcpconfig.ScopeClientProfile{
						{Name: "client", Version: "1"}, {Name: "client", Version: "1"},
					}
				},
				want: "Duplicate value",
			},
			{
				name: "blank client profile name",
				mutate: func(s *mcpv1beta1.VirtualMCPServer) {
					s.Spec.IncomingAuth.ScopeAuthorization.ToolResultClients = []vmcpconfig.ScopeClientProfile{
						{Name: " \t", Version: "1"},
					}
				},
				want: "toolResultClients[0].name",
			},
			{
				name: "too many client profiles",
				mutate: func(s *mcpv1beta1.VirtualMCPServer) {
					for n := range 65 {
						s.Spec.IncomingAuth.ScopeAuthorization.ToolResultClients = append(
							s.Spec.IncomingAuth.ScopeAuthorization.ToolResultClients,
							vmcpconfig.ScopeClientProfile{Name: "client", Version: fmt.Sprint(n)})
					}
				},
				want: "64",
			},
			{
				name: "overlong client profile version",
				mutate: func(s *mcpv1beta1.VirtualMCPServer) {
					s.Spec.IncomingAuth.ScopeAuthorization.ToolResultClients = []vmcpconfig.ScopeClientProfile{
						{Name: "client", Version: strings.Repeat("v", 129)},
					}
				},
				want: "128",
			},
		} {
			It("rejects "+tc.name, func() {
				server := newVirtualMCPServerWithScopeAuthorization(fmt.Sprintf("scope-rejected-%d", i))
				tc.mutate(server)
				err := k8sClient.Create(ctx, server)
				Expect(err).To(HaveOccurred())
				Expect(err.Error()).To(ContainSubstring(tc.want))
			})
		}
	})
