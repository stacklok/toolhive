// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"fmt"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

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
			OIDCConfigRef: &mcpv1beta1.MCPOIDCConfigReference{Name: "scope-oidc", Audience: "scope-gateway"},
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

		for i, tc := range []struct {
			name   string
			mutate func(*mcpv1beta1.VirtualMCPServer)
			want   string
		}{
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
