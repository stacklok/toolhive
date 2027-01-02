// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1/v1beta1test"
	"github.com/stacklok/toolhive/pkg/mcp/instructions"
)

var _ = Describe("CEL validation for MCPRemoteProxy instructions",
	Label("k8s", "remoteproxy", "cel", "validation"), func() {
		create := func(name string, cfg instructions.Config) error {
			return k8sClient.Create(ctx, v1beta1test.NewMCPRemoteProxy(name, "default",
				v1beta1test.WithRemoteProxyURL("https://example.com"),
				v1beta1test.MutateRemoteProxy(func(p *mcpv1beta1.MCPRemoteProxy) { p.Spec.Instructions = &cfg })))
		}

		It("accepts a value", func() {
			Expect(create("proxy-instructions-value", instructions.Config{Value: "policy"})).To(Succeed())
		})

		It("rejects forward, since it has no backends", func() {
			Expect(create("proxy-instructions-forward",
				instructions.Config{Value: "policy", Forward: &instructions.Forward{}})).To(
				MatchError(ContainSubstring("instructions.forward is only supported on VirtualMCPServer")))
		})
	})
