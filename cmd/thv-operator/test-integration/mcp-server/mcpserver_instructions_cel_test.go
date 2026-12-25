// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/pkg/mcp/instructions"
)

var _ = Describe("CEL validation for MCPServer instructions",
	Label("k8s", "cel", "validation"), func() {
		create := func(name string, cfg instructions.Config) error {
			return k8sClient.Create(ctx, &mcpv1beta1.MCPServer{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
				Spec:       mcpv1beta1.MCPServerSpec{Image: "example/mcp-server:latest", Instructions: &cfg},
			})
		}

		It("accepts a value", func() {
			Expect(create("mcp-instructions-value", instructions.Config{Value: "policy"})).To(Succeed())
		})

		It("rejects instructions without a value", func() {
			Expect(create("mcp-instructions-empty", instructions.Config{})).To(
				MatchError(ContainSubstring("value is required unless forward is set")))
		})

		It("rejects forward, since it has no backends", func() {
			Expect(create("mcp-instructions-forward",
				instructions.Config{Value: "policy", Forward: &instructions.Forward{}})).To(
				MatchError(ContainSubstring("instructions.forward is only supported on VirtualMCPServer")))
		})
	})
