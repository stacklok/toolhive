// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
)

// These tests exercise the maxLength marker on upstreamProviders[].displayName
// through the real apiserver. The limit matches the rune cap the consent page
// applies when it renders the label, so an admitted value is never truncated.
var _ = Describe("OpenAPI validation for upstream displayName on VirtualMCPServer",
	Label("k8s", "validation"), func() {

		authServerWithDisplayName := func(displayName string) *mcpv1beta1.EmbeddedAuthServerConfig {
			upstream := upstreamFilterTestOAuth2Upstream("corp-idp")
			upstream.DisplayName = displayName
			return &mcpv1beta1.EmbeddedAuthServerConfig{
				Issuer:            "https://authserver.example.com",
				UpstreamProviders: []mcpv1beta1.UpstreamProviderConfig{upstream},
			}
		}

		DescribeTable("displayName length",
			func(name, displayName string, wantAccepted bool) {
				vmcp := newVirtualMCPServerWithUpstreamFilter(name, authServerWithDisplayName(displayName), nil)
				err := k8sClient.Create(ctx, vmcp)
				if wantAccepted {
					Expect(err).NotTo(HaveOccurred())
					return
				}
				Expect(err).To(HaveOccurred())
				Expect(err.Error()).To(ContainSubstring("displayName"))
			},
			Entry("accepts 80 characters counted as runes, not bytes",
				"vmcp-displayname-80", strings.Repeat("ü", 80), true),
			Entry("rejects 81 characters",
				"vmcp-displayname-81", strings.Repeat("ü", 81), false),
		)
	})
