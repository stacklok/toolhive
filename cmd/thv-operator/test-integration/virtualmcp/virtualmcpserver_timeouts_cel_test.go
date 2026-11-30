// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"encoding/json"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1/v1beta1test"
	vmcpconfig "github.com/stacklok/toolhive/pkg/vmcp/config"
)

const sessionInitOrderingMsg = "sessionInit must not be shorter than backendInit"

// newVirtualMCPServerWithTimeouts builds a minimal VirtualMCPServer with the
// given spec.config.operational.timeouts.
func newVirtualMCPServerWithTimeouts(name string, timeouts *vmcpconfig.TimeoutConfig) *mcpv1beta1.VirtualMCPServer {
	return v1beta1test.NewVirtualMCPServer(name, "default",
		v1beta1test.WithVMCPGroupRef("test-group"),
		v1beta1test.WithVMCPIncomingAuth(&mcpv1beta1.IncomingAuthConfig{Type: "anonymous"}),
		v1beta1test.WithVMCPConfig(vmcpconfig.Config{
			Group:       "test-group",
			Operational: &vmcpconfig.OperationalConfig{Timeouts: timeouts},
		}),
	)
}

func seconds(n int) vmcpconfig.Duration {
	return vmcpconfig.Duration(time.Duration(n) * time.Second)
}

var _ = Describe("CEL validation for VirtualMCPServer session-init timeouts",
	Label("k8s", "cel", "validation"), func() {
		DescribeTable("accepts valid backendInit and sessionInit combinations",
			func(name string, timeouts *vmcpconfig.TimeoutConfig) {
				Expect(k8sClient.Create(ctx, newVirtualMCPServerWithTimeouts(name, timeouts))).To(Succeed())
			},
			Entry("sessionInit longer than backendInit", "vmcp-timeouts-longer",
				&vmcpconfig.TimeoutConfig{Default: seconds(30), BackendInit: seconds(5), SessionInit: seconds(10)}),
			Entry("sessionInit equal to backendInit", "vmcp-timeouts-equal",
				&vmcpconfig.TimeoutConfig{Default: seconds(30), BackendInit: seconds(5), SessionInit: seconds(5)}),
			Entry("sessionInit alone", "vmcp-timeouts-session-only",
				&vmcpconfig.TimeoutConfig{Default: seconds(30), SessionInit: seconds(5)}),
			Entry("backendInit alone", "vmcp-timeouts-backend-only",
				&vmcpconfig.TimeoutConfig{Default: seconds(30), BackendInit: seconds(10)}),
		)

		It("rejects sessionInit shorter than backendInit", func() {
			err := k8sClient.Create(ctx, newVirtualMCPServerWithTimeouts("vmcp-timeouts-shorter",
				&vmcpconfig.TimeoutConfig{Default: seconds(30), BackendInit: seconds(10), SessionInit: seconds(5)}))
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring(sessionInitOrderingMsg))
		})

		// The Go client omits a zero Duration, so an explicit "0s" (which a
		// user can write in YAML, and which means no session deadline) is
		// only reachable through an unstructured object.
		It("accepts an explicit zero sessionInit alongside backendInit", func() {
			vmcp := newVirtualMCPServerWithTimeouts("vmcp-timeouts-zero-session",
				&vmcpconfig.TimeoutConfig{Default: seconds(30), BackendInit: seconds(10)})
			// Round-trip through encoding/json: the unstructured converter skips
			// Duration's MarshalJSON and would emit integers.
			raw, err := json.Marshal(vmcp)
			Expect(err).NotTo(HaveOccurred())
			obj := &unstructured.Unstructured{}
			Expect(json.Unmarshal(raw, &obj.Object)).To(Succeed())
			obj.SetGroupVersionKind(mcpv1beta1.GroupVersion.WithKind("VirtualMCPServer"))
			Expect(unstructured.SetNestedField(obj.Object, "0s",
				"spec", "config", "operational", "timeouts", "sessionInit")).To(Succeed())

			Expect(k8sClient.Create(ctx, obj)).To(Succeed())
		})
	})
