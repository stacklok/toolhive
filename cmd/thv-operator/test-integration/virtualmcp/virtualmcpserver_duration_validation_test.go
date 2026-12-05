// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"context"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/cmd/thv-operator/test-integration/testutil"
	vmcpconfig "github.com/stacklok/toolhive/pkg/vmcp/config"
)

// A value the operator cannot decode makes its list of the whole kind fail,
// so composite tool fields must refuse such values at admission. The vMCP
// config Duration carries its validation on the type, so a step timeout
// stands for all of them; the forEach inner step has its own schema, so its
// timeout is checked too. VirtualMCPServer embeds the same step type.
var _ = Describe("Field admission for VirtualMCPCompositeToolDefinition", Label("k8s", "cel", "validation"), func() {
	env := func() (context.Context, client.Client) { return ctx, k8sClient }
	gvk := mcpv1beta1.GroupVersion.WithKind("VirtualMCPCompositeToolDefinition")
	minute := vmcpconfig.Duration(time.Minute)

	compositeTool := func(name string) client.Object {
		return &mcpv1beta1.VirtualMCPCompositeToolDefinition{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec: mcpv1beta1.VirtualMCPCompositeToolDefinitionSpec{
				CompositeToolConfig: vmcpconfig.CompositeToolConfig{
					Name:        "workflow",
					Description: "field admission",
					Steps: []vmcpconfig.WorkflowStepConfig{
						{ID: "call", Type: vmcpconfig.WorkflowStepTypeToolCall, Tool: "backend.echo", Timeout: minute},
						{
							ID:         "each",
							Type:       vmcpconfig.WorkflowStepTypeForEach,
							Collection: "{{json .steps.call.output.items}}",
							DependsOn:  []string{"call"},
							InnerStep: &vmcpconfig.ForEachInnerStepConfig{
								ID: "inner", Type: vmcpconfig.WorkflowStepTypeToolCall, Tool: "backend.echo", Timeout: minute,
							},
						},
					},
					Output: &vmcpconfig.OutputConfig{
						Properties: map[string]vmcpconfig.OutputProperty{
							"result": {
								Type:        "object",
								Description: "result",
								Properties: map[string]vmcpconfig.OutputProperty{
									"echo": {Type: "string", Description: "echo", Value: "{{.steps.call.output.text}}"},
								},
							},
						},
					},
				},
			},
		}
	}

	for _, f := range []testutil.DurationField{
		{Name: "step-timeout", GVK: gvk, Base: compositeTool, Path: []any{"spec", "steps", 0, "timeout"}},
		{Name: "inner-step-timeout", GVK: gvk, Base: compositeTool, Path: []any{"spec", "steps", 1, "step", "timeout"}},
	} {
		testutil.DescribeDurationField(f, env)
	}

	for _, tc := range []struct {
		name, objName string
		path          []any
		value         any
	}{
		{
			name: "defaultResults that is not an object", objName: "reject-default-results",
			path: []any{"spec", "steps", 0, "defaultResults"}, value: "banana",
		},
		{
			name: "inner step id that is not a string", objName: "reject-inner-id",
			path: []any{"spec", "steps", 1, "step", "id"}, value: int64(5),
		},
	} {
		It("rejects a "+tc.name, func() {
			obj := testutil.ObjectWithValueAt(gvk, compositeTool(tc.objName), tc.path, tc.value)
			err := k8sClient.Create(ctx, obj)
			Expect(err).To(HaveOccurred())
			Expect(apierrors.IsInvalid(err)).To(BeTrue(), "unexpected error: %v", err)
		})
	}

	// The schema cannot describe output properties below the first level,
	// because the type is recursive. A malformed nested property is admitted,
	// so it must still decode, and validation reports it instead.
	It("lists a malformed nested output property and reports it as invalid", func() {
		path := []any{"spec", "output", "properties", "result", "properties", "echo"}
		obj := testutil.ObjectWithValueAt(gvk, compositeTool("nested-output"), path, "banana")
		Expect(k8sClient.Create(ctx, obj)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, obj))).To(Succeed())
		})

		list := &mcpv1beta1.VirtualMCPCompositeToolDefinitionList{}
		Expect(k8sClient.List(ctx, list, client.InNamespace("default"))).To(Succeed())
		var found *mcpv1beta1.VirtualMCPCompositeToolDefinition
		for i := range list.Items {
			if list.Items[i].Name == "nested-output" {
				found = &list.Items[i]
			}
		}
		Expect(found).NotTo(BeNil())
		Expect(found.Validate()).To(MatchError(ContainSubstring("spec.output.properties.result.properties is invalid")))
	})
})
