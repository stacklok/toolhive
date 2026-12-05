// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"context"
	"time"

	. "github.com/onsi/ginkgo/v2"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/cmd/thv-operator/test-integration/testutil"
	ratelimittypes "github.com/stacklok/toolhive/pkg/ratelimit/types"
)

// A duration the operator cannot decode makes its list of the whole kind
// fail, so duration fields must refuse such values at admission. refillPeriod
// stands for the fields that carry their CEL rule on the field itself.
var _ = Describe("Duration field admission for MCPServer", Label("k8s", "cel", "validation"), func() {
	env := func() (context.Context, client.Client) { return ctx, k8sClient }

	mcpServer := func(name string) client.Object {
		server := newMinimalMCPServer(name, nil)
		server.Spec.SessionStorage = &mcpv1beta1.SessionStorageConfig{Provider: "redis", Address: "redis:6379"}
		server.Spec.RateLimiting = &ratelimittypes.RateLimitConfig{
			Shared: &ratelimittypes.RateLimitBucket{MaxTokens: 10, RefillPeriod: metav1.Duration{Duration: time.Minute}},
		}
		return server
	}

	testutil.DescribeDurationField(testutil.DurationField{
		Name: "shared-refill", GVK: mcpv1beta1.GroupVersion.WithKind("MCPServer"), Base: mcpServer,
		Path:    []any{"spec", "rateLimiting", "shared", "refillPeriod"},
		Invalid: []string{"0s"},
	}, env)
})
