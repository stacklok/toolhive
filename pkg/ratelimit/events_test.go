// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package ratelimit

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/pkg/auth"
)

// TestRateLimitHandler_LimitedMethods pins which MCP methods consult the
// limiter, and with which key, and that a denied one gets the usual 429.
func TestRateLimitHandler_LimitedMethods(t *testing.T) {
	t.Parallel()

	tests := []struct {
		method  string
		name    string
		wantKey string // empty: the limiter must not be consulted
	}{
		{method: "tools/call", name: "echo", wantKey: "echo"},
		{method: "tools/call", name: "event:x", wantKey: "tool:event:x"},
		{method: "events/poll", name: "clock-tick", wantKey: "event:clock-tick"},
		{method: "events/stream", name: "clock-tick", wantKey: "event:clock-tick"},
		{method: "events/subscribe", name: "repo.push", wantKey: "event:repo.push"},
		{method: "events/list"},
		{method: "events/unsubscribe", name: "repo.push"},
	}

	for _, tt := range tests {
		t.Run(tt.method+" "+tt.name, func(t *testing.T) {
			t.Parallel()
			limited := tt.wantKey != ""

			recorder := &recordingLimiter{}
			req := withParsedMCPRequest(httptest.NewRequest(http.MethodPost, "/mcp", nil), tt.method, tt.name, 7)
			rateLimitHandler(recorder)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).
				ServeHTTP(httptest.NewRecorder(), req)
			if limited {
				assert.Equal(t, 1, recorder.calls, "limiter must be consulted once")
				assert.Equal(t, tt.wantKey, recorder.key, "limiter key")
			} else {
				assert.Zero(t, recorder.calls, "limiter must not be consulted")
			}

			deny := &dummyLimiter{decision: &Decision{Allowed: false, RetryAfter: 2 * time.Second}}
			nextCalled := false
			w := httptest.NewRecorder()
			rateLimitHandler(deny)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				nextCalled = true
				w.WriteHeader(http.StatusOK)
			})).ServeHTTP(w, req)

			if !limited {
				assert.True(t, nextCalled, "an unlimited method must reach the next handler")
				assert.Equal(t, http.StatusOK, w.Code)
				return
			}
			assert.False(t, nextCalled, "a denied request must not reach the next handler")
			assert.Equal(t, http.StatusTooManyRequests, w.Code)
			assert.Equal(t, "2", w.Header().Get("Retry-After"))
			var resp map[string]any
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
			assert.Equal(t, float64(7), resp["id"])
			assert.Equal(t, float64(CodeRateLimited), resp["error"].(map[string]any)["code"])
		})
	}
}

// rateLimitedCall is one call to the limiter, as a tool or as an event.
type rateLimitedCall struct {
	event bool
	name  string
}

func (c rateLimitedCall) allow(ctx context.Context, limiter Limiter, identity *auth.Identity) error {
	if c.event {
		return allowEvent(ctx, limiter, identity, c.name)
	}
	return Allow(ctx, limiter, identity, c.name)
}

// TestLimiter_EventKeyNamespace checks that a per-tool rule applies only to
// the tool it names: never to an event with the same name, and never to a
// tool whose name differs only by the "event:" or "tool:" key prefixes. The
// rule's Redis bucket stays named after the tool.
func TestLimiter_EventKeyNamespace(t *testing.T) {
	t.Parallel()

	alice := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Subject: "alice"}}
	tests := []struct {
		name    string
		rule    string          // tools[].name, with a one-token bucket
		perUser bool            // the rule's bucket is perUser instead of shared
		other   rateLimitedCall // must never spend the rule's bucket
		ruled   rateLimitedCall // the call the rule applies to
	}{
		{
			name:  "event with the name of a limited tool",
			rule:  "clock-tick",
			other: rateLimitedCall{event: true, name: "clock-tick"},
			ruled: rateLimitedCall{name: "clock-tick"},
		},
		{
			name:    "event with the name of a tool limited per user",
			rule:    "clock-tick",
			perUser: true,
			other:   rateLimitedCall{event: true, name: "clock-tick"},
			ruled:   rateLimitedCall{name: "clock-tick"},
		},
		{
			name:  "tool named like an event key",
			rule:  "event:x",
			other: rateLimitedCall{event: true, name: "x"},
			ruled: rateLimitedCall{name: "event:x"},
		},
		{
			name:  "tool named like an escaped tool key",
			rule:  "x",
			other: rateLimitedCall{name: "tool:x"},
			ruled: rateLimitedCall{name: "x"},
		},
		{
			name:  "rule for a tool named like an escaped tool key",
			rule:  "tool:x",
			other: rateLimitedCall{name: "x"},
			ruled: rateLimitedCall{name: "tool:x"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			client, _ := newTestClient(t)
			ctx := t.Context()
			bucket := &v1beta1.RateLimitBucket{MaxTokens: 1, RefillPeriod: metav1.Duration{Duration: time.Minute}}
			rule := v1beta1.ToolRateLimitConfig{Name: tt.rule, Shared: bucket}
			ruleKey := "thv:rl:{ns:srv}:shared:tool:" + tt.rule
			if tt.perUser {
				rule = v1beta1.ToolRateLimitConfig{Name: tt.rule, PerUser: bucket}
				ruleKey = "thv:rl:{ns:srv}:user-tool:" + tt.rule + ":alice"
			}
			l, err := NewLimiter(client, "ns", "srv", &v1beta1.RateLimitConfig{
				Tools: []v1beta1.ToolRateLimitConfig{rule},
			})
			require.NoError(t, err)

			for range 3 {
				require.NoError(t, tt.other.allow(ctx, l, alice), "the rule must not limit %+v", tt.other)
			}
			exists, err := client.Exists(ctx, ruleKey).Result()
			require.NoError(t, err)
			assert.Zero(t, exists, "%+v must not touch the rule's bucket", tt.other)

			require.NoError(t, tt.ruled.allow(ctx, l, alice))
			exists, err = client.Exists(ctx, ruleKey).Result()
			require.NoError(t, err)
			assert.Equal(t, int64(1), exists, "the rule's bucket must keep the tool's name")
			var limited *RateLimitedError
			assert.ErrorAs(t, tt.ruled.allow(ctx, l, alice), &limited, "the rule must limit %+v", tt.ruled)
		})
	}
}

// TestLimiter_EventsSpendServerBuckets checks that events count against the
// server-level shared and per-user buckets, together with tool calls.
func TestLimiter_EventsSpendServerBuckets(t *testing.T) {
	t.Parallel()

	twoTokens := &v1beta1.RateLimitBucket{MaxTokens: 2, RefillPeriod: metav1.Duration{Duration: time.Minute}}
	tests := []struct {
		name     string
		config   *v1beta1.RateLimitConfig
		identity *auth.Identity
	}{
		{name: "shared", config: &v1beta1.RateLimitConfig{Shared: twoTokens}},
		{
			name:     "per user",
			config:   &v1beta1.RateLimitConfig{PerUser: twoTokens},
			identity: &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Subject: "alice"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			client, _ := newTestClient(t)
			ctx := t.Context()
			l, err := NewLimiter(client, "ns", "srv", tt.config)
			require.NoError(t, err)

			require.NoError(t, allowEvent(ctx, l, tt.identity, "clock-tick"))
			require.NoError(t, allowEvent(ctx, l, tt.identity, "repo.push"))

			var limited *RateLimitedError
			assert.ErrorAs(t, allowEvent(ctx, l, tt.identity, "other"), &limited, "a third event must be limited")
			assert.ErrorAs(t, Allow(ctx, l, tt.identity, "echo"), &limited, "events and tools share the bucket")
		})
	}
}

// TestRateLimitObservability_EventCarriesNoToolName checks that an event
// named like a tool with a configured bucket is attributed neither on the span
// nor on the decisions metric: event names are client input with no
// configured bucket, so they must not become a label.
func TestRateLimitObservability_EventCarriesNoToolName(t *testing.T) {
	t.Parallel()
	client, _ := newTestClient(t)
	reader, meterProvider := newRateLimitMeterProvider()
	bucket := &v1beta1.RateLimitBucket{MaxTokens: 10, RefillPeriod: metav1.Duration{Duration: time.Minute}}
	l, err := newLimiter(client, "test-ns", "test-server", &v1beta1.RateLimitConfig{
		Shared: bucket,
		Tools:  []v1beta1.ToolRateLimitConfig{{Name: "search", Shared: bucket}},
	}, meterProvider)
	require.NoError(t, err)

	tracerProvider, recorder := newRateLimitTracerProvider(t)
	ctx, span := tracerProvider.Tracer("rate-limit-test").Start(t.Context(), "request")
	require.NoError(t, allowEvent(ctx, l, nil, "search"))
	span.End()

	spans := recorder.Ended()
	require.Len(t, spans, 1)
	attributes := spanAttributeMap(spans[0])
	assert.NotContains(t, attributes, "rate_limit.tool_name")
	assert.Equal(t, rateLimitDecisionAllowed, attributes["rate_limit.decision"])

	decisions := requireRateLimitMetric(t, collectRateLimitMetrics(t, reader), "toolhive_rate_limit_decisions")
	sum, ok := decisions.Data.(metricdata.Sum[int64])
	require.True(t, ok)
	require.Len(t, sum.DataPoints, 1, "only the server bucket must be spent")
	point := sum.DataPoints[0]
	assert.Equal(t, rateLimitOperationServer, stringAttributeMap(point.Attributes)["operation_type"])
	_, hasToolName := point.Attributes.Value(attribute.Key("tool_name"))
	assert.False(t, hasToolName)
}
