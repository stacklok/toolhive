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

// serverBudget is the maxTokens of the server-level buckets in the tests of
// the events' own buckets.
const serverBudget = 2

// rlKey returns the Redis key of the bucket suffix for the server ns/srv.
func rlKey(suffix string) string {
	return "thv:rl:{ns:srv}:" + suffix
}

// identityFor returns the identity of subject, or nil when it is empty.
func identityFor(subject string) *auth.Identity {
	if subject == "" {
		return nil
	}
	return &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Subject: subject}}
}

// spendServerBudget makes serverBudget requests as user, cycling through
// calls, which must all be allowed; then one more, which must get a 429 with
// a Retry-After, or be allowed too when unlimited.
func spendServerBudget(t *testing.T, l Limiter, user string, unlimited bool, calls ...rateLimitedCall) {
	t.Helper()
	ctx := t.Context()
	identity := identityFor(user)
	call := func(i int) (rateLimitedCall, error) {
		c := calls[i%len(calls)]
		return c, c.allow(ctx, l, identity)
	}

	for i := range serverBudget {
		c, err := call(i)
		require.NoError(t, err, "request %d of %+v by %q must be within its budget", i+1, c, user)
	}
	c, err := call(serverBudget)
	if unlimited {
		require.NoError(t, err, "%+v by %q must not be limited", c, user)
		return
	}
	var limited *RateLimitedError
	require.ErrorAs(t, err, &limited, "%+v by %q must be limited after its budget", c, user)
	assert.Positive(t, limited.RetryAfter, "a 429 must carry a Retry-After")
}

// TestLimiter_EventsHaveOwnServerBuckets checks that events and tool calls get
// separate server-level shared and per-user buckets, both with the configured
// limits: exhausting one kind never blocks the other, each kind still gets a
// 429 after its own budget, and tool calls keep the Redis keys they had before
// events were limited.
func TestLimiter_EventsHaveOwnServerBuckets(t *testing.T) {
	t.Parallel()

	budget := &v1beta1.RateLimitBucket{MaxTokens: serverBudget, RefillPeriod: metav1.Duration{Duration: time.Minute}}
	events := []rateLimitedCall{{event: true, name: "clock-tick"}, {event: true, name: "repo.push"}}
	tools := []rateLimitedCall{{name: "echo"}, {name: "search"}}
	tests := []struct {
		name      string
		config    *v1beta1.RateLimitConfig
		users     []string // subjects making requests; "" is unauthenticated
		unlimited bool     // no bucket applies to these users
		eventKeys []string // Redis keys the events of all users create
		toolKeys  []string // Redis keys the tool calls of all users create
	}{
		{
			name:      "shared only",
			config:    &v1beta1.RateLimitConfig{Shared: budget},
			users:     []string{"alice"},
			eventKeys: []string{rlKey("shared:events")},
			toolKeys:  []string{rlKey("shared")},
		},
		{
			name:      "per user only",
			config:    &v1beta1.RateLimitConfig{PerUser: budget},
			users:     []string{"alice", "bob"},
			eventKeys: []string{rlKey("user-event:alice"), rlKey("user-event:bob")},
			toolKeys:  []string{rlKey("user:alice"), rlKey("user:bob")},
		},
		{
			name:      "per user only, unauthenticated",
			config:    &v1beta1.RateLimitConfig{PerUser: budget},
			users:     []string{""},
			unlimited: true,
		},
		{
			name:      "shared and per user",
			config:    &v1beta1.RateLimitConfig{Shared: budget, PerUser: budget},
			users:     []string{"alice"},
			eventKeys: []string{rlKey("shared:events"), rlKey("user-event:alice")},
			toolKeys:  []string{rlKey("shared"), rlKey("user:alice")},
		},
	}

	for _, tt := range tests {
		for _, eventsFirst := range []bool{true, false} {
			order := "tools first"
			if eventsFirst {
				order = "events first"
			}
			t.Run(tt.name+", "+order, func(t *testing.T) {
				t.Parallel()
				client, mr := newTestClient(t)
				l, err := NewLimiter(client, "ns", "srv", tt.config)
				require.NoError(t, err)

				var wantKeys []string
				for _, event := range []bool{eventsFirst, !eventsFirst} {
					kind, calls, keys := "tool calls", tools, tt.toolKeys
					if event {
						kind, calls, keys = "events", events, tt.eventKeys
					}
					for _, user := range tt.users {
						spendServerBudget(t, l, user, tt.unlimited, calls...)
					}
					wantKeys = append(wantKeys, keys...)
					assert.ElementsMatch(t, wantKeys, mr.Keys(), "Redis keys after the %s", kind)
				}
			})
		}
	}
}

// TestLimiter_EventIgnoresToolRuleWithServerLimits checks that a tools[] entry
// named like an event never limits that event when server-level limits are
// configured too: the event spends only the events' own buckets.
func TestLimiter_EventIgnoresToolRuleWithServerLimits(t *testing.T) {
	t.Parallel()
	client, mr := newTestClient(t)
	budget := &v1beta1.RateLimitBucket{MaxTokens: serverBudget, RefillPeriod: metav1.Duration{Duration: time.Minute}}
	oneToken := &v1beta1.RateLimitBucket{MaxTokens: 1, RefillPeriod: metav1.Duration{Duration: time.Minute}}
	l, err := NewLimiter(client, "ns", "srv", &v1beta1.RateLimitConfig{
		Shared:  budget,
		PerUser: budget,
		Tools:   []v1beta1.ToolRateLimitConfig{{Name: "clock-tick", Shared: oneToken, PerUser: oneToken}},
	})
	require.NoError(t, err)

	// The one-token rule would deny the second event if it applied.
	spendServerBudget(t, l, "alice", false, rateLimitedCall{event: true, name: "clock-tick"})
	assert.ElementsMatch(t, []string{rlKey("shared:events"), rlKey("user-event:alice")}, mr.Keys())
}

// TestLimiter_EventAndToolUserKeysDoNotCollide checks that the per-user
// buckets of events ("user-event:") and tool calls ("user:") stay apart for
// user IDs that contain ":" or look like a key prefix: every user and kind
// gets a one-token budget of its own.
func TestLimiter_EventAndToolUserKeysDoNotCollide(t *testing.T) {
	t.Parallel()
	client, mr := newTestClient(t)
	ctx := t.Context()
	oneToken := &v1beta1.RateLimitBucket{MaxTokens: 1, RefillPeriod: metav1.Duration{Duration: time.Minute}}
	l, err := NewLimiter(client, "ns", "srv", &v1beta1.RateLimitConfig{PerUser: oneToken})
	require.NoError(t, err)

	users := []string{"x", "event:x", "-event:x", "user:x", "user-event:x", "tool:x", "a:b", "event:"}
	calls := []rateLimitedCall{{event: true, name: "clock-tick"}, {name: "echo"}}

	var wantKeys []string
	for _, user := range users {
		for _, c := range calls {
			require.NoError(t, c.allow(ctx, l, identityFor(user)), "first %+v by %q must be allowed", c, user)
		}
		wantKeys = append(wantKeys, rlKey("user-event:"+user), rlKey("user:"+user))
	}
	assert.ElementsMatch(t, wantKeys, mr.Keys())

	for _, user := range users {
		for _, c := range calls {
			var limited *RateLimitedError
			assert.ErrorAs(t, c.allow(ctx, l, identityFor(user)), &limited, "second %+v by %q must be limited", c, user)
		}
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
