// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive-core/audit/audittest"
	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/mcp"
)

const (
	// builderTestIssuer is the issuer the test resolver puts on its actors.
	builderTestIssuer = "https://issuer.example.com"
	// builderTestToken is the bearer token of the test identity. The
	// conformance checks mark it secret.
	builderTestToken = "test-bearer-token-5f1c"
	// builderTestRequestID is the request id an embedder's outer middleware
	// stores in the request context.
	builderTestRequestID = "req-0001"
)

// builderTestIdentity returns an authenticated caller whose claims carry every
// attribute identity mode would write to subjects, so a test can tell that
// builder mode writes none of them.
func builderTestIdentity() *auth.Identity {
	return &auth.Identity{
		PrincipalInfo: auth.PrincipalInfo{
			Subject: "user-123",
			Name:    "Jane Doe",
			Email:   "jane@example.com",
			Claims: jwt.MapClaims{
				"sub":            "user-123",
				"client_name":    "mcp-client",
				"client_version": "1.0.0",
			},
		},
		Token: builderTestToken,
	}
}

// userResolver maps the request's identity to a user actor keyed on its
// subject.
func userResolver(ctx context.Context) (coreaudit.Actor, bool) {
	identity, ok := auth.IdentityFromContext(ctx)
	if !ok {
		return coreaudit.Actor{}, false
	}
	return coreaudit.NewUserActor(identity.Subject, builderTestIssuer), true
}

// wantUserSubjects are the subjects of an event built for userResolver's actor
// of builderTestIdentity.
var wantUserSubjects = map[string]any{
	coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindUser),
	SubjectKeyUserID:                  "user-123",
	coreaudit.SubjectKeyIssuer:        builderTestIssuer,
}

// innerAuthAs stands in for an auth middleware running inside the audit
// middleware, as in the vMCP: it attaches identity with auth.WithIdentity,
// which also fills the auditor's IdentityHolder.
func innerAuthAs(identity *auth.Identity) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(auth.WithIdentity(r.Context(), identity)))
		})
	}
}

// refuseWith stands in for a check inside the audit middleware that refuses
// the request: it marks it with reason and answers status.
func refuseWith(status int, reason string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mcp.MarkDenied(r.Context(), reason)
		w.WriteHeader(status)
	})
}

// newHandlerLogger returns a logger built on toolhive-core's audit handler
// middleware, writing to the returned buffer, as an embedder's audit logger is.
func newHandlerLogger() (*slog.Logger, *syncBuffer) {
	buf := &syncBuffer{}
	return slog.New(coreaudit.HandlerMiddleware(coreaudit.WithWriter(buf))(slog.DiscardHandler)), buf
}

// newBuilderAuditor returns an Auditor in builder mode with resolver, writing
// to the returned buffer.
func newBuilderAuditor(t *testing.T, cfg *Config, resolver coreaudit.ActorResolver, opts ...Option) (*Auditor, *syncBuffer) {
	t.Helper()
	logger, buf := newHandlerLogger()
	opts = append([]Option{WithLogger(logger), WithActorResolver(resolver)}, opts...)
	auditor, err := NewAuditorWithTransport(cfg, "streamable-http", opts...)
	require.NoError(t, err)
	return auditor, buf
}

// serveBuilder sends req through auditor wrapping handler, with the test
// request id in its context, and returns the response.
func serveBuilder(auditor *Auditor, handler http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req = req.WithContext(coreaudit.ContextWithRequestID(req.Context(), builderTestRequestID))
	auditor.Middleware(handler).ServeHTTP(rec, req)
	return rec
}

// decodeLines parses the newline-delimited JSON audit lines in s.
func decodeLines(t *testing.T, s string) []map[string]any {
	t.Helper()
	return decodeAuditEvents(t, bytes.NewBufferString(s))
}

// eventExtra returns the metadata.extra of a decoded event.
func eventExtra(t *testing.T, event map[string]any) map[string]any {
	t.Helper()
	metadata, ok := event["metadata"].(map[string]any)
	require.True(t, ok, "event has no metadata: %v", event)
	extra, ok := metadata["extra"].(map[string]any)
	require.True(t, ok, "event has no metadata.extra: %v", event)
	return extra
}

// eventMap returns the named object member of a decoded event.
func eventMap(t *testing.T, event map[string]any, key string) map[string]any {
	t.Helper()
	m, ok := event[key].(map[string]any)
	require.True(t, ok, "event has no %s object: %v", key, event)
	return m
}

func TestAuditor_BuilderModeSubjectsFromActor(t *testing.T) {
	t.Parallel()

	auditor, buf := newBuilderAuditor(t, &Config{Component: "test"}, userResolver)
	handler := innerAuthAs(builderTestIdentity())(mcp.ParsingMiddleware(statusHandler(http.StatusOK)))
	rec := serveBuilder(auditor, handler, newToolsCallRequest())
	require.Equal(t, http.StatusOK, rec.Code)

	event := requireOneEvent(t, decodeLines(t, buf.String()))
	assert.Equal(t, EventTypeMCPToolCall, event["type"])
	assert.Equal(t, OutcomeSuccess, event["outcome"])
	assert.Equal(t, wantUserSubjects, event["subjects"],
		"the actor keys come only from the Actor; no user, client_name or client_version from the identity")
	assert.Equal(t, map[string]any{
		TargetKeyType:         TargetTypeTool,
		coreaudit.TargetKeyID: "target_tool",
		TargetKeyName:         "target_tool",
		TargetKeyEndpoint:     "/mcp",
		TargetKeyMethod:       "tools/call",
	}, event["target"])
	assert.Equal(t, SourceTypeNetwork, eventMap(t, event, "source")["type"])

	extra := eventExtra(t, event)
	assert.InDelta(t, coreaudit.SchemaVersion, extra[coreaudit.MetadataExtraKeySchemaVersion], 0)
	assert.Equal(t, builderTestRequestID, extra[MetadataExtraKeyRequestID])
	assert.Equal(t, "http", extra[MetadataExtraKeyTransport], "identity mode's extra keys are kept")
	assert.Contains(t, extra, MetadataExtraKeyDuration)
}

func TestAuditor_ResolverIsOnlyActorSource(t *testing.T) {
	t.Parallel()

	// outerActor stands in for an Actor that a middleware outside the
	// auditor stored in the context.
	outerActor := coreaudit.NewUserActor("outer-user", "https://outer.example.com")

	tests := []struct {
		name         string
		resolver     coreaudit.ActorResolver
		wantSubjects map[string]any // nil: no event
	}{
		{
			name:         "the resolver's actor wins over the context's",
			resolver:     userResolver,
			wantSubjects: wantUserSubjects,
		},
		{
			name:     "a resolver that finds no actor writes no event",
			resolver: func(context.Context) (coreaudit.Actor, bool) { return coreaudit.Actor{}, false },
		},
		{
			name:     "coreaudit.ContextActorResolver returns the context's actor",
			resolver: coreaudit.ContextActorResolver,
			wantSubjects: map[string]any{
				coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindUser),
				SubjectKeyUserID:                  "outer-user",
				coreaudit.SubjectKeyIssuer:        "https://outer.example.com",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			auditor, buf := newBuilderAuditor(t, &Config{Component: "test"}, tt.resolver)
			req := newToolsCallRequest()
			req = req.WithContext(coreaudit.ContextWithActor(req.Context(), outerActor))
			serveBuilder(auditor, innerAuthAs(builderTestIdentity())(statusHandler(http.StatusOK)), req)

			if tt.wantSubjects == nil {
				assert.Empty(t, buf.String())
				return
			}
			assert.Equal(t, tt.wantSubjects, requireOneEvent(t, decodeLines(t, buf.String()))["subjects"])
		})
	}
}

// panickingTestResolver is a named resolver so the panic test can find it in
// the logged stack trace.
func panickingTestResolver(context.Context) (coreaudit.Actor, bool) {
	panic("resolver boom")
}

// TestAuditor_ActorResolverPanicOrInvalidActor installs a global slog default
// to read the resolver's panic log, so it does not run in parallel.
//
//nolint:paralleltest // installs a global slog default
func TestAuditor_ActorResolverPanicOrInvalidActor(t *testing.T) {
	var logs syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	tests := []struct {
		name      string
		resolver  coreaudit.ActorResolver
		wantPanic bool
	}{
		{name: "resolver panics", resolver: panickingTestResolver, wantPanic: true},
		{
			name:     "zero Actor reported as found",
			resolver: func(context.Context) (coreaudit.Actor, bool) { return coreaudit.Actor{}, true },
		},
		{
			name: "user Actor with no user id reported as found",
			resolver: func(context.Context) (coreaudit.Actor, bool) {
				return coreaudit.NewUserActor("", builderTestIssuer), true
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auditor, buf := newBuilderAuditor(t, &Config{Component: "test"}, tt.resolver)
			served := false
			handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				served = true
				w.WriteHeader(http.StatusOK)
			})
			rec := serveBuilder(auditor, innerAuthAs(builderTestIdentity())(handler), newToolsCallRequest())

			assert.True(t, served, "the request is served")
			assert.Equal(t, http.StatusOK, rec.Code)
			assert.Empty(t, buf.String(), "a request with no actor writes no event")
		})
	}

	var entry map[string]any
	require.NoError(t, json.Unmarshal([]byte(strings.SplitN(logs.String(), "\n", 2)[0]), &entry),
		"log output: %s", logs.String())
	assert.Equal(t, "audit actor resolver panicked; event has no actor", entry["msg"])
	assert.Equal(t, EventTypeHTTPRequest, entry["event_type"])
	assert.Equal(t, "resolver boom", entry["panic"])
	assert.Contains(t, entry["stack"], "panickingTestResolver")
}

func TestAuditor_EnricherCannotSetActorKeys(t *testing.T) {
	t.Parallel()

	enricher := func(context.Context) map[string]string {
		return map[string]string{
			SubjectKeyUserID:                  "forged-user",
			coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindServiceAccount),
			coreaudit.SubjectKeyIssuer:        "https://forged.example.com",
			SubjectKeyUser:                    "Forged Name",
			"tenant":                          "tenant-a",
		}
	}
	auditor, buf := newBuilderAuditor(t, &Config{Component: "test"}, userResolver, WithSubjectEnricher(enricher))
	serveBuilder(auditor, innerAuthAs(builderTestIdentity())(statusHandler(http.StatusOK)), newToolsCallRequest())

	want := map[string]any{"tenant": "tenant-a"}
	for k, v := range wantUserSubjects {
		want[k] = v
	}
	assert.Equal(t, want, requireOneEvent(t, decodeLines(t, buf.String()))["subjects"],
		"the enricher adds its own keys and cannot set or override an actor key")
}

func TestAuditor_BuilderAddsConfiguredClaimsWithoutReplacingActor(t *testing.T) {
	t.Parallel()

	cfg := &Config{AdditionalSubjectClaims: []string{"tenant_id", "issuer", "token_fingerprint"}}
	auditor, buf := newBuilderAuditor(t, cfg, userResolver)
	identity := builderTestIdentity()
	identity.Claims["tenant_id"] = "acme"
	identity.Claims["issuer"] = "ignored"
	identity.Claims["token_fingerprint"] = "ignored"
	serveBuilder(auditor, innerAuthAs(identity)(statusHandler(http.StatusOK)), newToolsCallRequest())

	want := maps.Clone(wantUserSubjects)
	want["tenant_id"] = "acme"
	assert.Equal(t, want, requireOneEvent(t, decodeLines(t, buf.String()))["subjects"])
}

func TestAuditor_BuilderModeApplicationErrorIsFailure(t *testing.T) {
	t.Parallel()

	auditor, buf := newBuilderAuditor(t, &Config{Component: "test"}, userResolver)
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"backend failed"}}`))
	})
	serveBuilder(auditor, innerAuthAs(builderTestIdentity())(mcp.ParsingMiddleware(handler)), newToolsCallRequest())

	event := requireOneEvent(t, decodeLines(t, buf.String()))
	assert.Equal(t, OutcomeFailure, event["outcome"], "the closed outcome set has no application_error")
	extra := eventExtra(t, event)
	assert.Equal(t, OutcomeApplicationError, extra[coreaudit.MetadataExtraKeyReason])
	assert.InDelta(t, -32603, extra["jsonrpc_error_code"], 0)
	assert.Equal(t, "backend failed", extra["jsonrpc_error_message"])
}

func TestAuditor_BuilderModeDelegationChain(t *testing.T) {
	t.Parallel()

	// 50 hops whose issuer and subject are each near the builder's 256-byte
	// cap, so the 40 recorded hops do not fit in one line.
	const depth, hops = 40, 50
	subs := make([]string, hops)
	for i := range subs {
		subs[i] = fmt.Sprintf("agent-%02d-%s", i, strings.Repeat("s", 200))
	}
	act := nestedActClaim(subs...)
	for node := act; node != nil; node, _ = node["act"].(map[string]any) {
		node["iss"] = "https://issuer.example.com/" + strings.Repeat("i", 200)
	}
	identity := builderTestIdentity()
	identity.Claims = jwt.MapClaims{"sub": "user-123", "act": act}

	maxDepth := depth
	auditor, buf := newBuilderAuditor(t, &Config{Component: "test", MaxDelegationDepth: &maxDepth}, userResolver)
	serveBuilder(auditor, innerAuthAs(identity)(statusHandler(http.StatusOK)), newToolsCallRequest())

	events := decodeLines(t, buf.String())
	require.Greater(t, len(events), 1, "a chain that does not fit in one line is split across continuation events")
	firstID := events[0]["audit_id"]
	var gotSubs []string
	for i, event := range events {
		extra := eventExtra(t, event)
		assert.InDelta(t, i+1, extra[coreaudit.MetadataExtraKeyPart], 0)
		assert.InDelta(t, len(events), extra[coreaudit.MetadataExtraKeyParts], 0)
		if i > 0 {
			assert.Equal(t, firstID, extra[coreaudit.MetadataExtraKeyCause], "a continuation points at the first event")
		}
		assert.Equal(t, wantUserSubjects, event["subjects"], "every event of the set repeats the actor")
		delegation := eventMap(t, event, "delegation")
		assert.Equal(t, true, delegation["truncated"])
		assert.InDelta(t, hops-depth, delegation["omitted"], 0)
		chain, ok := delegation["chain"].([]any)
		require.True(t, ok)
		for _, hop := range chain {
			hopMap, ok := hop.(map[string]any)
			require.True(t, ok)
			sub, _ := hopMap["sub"].(string)
			gotSubs = append(gotSubs, sub)
		}
	}
	require.Len(t, gotSubs, depth, "the chain is capped at the configured depth, each hop in exactly one event")
	for i, sub := range gotSubs {
		assert.True(t, strings.HasPrefix(sub, fmt.Sprintf("agent-%02d-", i)), "hop %d out of order: %s", i, sub)
	}
}

// builderLegacyTypes are the event types ToolHive shipped before the
// <area>.<resource>.<verb> naming rule; the conformance checks accept them.
var builderLegacyTypes = []string{
	EventTypeMCPInitialize, EventTypeSSEConnection, EventTypeMCPToolCall, EventTypeMCPToolsList,
	EventTypeMCPResourceRead, EventTypeMCPResourcesList, EventTypeMCPPromptGet, EventTypeMCPPromptsList,
	EventTypeMCPNotification, EventTypeMCPPing, EventTypeMCPLogging, EventTypeMCPCompletion,
	EventTypeMCPRootsListChanged, EventTypeMCPRequest, EventTypeHTTPRequest,
	EventTypeWorkflowStarted, EventTypeWorkflowCompleted, EventTypeWorkflowFailed, EventTypeWorkflowTimedOut,
	EventTypeWorkflowStepStarted, EventTypeWorkflowStepCompleted, EventTypeWorkflowStepFailed,
	EventTypeWorkflowStepSkipped,
}

// newBuilderChecker returns the conformance checker for ToolHive's auditors:
// its shipped types are legacy, and the test token must never appear.
func newBuilderChecker() *audittest.Checker {
	return audittest.NewChecker(
		audittest.WithLegacyTypes(builderLegacyTypes...),
		audittest.WithSecrets(builderTestToken),
	)
}

// mcpRequest returns a POST of a JSON-RPC request for method with params.
func mcpRequest(method, params string) *http.Request {
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":%q`, method)
	if params != "" {
		body += `,"params":` + params
	}
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body+"}"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+builderTestToken)
	return req
}

func TestAuditor_Conformance(t *testing.T) {
	t.Parallel()

	auditor, buf := newBuilderAuditor(t, &Config{
		Component:           "test",
		IncludeRequestData:  true,
		IncludeResponseData: true,
		MaxDataSize:         4096,
	}, userResolver)
	authed := innerAuthAs(builderTestIdentity())

	// Every MCP event type, built for the resolved actor.
	methods := []struct{ method, params string }{
		{"initialize", `{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}`},
		{"tools/call", `{"name":"target_tool","arguments":{}}`},
		{"tools/list", ""},
		{"resources/read", `{"uri":"file:///data"}`},
		{"resources/list", ""},
		{"prompts/get", `{"name":"greeting"}`},
		{"prompts/list", ""},
		{"notifications/message", `{"level":"info","data":"x"}`},
		{"ping", ""},
		{"logging/setLevel", `{"level":"info"}`},
		{"completion/complete", `{"ref":{"type":"ref/prompt","name":"greeting"},"argument":{"name":"a","value":"b"}}`},
		{"notifications/roots/list_changed", ""},
		{"tasks/list", ""},
	}
	for _, m := range methods {
		serveBuilder(auditor, authed(mcp.ParsingMiddleware(statusHandler(http.StatusOK))), mcpRequest(m.method, m.params))
	}
	// A non-MCP request, a stream open, an application error, a backend 403,
	// a marked refusal with and without an actor, and a 5xx with no identity.
	serveBuilder(auditor, authed(statusHandler(http.StatusOK)), httptest.NewRequest(http.MethodGet, "/health", nil))
	serveBuilder(auditor, authed(statusHandler(http.StatusOK)), newStreamOpenRequest())
	serveBuilder(auditor, authed(mcp.ParsingMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"failed"}}`))
	}))), mcpRequest("tools/call", `{"name":"target_tool","arguments":{}}`))
	serveBuilder(auditor, authed(statusHandler(http.StatusForbidden)), mcpRequest("tools/list", ""))
	serveBuilder(auditor, authed(refuseWith(http.StatusForbidden, mcp.DenialReasonPolicyDenied)), mcpRequest("tools/list", ""))
	serveBuilder(auditor, refuseWith(http.StatusUnauthorized, mcp.DenialReasonInvalidToken), mcpRequest("tools/list", ""))
	serveBuilder(auditor, statusHandler(http.StatusBadGateway), mcpRequest("tools/list", ""))

	types := map[any]bool{}
	for _, e := range decodeLines(t, buf.String()) {
		types[e["type"]] = true
	}
	for _, want := range []string{
		EventTypeMCPInitialize, EventTypeMCPToolCall, EventTypeMCPToolsList, EventTypeMCPResourceRead,
		EventTypeMCPResourcesList, EventTypeMCPPromptGet, EventTypeMCPPromptsList, EventTypeMCPNotification,
		EventTypeMCPPing, EventTypeMCPLogging, EventTypeMCPCompletion, EventTypeMCPRootsListChanged,
		EventTypeMCPRequest, EventTypeHTTPRequest, EventTypeSSEConnection,
	} {
		assert.True(t, types[want], "no %s event was written", want)
	}
	newBuilderChecker().AssertConforms(t, []byte(buf.String()))
}

func TestWorkflowAuditor_Conformance(t *testing.T) {
	t.Parallel()

	logger, buf := newHandlerLogger()
	auditor, err := NewWorkflowAuditor(&Config{IncludeRequestData: true, IncludeResponseData: true},
		WithLogger(logger), WithActorResolver(userResolver))
	require.NoError(t, err)

	ctx := coreaudit.ContextWithRequestID(auth.WithIdentity(t.Context(), builderTestIdentity()), builderTestRequestID)
	logEveryWorkflowEvent(ctx, auditor)

	assert.Len(t, decodeLines(t, buf.String()), 8, "one event per workflow event type")
	newBuilderChecker().AssertConforms(t, []byte(buf.String()))
}

func TestWorkflowAuditor_BuilderModeActor(t *testing.T) {
	t.Parallel()

	logger, buf := newHandlerLogger()
	auditor, err := NewWorkflowAuditor(&Config{}, WithLogger(logger), WithActorResolver(userResolver))
	require.NoError(t, err)

	ctx := auth.WithIdentity(t.Context(), builderTestIdentity())
	auditor.LogStepStarted(ctx, "wf-1", "step-1", "tool", "be1.echo")
	auditor.LogWorkflowCompleted(ctx, "wf-1", "workflow", time.Second, 1, nil)
	// No identity: the resolver finds no actor, so no event is written.
	auditor.LogStepStarted(t.Context(), "wf-2", "step-1", "tool", "be1.echo")

	events := decodeLines(t, buf.String())
	require.Len(t, events, 2)
	for _, event := range events {
		assert.Equal(t, wantUserSubjects, event["subjects"], "subjects are the resolved actor's, with no user: anonymous")
		assert.Equal(t, SourceTypeLocal, eventMap(t, event, "source")["type"], "workflow events keep their local source")
	}
	step := eventMap(t, events[0], "target")
	assert.Equal(t, "step-1", step[coreaudit.TargetKeyID])
	assert.Equal(t, "wf-1", step[TargetKeyWorkflowID])
	assert.Equal(t, "be1.echo", step[TargetKeyToolName])
	workflow := eventMap(t, events[1], "target")
	assert.Equal(t, "wf-1", workflow[coreaudit.TargetKeyID])
	assert.Equal(t, "workflow", workflow[TargetKeyWorkflowName])
}

func TestAuditor_UnauthenticatedRefusalIsAnonymous(t *testing.T) {
	t.Parallel()

	validator, err := auth.NewTokenValidator(t.Context(), auth.TokenValidatorConfig{
		Issuer:  builderTestIssuer,
		JWKSURL: builderTestIssuer + "/jwks", // never fetched: the request has no token
	})
	require.NoError(t, err)
	auditor, buf := newBuilderAuditor(t, &Config{Component: "test"}, userResolver)
	req := newToolsCallRequest()
	req.RemoteAddr = "203.0.113.7:4711"
	rec := serveBuilder(auditor, validator.Middleware(statusHandler(http.StatusOK)), req)
	require.Equal(t, http.StatusUnauthorized, rec.Code)

	event := requireOneEvent(t, decodeLines(t, buf.String()))
	assert.Equal(t, OutcomeDenied, event["outcome"])
	assert.Equal(t, map[string]any{
		coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous),
	}, event["subjects"], "an anonymous actor has no user_id")
	extra := eventExtra(t, event)
	assert.Equal(t, mcp.DenialReasonInvalidToken, extra[coreaudit.MetadataExtraKeyReason])
	assert.NotContains(t, extra, MetadataExtraKeyDenialReason, "builder mode records the reason, not denial_reason")
	source := eventMap(t, event, "source")
	assert.Equal(t, SourceTypeLocal, source["type"], "a refusal never records the client's address")
	assert.NotEqual(t, "203.0.113.7", source["value"])
}

func TestAuditor_BackendForbiddenIsNotARefusal(t *testing.T) {
	t.Parallel()

	for _, withLimiter := range []bool{false, true} {
		t.Run(fmt.Sprintf("limiter=%t", withLimiter), func(t *testing.T) {
			t.Parallel()

			auditor, buf := newBuilderAuditorWithLimiter(t, userResolver, withLimiter)
			for range 3 {
				req := newToolsCallRequest()
				req.RemoteAddr = "203.0.113.7:4711"
				serveBuilder(auditor, innerAuthAs(builderTestIdentity())(statusHandler(http.StatusForbidden)), req)
			}
			assertBackendForbiddenEvents(t, decodeLines(t, buf.String()))
		})
	}
}

// assertBackendForbiddenEvents asserts that each of three backend 403s was
// recorded as a denied call, not a refusal.
func assertBackendForbiddenEvents(t *testing.T, events []map[string]any) {
	t.Helper()
	require.Len(t, events, 3, "a call that reached the backend is recorded every time")
	for _, event := range events {
		assert.Equal(t, OutcomeDenied, event["outcome"])
		assert.Equal(t, wantUserSubjects, event["subjects"])
		source := eventMap(t, event, "source")
		assert.Equal(t, SourceTypeNetwork, source["type"], "the backend's answer keeps the network source")
		assert.Equal(t, "203.0.113.7", source["value"])
		assert.NotContains(t, eventExtra(t, event), coreaudit.MetadataExtraKeyReason)
	}
}

func TestAuditor_UnauthenticatedErrorAlwaysWritten(t *testing.T) {
	t.Parallel()

	for _, withLimiter := range []bool{false, true} {
		t.Run(fmt.Sprintf("limiter=%t", withLimiter), func(t *testing.T) {
			t.Parallel()

			auditor, buf := newBuilderAuditorWithLimiter(t, userResolver, withLimiter)
			// A flood of unauthenticated refusals spends the limiter's
			// anonymous budget for the minute.
			flood := coreaudit.AnonymousRefusalBudget + 20
			for range flood {
				serveBuilder(auditor, refuseWith(http.StatusUnauthorized, mcp.DenialReasonInvalidToken), newToolsCallRequest())
			}
			serveBuilder(auditor, statusHandler(http.StatusServiceUnavailable), newToolsCallRequest())

			var errors []map[string]any
			refusals := 0
			for _, event := range decodeLines(t, buf.String()) {
				if event["outcome"] == OutcomeError {
					errors = append(errors, event)
				} else {
					refusals++
				}
			}
			if withLimiter {
				assert.Positive(t, refusals)
				assert.Less(t, refusals, flood, "the limiter bounds the refusals")
			} else {
				assert.Equal(t, flood, refusals, "without a limiter every refusal is written")
			}
			event := requireOneEvent(t, errors)
			assert.Equal(t, map[string]any{
				coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous),
			}, event["subjects"], "the service failed before it could verify the caller")
		})
	}
}

func TestAuditor_AuthenticatedRefusalsSummarised(t *testing.T) {
	t.Parallel()

	logger, buf := newHandlerLogger()
	limiter := coreaudit.NewRefusalLimiter(logger, "test")
	closeLimiter := sync.OnceValue(limiter.Close)
	t.Cleanup(func() { _ = closeLimiter() })
	auditor, err := NewAuditorWithTransport(&Config{Component: "test"}, "streamable-http",
		WithLogger(logger), WithActorResolver(userResolver), WithRefusalLimiter(limiter))
	require.NoError(t, err)

	for range 20 {
		serveBuilder(auditor, innerAuthAs(builderTestIdentity())(refuseWith(http.StatusForbidden, mcp.DenialReasonPolicyDenied)),
			newToolsCallRequest())
	}
	first := requireOneEvent(t, decodeLines(t, buf.String()))
	assert.Equal(t, OutcomeDenied, first["outcome"])
	assert.Equal(t, mcp.DenialReasonPolicyDenied, eventExtra(t, first)[coreaudit.MetadataExtraKeyReason])

	require.NoError(t, closeLimiter())
	events := decodeLines(t, buf.String())
	require.Len(t, events, 2, "closing the limiter writes the summary of the open window")
	summary := events[1]
	assert.Equal(t, first["type"], summary["type"])
	assert.Equal(t, wantUserSubjects, summary["subjects"])
	assert.InDelta(t, 19, eventExtra(t, summary)[coreaudit.MetadataExtraKeySuppressed], 0)
	newBuilderChecker().AssertConforms(t, []byte(buf.String()))
}

func TestNewAuditor_RefusalLimiterNeedsActorResolver(t *testing.T) {
	t.Parallel()

	limiter := coreaudit.NewRefusalLimiter(slog.New(slog.DiscardHandler), "test")
	t.Cleanup(func() { _ = limiter.Close() })

	_, err := NewAuditorWithTransport(&Config{Component: "test"}, "streamable-http", WithRefusalLimiter(limiter))
	require.ErrorContains(t, err, "WithActorResolver")

	// The workflow auditor writes no refusals and ignores the limiter.
	_, err = NewWorkflowAuditor(&Config{}, WithRefusalLimiter(limiter))
	require.NoError(t, err)
}

// newBuilderAuditorWithLimiter returns an Auditor in builder mode writing to
// the returned buffer, with a refusal limiter on the same logger when
// withLimiter is set. The limiter is closed when the test ends.
func newBuilderAuditorWithLimiter(t *testing.T, resolver coreaudit.ActorResolver, withLimiter bool) (*Auditor, *syncBuffer) {
	t.Helper()
	logger, buf := newHandlerLogger()
	opts := []Option{WithLogger(logger), WithActorResolver(resolver)}
	if withLimiter {
		limiter := coreaudit.NewRefusalLimiter(logger, "test")
		t.Cleanup(func() { _ = limiter.Close() })
		opts = append(opts, WithRefusalLimiter(limiter))
	}
	auditor, err := NewAuditorWithTransport(&Config{Component: "test"}, "streamable-http", opts...)
	require.NoError(t, err)
	return auditor, buf
}

// TestAuditor_UnresolvedActorCounted swaps the global meter provider, which the
// event builder reads when the auditor is built, so it does not run in
// parallel.
//
//nolint:paralleltest // installs a global meter provider
func TestAuditor_UnresolvedActorCounted(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	prev := otel.GetMeterProvider()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	t.Cleanup(func() { otel.SetMeterProvider(prev) })

	noActor := func(context.Context) (coreaudit.Actor, bool) { return coreaudit.Actor{}, false }
	auditor, buf := newBuilderAuditor(t, &Config{Component: "test"}, noActor)
	// A 5xx is written for an anonymous actor only when there is no identity:
	// an authenticated caller the resolver cannot name is still a defect.
	for _, status := range []int{http.StatusOK, http.StatusBadGateway} {
		rec := serveBuilder(auditor, innerAuthAs(builderTestIdentity())(statusHandler(status)), newToolsCallRequest())
		assert.Equal(t, status, rec.Code, "the request is served")
	}

	assert.Empty(t, buf.String(), "no event is written")
	assert.Equal(t, int64(2), eventErrorCount(t, reader, "no_actor"))
}

// eventErrorCount returns the value of toolhive-core's event builder error
// counter for reason.
func eventErrorCount(t *testing.T, reader sdkmetric.Reader, reason string) int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != coreaudit.EventErrorsMetricName {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			require.True(t, ok)
			for _, dp := range sum.DataPoints {
				if v, ok := dp.Attributes.Value("reason"); ok && v.AsString() == reason {
					return dp.Value
				}
			}
		}
	}
	return 0
}

func TestAuditor_BuilderModeHandlerPanicWithoutIdentity(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		panicValue  any
		wantOutcome string // "": no event
	}{
		{
			name:        "a handler panic is an anonymous error: the service failed before it verified the caller",
			panicValue:  "unexpected boom",
			wantOutcome: OutcomeError,
		},
		{
			name:       "an aborted response is a failure, which an anonymous actor cannot have",
			panicValue: http.ErrAbortHandler,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			auditor, buf := newBuilderAuditor(t, &Config{Component: "test"}, userResolver)
			handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(tt.panicValue) })
			assert.PanicsWithValue(t, tt.panicValue, func() {
				serveBuilder(auditor, handler, newToolsCallRequest())
			}, "the auditor re-raises the panic after logging")

			if tt.wantOutcome == "" {
				assert.Empty(t, buf.String())
				return
			}
			event := requireOneEvent(t, decodeLines(t, buf.String()))
			assert.Equal(t, tt.wantOutcome, event["outcome"])
			assert.Equal(t, map[string]any{
				coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous),
			}, event["subjects"])
		})
	}
}

func TestAuditor_BuilderModeEnricherPanic(t *testing.T) {
	t.Parallel()

	auditor, buf := newBuilderAuditor(t, &Config{Component: "test"}, userResolver,
		WithSubjectEnricher(panickingTestEnricher))
	rec := serveBuilder(auditor, innerAuthAs(builderTestIdentity())(statusHandler(http.StatusOK)), newToolsCallRequest())

	assert.Equal(t, http.StatusOK, rec.Code, "the request is served")
	assert.Equal(t, wantUserSubjects, requireOneEvent(t, decodeLines(t, buf.String()))["subjects"],
		"the event is still written, without the enricher's subjects")
}

func TestAuditor_BuilderModeStreamOpen(t *testing.T) {
	t.Parallel()

	t.Run("an authenticated stream open targets its endpoint path", func(t *testing.T) {
		t.Parallel()
		auditor, buf := newBuilderAuditor(t, &Config{Component: "test"}, userResolver)
		serveBuilder(auditor, innerAuthAs(builderTestIdentity())(statusHandler(http.StatusOK)), newStreamOpenRequest())

		event := requireOneEvent(t, decodeLines(t, buf.String()))
		assert.Equal(t, EventTypeSSEConnection, event["type"])
		assert.Equal(t, OutcomeSuccess, event["outcome"])
		assert.Equal(t, wantUserSubjects, event["subjects"])
		assert.Equal(t, "/mcp", eventMap(t, event, "target")[coreaudit.TargetKeyID])
	})

	t.Run("a refused stream open is an anonymous refusal", func(t *testing.T) {
		t.Parallel()
		auditor, buf := newBuilderAuditor(t, &Config{Component: "test"}, userResolver)
		serveBuilder(auditor, refuseWith(http.StatusUnauthorized, mcp.DenialReasonInvalidToken), newStreamOpenRequest())

		event := requireOneEvent(t, decodeLines(t, buf.String()))
		assert.Equal(t, EventTypeSSEConnection, event["type"])
		assert.Equal(t, OutcomeDenied, event["outcome"])
		assert.Equal(t, map[string]any{
			coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous),
		}, event["subjects"])
		assert.Equal(t, mcp.DenialReasonInvalidToken, eventExtra(t, event)[coreaudit.MetadataExtraKeyReason])
		assert.Equal(t, SourceTypeLocal, eventMap(t, event, "source")["type"])
	})

	t.Run("a stream open with no actor writes no event", func(t *testing.T) {
		t.Parallel()
		auditor, buf := newBuilderAuditor(t, &Config{Component: "test"}, userResolver)
		serveBuilder(auditor, statusHandler(http.StatusOK), newStreamOpenRequest())
		assert.Empty(t, buf.String())
	})
}

// TestAuditor_CallbackPanicLogsAreBounded installs a global slog default to
// read the panic logs, so it does not run in parallel.
//
//nolint:paralleltest // installs a global slog default
func TestAuditor_CallbackPanicLogsAreBounded(t *testing.T) {
	var logs syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	// The resolver panics for a request with no identity; for an
	// authenticated one it returns an actor and the enricher panics.
	resolver := func(ctx context.Context) (coreaudit.Actor, bool) {
		if _, ok := auth.IdentityFromContext(ctx); !ok {
			panic("resolver boom")
		}
		return userResolver(ctx)
	}
	auditor, _ := newBuilderAuditor(t, &Config{Component: "test"}, resolver, WithSubjectEnricher(panickingTestEnricher))
	for range 2 {
		serveBuilder(auditor, statusHandler(http.StatusUnauthorized), newToolsCallRequest())
	}
	for range 3 {
		serveBuilder(auditor, innerAuthAs(builderTestIdentity())(statusHandler(http.StatusOK)), newToolsCallRequest())
	}

	entries := map[any][]map[string]any{}
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var entry map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &entry))
		entries[entry["msg"]] = append(entries[entry["msg"]], entry)
	}
	for msg, want := range map[string]struct {
		count int
		panic string
	}{
		"audit actor resolver panicked; event has no actor":       {2, "resolver boom"},
		"audit subject enricher panicked; extra subjects dropped": {3, "boom"},
	} {
		got := entries[msg]
		require.Len(t, got, want.count, msg)
		assert.Equal(t, "ERROR", got[0]["level"], "%s: the first panic of each callback is an ERROR", msg)
		assert.Contains(t, got[0], "stack", "%s: the first panic is logged with a stack trace", msg)
		for _, entry := range got[1:] {
			assert.Equal(t, "DEBUG", entry["level"], "%s: later panics do not flood the operator log", msg)
			assert.NotContains(t, entry, "stack")
		}
		for _, entry := range got {
			assert.Equal(t, want.panic, entry["panic"])
		}
	}
}

// TestPanicLog_CapsValue installs a global slog default to read the log, so
// it does not run in parallel.
//
//nolint:paralleltest // installs a global slog default
func TestPanicLog_CapsValue(t *testing.T) {
	var logs syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	long := strings.Repeat("x", maxPanicValueBytes+44)
	for _, value := range []any{long, errors.New("callback failed"), "short"} {
		(*panicLog)(nil).log(t.Context(), "panic", EventTypeHTTPRequest, value)
	}

	var got []any
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var entry map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &entry))
		got = append(got, entry["panic"])
	}
	assert.Equal(t, []any{long[:maxPanicValueBytes], "callback failed", "short"}, got,
		"a long value is cut, an error logs its message, a short value is unchanged")
}
