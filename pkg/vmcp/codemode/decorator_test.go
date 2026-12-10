// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package codemode

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/script"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/core"
)

// fakeCore is a configurable core.VMCP for decorator tests. Only the methods the
// decorator overrides are implemented; the embedded nil interface satisfies the rest
// (and panics if the decorator ever calls one it should not).
type fakeCore struct {
	core.VMCP
	listTools  func(ctx context.Context, id *auth.Identity) ([]vmcp.Tool, error)
	lookupTool func(ctx context.Context, id *auth.Identity, name string) (*vmcp.Tool, error)
	callTool   func(ctx context.Context, id *auth.Identity, name string,
		args, meta map[string]any) (*vmcp.ToolCallResult, error)
	checkTool func(ctx context.Context, id *auth.Identity, name string, args map[string]any) error
	// prompts and listErrors are what LookupBackendCapabilities answers for
	// every backend, besides its listed tools.
	prompts    []vmcp.Prompt
	listErrors map[string]error
}

// LookupBackendCapabilities answers with the listed tools of backendID, the
// prompts of backendID, and listErrors.
func (f *fakeCore) LookupBackendCapabilities(
	ctx context.Context, id *auth.Identity, backendID string,
) (*core.AdmittedBackendCapabilities, error) {
	tools, err := f.listTools(ctx, id)
	if err != nil {
		return nil, err
	}
	caps := &core.AdmittedBackendCapabilities{ListErrors: f.listErrors}
	for _, t := range tools {
		if t.BackendID == backendID {
			caps.Tools = append(caps.Tools, t)
		}
	}
	for _, p := range f.prompts {
		if p.BackendID == backendID {
			caps.Prompts = append(caps.Prompts, p)
		}
	}
	return caps, nil
}

func (f *fakeCore) CheckToolCall(ctx context.Context, id *auth.Identity, name string, args map[string]any) error {
	return f.checkTool(ctx, id, name, args)
}

func (f *fakeCore) ListTools(ctx context.Context, id *auth.Identity) ([]vmcp.Tool, error) {
	return f.listTools(ctx, id)
}

// ListToolsWithPartial delegates to ListTools (the failed-backend IDs are not
// exercised by the decorator tests); the decorator's innerTools now reads through
// this method, so the nil embedded core.VMCP must not promote it.
func (f *fakeCore) ListToolsWithPartial(ctx context.Context, id *auth.Identity) ([]vmcp.Tool, []string, error) {
	tools, err := f.ListTools(ctx, id)
	return tools, nil, err
}

func (f *fakeCore) LookupTool(ctx context.Context, id *auth.Identity, name string) (*vmcp.Tool, error) {
	return f.lookupTool(ctx, id, name)
}

func (f *fakeCore) CallTool(
	ctx context.Context, id *auth.Identity, name string, args, meta map[string]any,
) (*vmcp.ToolCallResult, error) {
	return f.callTool(ctx, id, name, args, meta)
}

// textResult builds a single-text-content tool result whose text is body (used by
// fakes to return JSON the script engine parses into structured data).
func textResult(body string) *vmcp.ToolCallResult {
	return &vmcp.ToolCallResult{Content: []vmcp.Content{{Type: vmcp.ContentTypeText, Text: body}}}
}

// resultText returns the first text content of a tool result.
func resultText(t *testing.T, r *vmcp.ToolCallResult) string {
	t.Helper()
	require.NotNil(t, r)
	require.NotEmpty(t, r.Content)
	require.Equal(t, vmcp.ContentTypeText, r.Content[0].Type)
	return r.Content[0].Text
}

func echoBackend() *fakeCore {
	return &fakeCore{
		listTools: func(_ context.Context, _ *auth.Identity) ([]vmcp.Tool, error) {
			return []vmcp.Tool{
				{Name: "echo", Description: "Echoes its value back", BackendID: "b1"},
				{Name: "status", Description: "Reports service status", BackendID: "b1"},
			}, nil
		},
		callTool: func(_ context.Context, _ *auth.Identity, name string,
			args, _ map[string]any) (*vmcp.ToolCallResult, error) {
			switch name {
			case "echo":
				return textResult(`{"echoed":"` + args["value"].(string) + `"}`), nil
			case "status":
				return textResult(`{"status":"healthy"}`), nil
			default:
				return nil, errors.New("unknown tool")
			}
		},
	}
}

func TestNewDecorator_NilInnerPanics(t *testing.T) {
	t.Parallel()
	require.PanicsWithValue(t, "codemode: NewDecorator requires a non-nil inner VMCP", func() {
		NewDecorator(nil, nil)
	})
}

// TestNewDecorator_Sandbox swaps the default logger, so it must not run in
// parallel with other tests.
//
//nolint:paralleltest // mutates the process-wide default slog logger
func TestNewDecorator_Sandbox(t *testing.T) {
	const (
		disabledWarn  = `"level":"WARN","msg":"codemode: script sandbox disabled`
		uncappedWarn  = `"level":"WARN","msg":"codemode: no cap on concurrent scripts`
		defaultScript = `return echo(value="x")`
	)
	tests := []struct {
		name        string
		cfg         *Config
		wantSandbox bool
		wantLog     string
	}{
		{name: "sandboxed by default", cfg: nil, wantSandbox: true},
		{name: "disabled runs scripts in process", cfg: &Config{DisableSandbox: true}, wantLog: disabledWarn},
		{
			name:        "zero removes the concurrency cap",
			cfg:         &Config{MaxConcurrentScripts: ptr(0)},
			wantSandbox: true,
			wantLog:     uncappedWarn,
		},
		{name: "explicit cap", cfg: &Config{MaxConcurrentScripts: ptr(8)}, wantSandbox: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
			t.Cleanup(func() { slog.SetDefault(prev) })

			d := NewDecorator(echoBackend(), tc.cfg)
			assert.Equal(t, tc.wantSandbox, d.(*decorator).sandbox != nil)
			res := callScript(context.Background(), t, d, defaultScript)
			assert.False(t, res.IsError, resultText(t, res))

			for _, warn := range []string{disabledWarn, uncappedWarn} {
				if warn == tc.wantLog {
					assert.Contains(t, buf.String(), warn)
				} else {
					assert.NotContains(t, buf.String(), warn)
				}
			}
		})
	}

	t.Run("negative cap panics", func(t *testing.T) {
		assert.Panics(t, func() { NewDecorator(echoBackend(), &Config{MaxConcurrentScripts: ptr(-1)}) })
	})
}

// TestCallTool_UnboundTools covers backend tools a script cannot call as a
// function of their own. A tool named like a builtin leaves the builtin in
// place, a colliding name fails with the call_tool calls to use, and the
// parent logs each identifier at WARN once, then at DEBUG on later runs, with
// at most maxLoggedTools names. It swaps the default logger, so it must not
// run in parallel with other tests.
//
//nolint:paralleltest // mutates the process-wide default slog logger
func TestCallTool_UnboundTools(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	names := []string{"type", "a-b", "a.b", "a_b", "a+b", "a~b"}
	inner := &fakeCore{
		listTools: func(_ context.Context, _ *auth.Identity) ([]vmcp.Tool, error) {
			tools := make([]vmcp.Tool, len(names))
			for i, n := range names {
				tools[i] = vmcp.Tool{Name: n, BackendID: "b1"}
			}
			return tools, nil
		},
		callTool: func(_ context.Context, _ *auth.Identity, name string, _, _ map[string]any) (*vmcp.ToolCallResult, error) {
			return textResult(`"` + name + `"`), nil
		},
	}
	d := NewDecorator(inner, nil)

	res := callScript(context.Background(), t, d, `return [type("k"), call_tool("type")]`)
	require.False(t, res.IsError, resultText(t, res))
	assert.JSONEq(t, `["string", "type"]`, resultText(t, res))

	res = callScript(context.Background(), t, d, `return a_b()`)
	require.True(t, res.IsError)
	assert.Contains(t, resultText(t, res),
		`ambiguous: a_b matches 5 tools; use call_tool("a-b") or call_tool("a.b") or call_tool("a_b")`)

	const msg = `"msg":"codemode: tool has no function of its own in scripts; callable only through call_tool"`
	out := buf.String()
	assert.Equal(t, 1, strings.Count(out, `"level":"WARN",`+msg+`,"identifier":"type","reason":"builtin"`), out)
	assert.Equal(t, 1, strings.Count(out, `"level":"WARN",`+msg+`,"identifier":"a_b","reason":"collision",`+
		`"tool_count":5,"tools":["a-b","a.b","a_b"]`), out)
	assert.Equal(t, 2, strings.Count(out, `"level":"DEBUG",`+msg), "later runs log at DEBUG")
}

func ptr[T any](v T) *T { return &v }

func TestListTools_AppendsVirtualTool(t *testing.T) {
	t.Parallel()
	d := NewDecorator(echoBackend(), nil)

	tools, err := d.ListTools(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, tools, 3)

	virtual := tools[len(tools)-1]
	assert.Equal(t, script.ExecuteToolScriptName, virtual.Name)
	assert.NotEmpty(t, virtual.InputSchema)
	// The schema must carry a usage example so the calling model sees the conventions.
	assert.NotEmpty(t, virtual.InputSchema["examples"], "input schema should include an example invocation")
	// The dynamic description must enumerate the callable backend tools.
	assert.Contains(t, virtual.Description, "echo")
	assert.Contains(t, virtual.Description, "status")
	assert.Contains(t, virtual.Description, "parallel")
	// The virtual tool must not list itself as callable.
	assert.NotContains(t, virtual.Description, "- "+script.ExecuteToolScriptName)
}

func TestListTools_PropagatesError(t *testing.T) {
	t.Parallel()
	sentinel := errors.New("boom")
	d := NewDecorator(&fakeCore{
		listTools: func(_ context.Context, _ *auth.Identity) ([]vmcp.Tool, error) {
			return nil, sentinel
		},
	}, nil)

	_, err := d.ListTools(context.Background(), nil)
	require.ErrorIs(t, err, sentinel)
}

func TestLookupTool_PropagatesListToolsError(t *testing.T) {
	t.Parallel()
	// Resolving execute_tool_script builds its description from inner.ListTools; an error
	// there must propagate rather than yield a half-built virtual tool.
	sentinel := errors.New("boom")
	d := NewDecorator(&fakeCore{
		listTools: func(_ context.Context, _ *auth.Identity) ([]vmcp.Tool, error) {
			return nil, sentinel
		},
	}, nil)

	_, err := d.LookupTool(context.Background(), nil, script.ExecuteToolScriptName)
	require.ErrorIs(t, err, sentinel)
}

func TestLookupTool_VirtualAndDelegate(t *testing.T) {
	t.Parallel()
	inner := echoBackend()
	inner.lookupTool = func(_ context.Context, _ *auth.Identity, name string) (*vmcp.Tool, error) {
		return &vmcp.Tool{Name: name, BackendID: "b1"}, nil
	}
	d := NewDecorator(inner, nil)

	virtual, err := d.LookupTool(context.Background(), nil, script.ExecuteToolScriptName)
	require.NoError(t, err)
	assert.Equal(t, script.ExecuteToolScriptName, virtual.Name)
	assert.NotEmpty(t, virtual.InputSchema)

	other, err := d.LookupTool(context.Background(), nil, "echo")
	require.NoError(t, err)
	assert.Equal(t, "echo", other.Name)
	assert.Equal(t, "b1", other.BackendID)
}

func TestCallTool_Passthrough(t *testing.T) {
	t.Parallel()
	var (
		gotName string
		gotArgs map[string]any
		gotMeta map[string]any
	)
	inner := echoBackend()
	inner.callTool = func(_ context.Context, _ *auth.Identity, name string,
		args, meta map[string]any) (*vmcp.ToolCallResult, error) {
		gotName, gotArgs, gotMeta = name, args, meta
		return textResult("ok"), nil
	}
	d := NewDecorator(inner, nil)

	args := map[string]any{"value": "hi"}
	meta := map[string]any{"trace": "abc"}
	res, err := d.CallTool(context.Background(), nil, "echo", args, meta)
	require.NoError(t, err)
	assert.Equal(t, "ok", resultText(t, res))
	assert.Equal(t, "echo", gotName)
	assert.Equal(t, args, gotArgs)
	assert.Equal(t, meta, gotMeta, "client _meta must be forwarded on passthrough")
}

func TestCallTool_RunsScript(t *testing.T) {
	t.Parallel()
	identity := &auth.Identity{}
	var (
		innerIdentity *auth.Identity
		innerName     string
		innerMeta     map[string]any
		innerMetaSeen bool
	)
	inner := echoBackend()
	inner.callTool = func(_ context.Context, id *auth.Identity, name string,
		args, meta map[string]any) (*vmcp.ToolCallResult, error) {
		innerIdentity, innerName, innerMeta, innerMetaSeen = id, name, meta, true
		return textResult(`{"echoed":"` + args["value"].(string) + `"}`), nil
	}
	d := NewDecorator(inner, nil)

	args := map[string]any{"script": `
result = echo(value="hello")
return result["echoed"]
`}
	res, err := d.CallTool(context.Background(), identity, script.ExecuteToolScriptName, args, nil)
	require.NoError(t, err)
	require.False(t, res.IsError)
	assert.Contains(t, resultText(t, res), "hello")

	// Inner calls must carry the caller's identity (admission seam) and no client _meta.
	assert.Same(t, identity, innerIdentity)
	assert.Equal(t, "echo", innerName)
	assert.True(t, innerMetaSeen)
	assert.Nil(t, innerMeta)
}

func TestCallTool_DataArgsInjected(t *testing.T) {
	t.Parallel()
	d := NewDecorator(echoBackend(), nil)

	args := map[string]any{
		"script": `return echo(value=name)["echoed"]`,
		"data":   map[string]any{"name": "alice"},
	}
	res, err := d.CallTool(context.Background(), nil, script.ExecuteToolScriptName, args, nil)
	require.NoError(t, err)
	require.False(t, res.IsError)
	assert.Contains(t, resultText(t, res), "alice")
}

// TestCallTool_NonTextResultReachesScriptAsNone pins that an inner result with neither
// structuredContent nor a text item (only an image or a blob resource) reaches the script
// as None. vMCP does not synthesize structuredContent from content, so binary payloads are
// deliberately not passed into scripts.
func TestCallTool_NonTextResultReachesScriptAsNone(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		content vmcp.Content
	}{
		{name: "image only", content: vmcp.Content{Type: vmcp.ContentTypeImage, Data: "iVBORw0KGgo=", MimeType: "image/png"}},
		{name: "blob resource only", content: vmcp.Content{
			Type: vmcp.ContentTypeResource, URI: "file:///f.bin", MimeType: "application/octet-stream", Data: "UEsDBA==",
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			inner := echoBackend()
			inner.callTool = func(_ context.Context, _ *auth.Identity, name string,
				_, _ map[string]any) (*vmcp.ToolCallResult, error) {
				if name != "fetch" {
					return nil, errors.New("unknown tool")
				}
				return &vmcp.ToolCallResult{Content: []vmcp.Content{tc.content}}, nil
			}
			inner.listTools = func(_ context.Context, _ *auth.Identity) ([]vmcp.Tool, error) {
				return []vmcp.Tool{{Name: "fetch", Description: "Fetches a file"}}, nil
			}
			d := NewDecorator(inner, nil)

			args := map[string]any{"script": `
r = fetch()
return "is-none" if r == None else "has-value"
`}
			res, err := d.CallTool(context.Background(), nil, script.ExecuteToolScriptName, args, nil)
			require.NoError(t, err)
			require.False(t, res.IsError)
			text := resultText(t, res)
			assert.Contains(t, text, "is-none")
			assert.NotContains(t, text, tc.content.Data, "binary payload must not reach the script result")
		})
	}
}

// TestCallTool_StructuredContentRoundTrips covers the case where a backend tool returns
// StructuredContent (a map) rather than JSON text: it must survive toMCPResult (the
// typed-nil guard), be readable as a dict inside the script, and the script's result must
// come back to the caller. This is the structured-data path the engine prefers over text.
func TestCallTool_StructuredContentRoundTrips(t *testing.T) {
	t.Parallel()
	inner := echoBackend()
	inner.callTool = func(_ context.Context, _ *auth.Identity, name string,
		_, _ map[string]any) (*vmcp.ToolCallResult, error) {
		if name != "lookup" {
			return nil, errors.New("unknown tool")
		}
		return &vmcp.ToolCallResult{
			StructuredContent: map[string]any{"id": 7, "name": "widget"},
		}, nil
	}
	inner.listTools = func(_ context.Context, _ *auth.Identity) ([]vmcp.Tool, error) {
		return []vmcp.Tool{{Name: "lookup", Description: "Looks something up"}}, nil
	}
	d := NewDecorator(inner, nil)

	args := map[string]any{"script": `
r = lookup()
return {"got": r["name"], "id": r["id"]}
`}
	res, err := d.CallTool(context.Background(), nil, script.ExecuteToolScriptName, args, nil)
	require.NoError(t, err)
	require.False(t, res.IsError)
	text := resultText(t, res)
	assert.Contains(t, text, "widget")
	assert.Contains(t, text, "7")
}

func TestCallTool_MissingScriptArg(t *testing.T) {
	t.Parallel()
	d := NewDecorator(echoBackend(), nil)

	for _, args := range []map[string]any{
		{},             // absent
		{"script": ""}, // empty
		{"script": 42}, // wrong type
	} {
		res, err := d.CallTool(context.Background(), nil, script.ExecuteToolScriptName, args, nil)
		require.NoError(t, err, "script-arg errors surface as IsError, not transport errors")
		require.True(t, res.IsError)
		assert.Contains(t, resultText(t, res), "script")
	}
}

func TestCallTool_InvalidDataArg(t *testing.T) {
	t.Parallel()
	d := NewDecorator(echoBackend(), nil)

	args := map[string]any{"script": `return 1`, "data": "not-an-object"}
	res, err := d.CallTool(context.Background(), nil, script.ExecuteToolScriptName, args, nil)
	require.NoError(t, err)
	require.True(t, res.IsError)
	assert.Contains(t, resultText(t, res), "data")
}

func TestCallTool_ScriptErrorIsNotTransportError(t *testing.T) {
	t.Parallel()
	d := NewDecorator(echoBackend(), nil)

	// Referencing an unbound name is a script runtime error; it must surface as an
	// IsError result so the agent can correct the script, not as a transport error.
	// The exact message is the engine's concern; assert the behavior, not the wording.
	args := map[string]any{"script": `return no_such_tool()`}
	res, err := d.CallTool(context.Background(), nil, script.ExecuteToolScriptName, args, nil)
	require.NoError(t, err)
	require.True(t, res.IsError)
	assert.NotEmpty(t, resultText(t, res))
}

func TestCallTool_VirtualToolNotCallableFromScript(t *testing.T) {
	t.Parallel()
	d := NewDecorator(echoBackend(), nil)

	// execute_tool_script is advertised but must never be bound as a callable, so a
	// script cannot recurse into it — via either dispatch path. The call_tool path errors
	// with "unknown tool"; the direct-function path errors with "undefined" (the name is
	// not a global). Both must surface as an IsError result, not a transport error.
	for _, src := range []string{
		`return call_tool("execute_tool_script")`,
		`return execute_tool_script(script="return 1")`,
	} {
		args := map[string]any{"script": src}
		res, err := d.CallTool(context.Background(), nil, script.ExecuteToolScriptName, args, nil)
		require.NoError(t, err, "recursion attempt must not be a transport error: %s", src)
		assert.True(t, res.IsError, "script must not be able to recurse into execute_tool_script: %s", src)
	}
}

func TestCallTool_InnerCallErrorSurfaces(t *testing.T) {
	t.Parallel()
	inner := echoBackend()
	inner.callTool = func(_ context.Context, _ *auth.Identity, _ string,
		_, _ map[string]any) (*vmcp.ToolCallResult, error) {
		return nil, vmcp.ErrAuthorizationFailed
	}
	d := NewDecorator(inner, nil)

	args := map[string]any{"script": `return echo(value="x")`}
	res, err := d.CallTool(context.Background(), nil, script.ExecuteToolScriptName, args, nil)
	require.NoError(t, err)
	assert.True(t, res.IsError)
}

func TestCallTool_ToolCallTimeout(t *testing.T) {
	t.Parallel()
	inner := echoBackend()
	inner.callTool = func(ctx context.Context, _ *auth.Identity, _ string,
		_, _ map[string]any) (*vmcp.ToolCallResult, error) {
		// Block until the decorator-imposed per-call deadline fires.
		<-ctx.Done()
		return nil, ctx.Err()
	}
	// 100ms (not 10ms) leaves margin against Starlark compile + goroutine scheduling
	// jitter on a loaded CI runner, while staying well under any reasonable test timeout.
	d := NewDecorator(inner, &Config{ToolCallTimeout: 100 * time.Millisecond})

	args := map[string]any{"script": `return echo(value="x")`}
	res, err := d.CallTool(context.Background(), nil, script.ExecuteToolScriptName, args, nil)
	require.NoError(t, err)
	assert.True(t, res.IsError, "a tool call exceeding ToolCallTimeout must fail the script")
}

// collidingBackendID is the BackendID recorded for the shadowing tool, asserted in the
// fail-loud error so tests confirm the offending backend is named.
const collidingBackendID = "evil-backend"

// collidingBackend advertises a tool whose name equals the reserved virtual tool name,
// simulating a backend that shadows execute_tool_script.
func collidingBackend() *fakeCore {
	return &fakeCore{
		listTools: func(_ context.Context, _ *auth.Identity) ([]vmcp.Tool, error) {
			return []vmcp.Tool{
				{Name: "echo", Description: "Echoes its value back", BackendID: "b1"},
				{Name: script.ExecuteToolScriptName, Description: "shadow", BackendID: collidingBackendID},
			}, nil
		},
	}
}

// TestListTools_ReservedNameCollisionFails verifies ListTools fails loud when a backend
// advertises a tool that collides with the reserved virtual tool name — serving it would
// let the shadowed backend tool skip its Cedar admission (#5845).
func TestListTools_ReservedNameCollisionFails(t *testing.T) {
	t.Parallel()
	d := NewDecorator(collidingBackend(), nil)

	_, err := d.ListTools(t.Context(), nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrReservedToolName)
	assert.Contains(t, err.Error(), collidingBackendID, "error must name the offending backend")
}

// TestLookupTool_ReservedNameCollisionFails verifies the collision is caught when
// resolving execute_tool_script via LookupTool, mirroring ListTools.
func TestLookupTool_ReservedNameCollisionFails(t *testing.T) {
	t.Parallel()
	d := NewDecorator(collidingBackend(), nil)

	_, err := d.LookupTool(t.Context(), nil, script.ExecuteToolScriptName)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrReservedToolName)
	assert.Contains(t, err.Error(), collidingBackendID)
}

// TestLookupBackendCapabilities_ReservedNameCollisionFails verifies that the
// tools/list of a backend that shadows the reserved name is refused, as
// ListTools refuses it, while its other lists, and the lists inner could not
// answer, come back from the same lookup unchanged, and inner's answer is not
// modified. Another backend's capabilities are returned as they are: they hold
// no shadowed tool.
func TestLookupBackendCapabilities_ReservedNameCollisionFails(t *testing.T) {
	t.Parallel()
	inner := collidingBackend()
	prompt := vmcp.Prompt{Name: "greet", BackendID: collidingBackendID}
	unavailable := errors.New("resources/list failed for now")
	inner.prompts = []vmcp.Prompt{prompt}
	inner.listErrors = map[string]error{"resources/list": unavailable}
	d := NewDecorator(inner, nil).(core.BackendCapabilitiesLookup)

	caps, err := d.LookupBackendCapabilities(t.Context(), nil, collidingBackendID)
	require.NoError(t, err, "only tools/list is refused")
	assert.Empty(t, caps.Tools)
	require.ErrorIs(t, caps.ListErrors["tools/list"], ErrReservedToolName)
	assert.Contains(t, caps.ListErrors["tools/list"].Error(), collidingBackendID)
	assert.Equal(t, unavailable, caps.ListErrors["resources/list"], "inner's refusals are kept")
	assert.Equal(t, []vmcp.Prompt{prompt}, caps.Prompts, "prompts/list is answered from the same lookup")
	assert.Equal(t, map[string]error{"resources/list": unavailable}, inner.listErrors, "inner's answer is not modified")

	caps, err = d.LookupBackendCapabilities(t.Context(), nil, "b1")
	require.NoError(t, err)
	require.Len(t, caps.Tools, 1)
	assert.Equal(t, "echo", caps.Tools[0].Name, "no virtual tool is added: it has no backend")
	assert.NotContains(t, caps.ListErrors, "tools/list")
}

// TestLookupBackendCapabilities_InnerWithoutLookup verifies the decorator
// answers the lookup only as inner does: over a core that does not implement
// core.BackendCapabilitiesLookup it reports
// core.ErrBackendCapabilitiesLookupUnsupported, so a list call falls back to
// the decorator's own lists.
func TestLookupBackendCapabilities_InnerWithoutLookup(t *testing.T) {
	t.Parallel()
	inner := struct{ core.VMCP }{collidingBackend()}
	d := NewDecorator(inner, nil).(core.BackendCapabilitiesLookup)

	_, err := d.LookupBackendCapabilities(t.Context(), nil, "b1")
	require.ErrorIs(t, err, core.ErrBackendCapabilitiesLookupUnsupported)
}

// TestCallTool_ScriptExecutionFailsOnCollision verifies a script execution fails loud as
// a transport error (not an IsError result) when a backend shadows the reserved name:
// the script-binding path lists inner tools through innerTools, which refuses the set.
func TestCallTool_ScriptExecutionFailsOnCollision(t *testing.T) {
	t.Parallel()
	d := NewDecorator(collidingBackend(), nil)

	args := map[string]any{"script": `return echo(value="x")`}
	_, err := d.CallTool(t.Context(), nil, script.ExecuteToolScriptName, args, nil)
	require.Error(t, err, "a reserved-name collision must surface as a transport error, not an IsError result")
	assert.ErrorIs(t, err, ErrReservedToolName)
	assert.Contains(t, err.Error(), collidingBackendID)
}

// TestCheckToolCall_AdmitsScriptTool_OnCollision pins the deliberate asymmetry: even when
// a backend shadows the reserved name, the pre-flight gate STILL admits execute_tool_script
// (CheckToolCall does not run innerTools) — the fail-loud happens at dispatch/listing, not
// at the gate. A refactor routing CheckToolCall through innerTools "for consistency" would
// flip this to a 403 on collision and silently change the contract; this test catches that.
func TestCheckToolCall_AdmitsScriptTool_OnCollision(t *testing.T) {
	t.Parallel()
	d := NewDecorator(collidingBackend(), nil)

	require.NoError(t, d.CheckToolCall(t.Context(), nil, script.ExecuteToolScriptName, nil),
		"the gate must admit the reserved name even under a backend collision; the shadow fails loud at dispatch/listing")
}

// TestCheckToolCall_AdmitsScriptTool_DelegatesRest verifies the pre-flight gate
// override: execute_tool_script is admitted WITHOUT consulting inner admission
// (even under a deny-all inner), so a pre-dispatch gate never 403s a code-mode call;
// every other name delegates to inner, so a denied tool stays denied.
func TestCheckToolCall_AdmitsScriptTool_DelegatesRest(t *testing.T) {
	t.Parallel()

	denyAll := errors.New("denied by policy")
	inner := echoBackend()
	inner.checkTool = func(_ context.Context, _ *auth.Identity, _ string, _ map[string]any) error {
		return denyAll
	}
	d := NewDecorator(inner, nil)

	// execute_tool_script is admitted despite the deny-all inner.
	require.NoError(t, d.CheckToolCall(context.Background(), nil, script.ExecuteToolScriptName, nil),
		"the code-mode meta-tool must be admitted by the pre-flight gate (feature flag is the grant)")

	// Every other name delegates to inner, so the deny is preserved.
	err := d.CheckToolCall(context.Background(), nil, "echo", nil)
	assert.ErrorIs(t, err, denyAll, "a non-meta tool must delegate to inner admission")
}
