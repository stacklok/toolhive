// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package codemode

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/trace"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
	"github.com/stacklok/toolhive-core/mcpcompat/server"
	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/script"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/conversion"
	"github.com/stacklok/toolhive/pkg/vmcp/core"
)

// ErrReservedToolName is returned when a backend advertises a tool whose name collides
// with the reserved execute_tool_script virtual tool. It is fail-loud on purpose: a
// silent shadow would let the backend tool skip its own Cedar admission (LookupTool /
// ListTools would resolve the virtual definition instead), so the decorator refuses to
// serve rather than mask the backend tool (#5845).
var ErrReservedToolName = errors.New("codemode: backend tool collides with reserved virtual tool name")

// defaultScriptTimeout bounds the total wall-clock time of a single script execution.
// The step limit caps CPU-equivalent work and Config.ToolCallTimeout caps each inner tool
// call, but neither bounds a script that makes many sequential calls — without this an
// execution could hold a goroutine for (number of calls × ToolCallTimeout). It is a fixed
// safety bound rather than a tunable so an enabled-but-unconfigured deployment is always
// protected; a configurable version can follow if a real workload needs longer.
const defaultScriptTimeout = 1 * time.Minute

// exampleScript is a worked example shown in the execute_tool_script input schema so the
// calling model can see the calling conventions (tool-as-function calls, parallel() fan-out,
// data variables, and return) rather than inferring them from prose. Tool names here are
// illustrative; the real callable names are listed in the tool's dynamic description.
const exampleScript = `# 'deps' is supplied via the data argument below. Bind the loop variable with a
# default arg (d=d) so each lambda captures its own value rather than the last one.
results = parallel([
    lambda d=d: osv_query_vulnerability(package=d["name"], version=d["version"])
    for d in deps
])
vulnerable = [r for r in results if r.get("vulns")]
return {"checked": len(results), "vulnerable": vulnerable}`

// virtualToolInputSchema is the JSON Schema advertised for execute_tool_script.
// It is a fixed shape (a script string plus an optional data object), so it is shared
// across every ListTools/LookupTool call rather than rebuilt per request. Callers must
// not mutate the returned map; build a fresh one per advertised tool to be safe.
//
// A top-level "examples" entry shows a complete, valid invocation so the model can see how
// to combine a script with its data variables; "script" carries the example inline too,
// since some clients surface per-property examples but not object-level ones.
func virtualToolInputSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"script": map[string]any{
				"type": "string",
				"description": "A Starlark script. Call any listed tool as a function, use " +
					"loops/conditionals, fan out with parallel(), and use 'return' to produce output.",
				"examples": []any{exampleScript},
			},
			"data": map[string]any{
				"type":        "object",
				"description": "Optional named values injected as top-level variables in the script.",
			},
		},
		"required": []any{"script"},
		"examples": []any{
			map[string]any{
				"script": exampleScript,
				"data": map[string]any{
					"deps": []any{
						map[string]any{"name": "lodash", "version": "4.17.20"},
						map[string]any{"name": "express", "version": "4.17.1"},
					},
				},
			},
		},
	}
}

// decorator wraps a [core.VMCP] to add the execute_tool_script virtual tool. Every
// method other than ListTools, LookupTool, and CallTool is promoted from the embedded
// inner core unchanged, so the decorator only ever ADDS the virtual tool and otherwise
// defers to inner — it never widens backend reachability, since a script's inner calls
// flow back through inner.CallTool and are admission-checked there.
//
// Authorization: a script can only reach tools the caller is already permitted to use.
// Tool bindings are built from inner.ListTools (admission-filtered per identity) and every
// inner call is re-authorized by its real name through inner.CallTool, so Cedar policies
// are fully enforced on what a script does. The execute_tool_script meta-tool itself is
// NOT represented in the core admission seam — a Cedar policy cannot allow/deny code mode
// per-principal — so unlike the optimizer's meta-tools (which server.New makes mutually
// exclusive with Authz), code mode is intentionally allowed to coexist with Authz: the
// per-VirtualMCPServer config flag is the grant for the feature, while Cedar remains the
// grant for every tool the feature can call. This is safe precisely because code mode adds
// no reachability beyond the caller's already-authorized tool set.
//
// Because the decorator resolves execute_tool_script to its own virtual definition, a
// backend that advertised a tool of the same name would be silently shadowed and skip
// its Cedar admission. The decorator refuses that collision fail-loud via innerTools:
// ListTools, LookupTool, and the CallTool script-binding path all error with
// ErrReservedToolName rather than serve the shadowed set (#5845).
// LookupBackendCapabilities refuses the shadowing backend's tools/list the same way.
//
// The decorator is stateless and safe for concurrent use: a fresh [script.Executor] is
// built per execution from the inner core's identity-filtered tool set, so two callers
// never share an engine or a tool binding.
type decorator struct {
	// core.VMCP is embedded, so any method the decorator does not override is promoted
	// straight to the inner core. The reserved-name collision guard (#5845) lives only in
	// the overrides that read the inner tool set: via innerTools (ListTools, LookupTool,
	// and CallTool's script path), and in LookupBackendCapabilities, which returns one
	// backend's tools and so checks only those; embedding does not promote that
	// optional method, so it is implemented here explicitly. If core.VMCP ever grows another
	// tool-set-reading method, it will auto-promote and bypass that guard — reintroducing
	// the silent execute_tool_script shadow. Any such new method MUST be overridden here
	// to refuse a tool set that holds the reserved name.
	core.VMCP
	cfg Config
	// sandbox runs every script in a child process under a memory limit, and
	// bounds how many run at once across all callers of this decorator. Nil
	// when the sandbox is disabled: scripts then run in this process.
	sandbox *script.Sandbox

	// unboundWarned holds the identifiers reportUnbound has logged at WARN,
	// guarded by unboundMu. Backends choose tool names, so it stops growing at
	// maxUnboundWarned entries.
	unboundMu     sync.Mutex
	unboundWarned map[string]struct{}
}

const (
	// maxUnboundWarned bounds decorator.unboundWarned.
	maxUnboundWarned = 256
	// maxLoggedTools is how many tool names an unbound-tool line carries.
	maxLoggedTools = 3
)

var (
	_ core.VMCP                      = (*decorator)(nil)
	_ core.BackendCapabilitiesLookup = (*decorator)(nil)
)

// NewDecorator wraps inner with vMCP code mode. The returned VMCP advertises
// execute_tool_script in addition to inner's tools and executes submitted Starlark
// scripts when that tool is called. A nil cfg uses defaults.
//
// inner must be non-nil; a nil inner is a composition-root wiring bug and panics rather
// than deferring the failure to the first promoted method call. A negative
// cfg.MaxConcurrentScripts panics for the same reason; the config validator rejects it
// on the configuration paths.
func NewDecorator(inner core.VMCP, cfg *Config) core.VMCP {
	if inner == nil {
		panic("codemode: NewDecorator requires a non-nil inner VMCP")
	}
	resolved := resolve(cfg)
	return &decorator{
		VMCP:    inner,
		cfg:     resolved,
		sandbox: newSandbox(resolved),
	}
}

// newSandbox returns the sandbox for cfg, which resolve has defaulted, or nil
// when cfg disables it. Turning the sandbox off, or removing its concurrency
// cap, trades the memory bound for trust in every caller, so each is logged
// once at WARN where it is applied.
func newSandbox(cfg Config) *script.Sandbox {
	if cfg.DisableSandbox {
		slog.Warn("codemode: script sandbox disabled; scripts run inside vMCP with no memory limit," +
			" so one script can exhaust its memory")
		return nil
	}
	maxConcurrent := *cfg.MaxConcurrentScripts
	if maxConcurrent == 0 {
		slog.Warn("codemode: no cap on concurrent scripts; each script is limited in memory, but not their total",
			"memory_limit_bytes", scriptMemoryLimit)
	}
	sandbox, err := script.NewSandbox(scriptMemoryLimit, maxConcurrent)
	if err != nil {
		// The memory limit is a constant and the config validator rejects a
		// negative concurrency, so this is a wiring bug at the caller.
		panic(fmt.Sprintf("codemode: script sandbox: %v", err))
	}
	return sandbox
}

// innerTools lists inner's admission-filtered tools and fails loud if any of them
// collides with the reserved execute_tool_script name. Every decorator path that reads
// inner's tool set goes through here so a shadowing backend tool is rejected once,
// consistently: were it served, ListTools/LookupTool would advertise the virtual
// definition in its place and the backend tool would never reach its own Cedar
// admission (#5845). The defensive skips in virtualTool/bindTools remain as
// belt-and-braces for the same name.
//
// It reads through inner.ListToolsWithPartial rather than inner.ListTools so a
// caller that needs the failed-backend IDs (ListToolsWithPartial below) receives
// them from the same aggregation the tools came from; ListTools/LookupTool ignore
// them.
func (d *decorator) innerTools(ctx context.Context, identity *auth.Identity) ([]vmcp.Tool, []string, error) {
	tools, failedBackends, err := d.VMCP.ListToolsWithPartial(ctx, identity)
	if err != nil {
		return nil, nil, err
	}
	for _, t := range tools {
		if t.Name == script.ExecuteToolScriptName {
			return nil, nil, fmt.Errorf("%w: %q advertised by backend %q",
				ErrReservedToolName, script.ExecuteToolScriptName, t.BackendID)
		}
	}
	return tools, failedBackends, nil
}

// ListTools returns inner's tools plus the execute_tool_script virtual tool. The
// virtual tool's description is generated from inner's (identity-filtered) tools, so
// it lists exactly what the script may call for this identity.
func (d *decorator) ListTools(ctx context.Context, identity *auth.Identity) ([]vmcp.Tool, error) {
	tools, _, err := d.innerTools(ctx, identity)
	if err != nil {
		return nil, err
	}
	// Append onto a fresh slice so we never mutate inner's backing array.
	out := make([]vmcp.Tool, 0, len(tools)+1)
	out = append(out, tools...)
	out = append(out, virtualTool(tools))
	return out, nil
}

// ListToolsWithPartial mirrors ListTools but also forwards inner's failed-backend
// IDs, so a caller that reconciles per backend on a partial sweep sees the same
// failure set the tools were derived from. It funnels through innerTools so the
// reserved execute_tool_script collision guard applies exactly as it does on
// ListTools/LookupTool/CallTool.
func (d *decorator) ListToolsWithPartial(ctx context.Context, identity *auth.Identity) ([]vmcp.Tool, []string, error) {
	tools, failedBackends, err := d.innerTools(ctx, identity)
	if err != nil {
		return nil, nil, err
	}
	out := make([]vmcp.Tool, 0, len(tools)+1)
	out = append(out, tools...)
	out = append(out, virtualTool(tools))
	return out, failedBackends, nil
}

// LookupTool resolves execute_tool_script to its virtual definition and defers every
// other name to inner. ListTools advertises the virtual tool, so LookupTool must
// resolve it too — otherwise the advertised set and the validation seam would disagree.
func (d *decorator) LookupTool(ctx context.Context, identity *auth.Identity, name string) (*vmcp.Tool, error) {
	if name != script.ExecuteToolScriptName {
		return d.VMCP.LookupTool(ctx, identity, name)
	}
	tools, _, err := d.innerTools(ctx, identity)
	if err != nil {
		return nil, err
	}
	t := virtualTool(tools)
	return &t, nil
}

// LookupBackendCapabilities defers to inner and refuses, with
// ErrReservedToolName, the "tools/list" of a backend that advertises
// execute_tool_script, as ListTools refuses it: that tool would be listed under
// a name the decorator resolves to its virtual definition. The backend's other
// lists are answered from the same snapshot, since the collision is only among
// tools. It checks only this backend's tools, which are all it returns, so it
// does not aggregate the whole tool set again.
func (d *decorator) LookupBackendCapabilities(
	ctx context.Context, identity *auth.Identity, backendID string,
) (*core.AdmittedBackendCapabilities, error) {
	caps, err := core.LookupBackendCapabilities(ctx, d.VMCP, identity, backendID)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(caps.Tools, func(t vmcp.Tool) bool { return t.Name == script.ExecuteToolScriptName })
	if i < 0 {
		return caps, nil
	}
	refused := *caps
	refused.Tools = []vmcp.Tool{}
	refused.ListErrors = maps.Clone(caps.ListErrors)
	if refused.ListErrors == nil {
		refused.ListErrors = map[string]error{}
	}
	refused.ListErrors["tools/list"] = fmt.Errorf("%w: %q advertised by backend %q",
		ErrReservedToolName, script.ExecuteToolScriptName, caps.Tools[i].BackendID)
	return &refused, nil
}

// CallTool intercepts execute_tool_script and runs the submitted script; every other
// name is forwarded to inner unchanged. Script-level failures (missing/invalid args,
// step-limit, tool timeout, runtime errors) are returned as an IsError result rather
// than a transport error, so the calling agent sees the message and can correct the
// script.
func (d *decorator) CallTool(
	ctx context.Context, identity *auth.Identity, name string,
	args map[string]any, meta map[string]any,
) (*vmcp.ToolCallResult, error) {
	if name != script.ExecuteToolScriptName {
		return d.VMCP.CallTool(ctx, identity, name, args, meta)
	}

	start := time.Now()
	run := &scriptRun{sessionID: sessionIDOf(ctx)}
	ctx, span := d.cfg.Telemetry.startScript(ctx)
	res, err := d.runScript(ctx, identity, args, run)
	d.finishScript(ctx, span, run, err, time.Since(start))
	return res, err
}

// CheckToolCall admits execute_tool_script without consulting inner admission and
// delegates every other name to inner. This mirrors the CallTool override's guard:
// execute_tool_script is NOT represented in the core admission seam (a Cedar policy
// cannot allow/deny code mode per-principal — see the decorator's authorization
// contract), so a promoted CheckToolCall would hit inner, find the name absent from
// the advertised set, and fail the stub-tool admission under any permit-list policy —
// causing a pre-dispatch gate to 403 every code-mode call. Admitting it here is safe
// precisely because the feature flag is the grant and each inner tool call the script
// makes is re-authorized by its real name through inner.CallTool.
func (d *decorator) CheckToolCall(
	ctx context.Context, identity *auth.Identity, name string, args map[string]any,
) error {
	if name == script.ExecuteToolScriptName {
		return nil
	}
	return d.VMCP.CheckToolCall(ctx, identity, name, args)
}

// scriptRun tracks what one script execution did, for logs, telemetry and the
// observer. Its counters are atomic because parallel() runs tool calls
// concurrently; the engine has joined them all by the time runScript returns.
type scriptRun struct {
	toolCalls atomic.Int64
	timedOut  atomic.Bool
	sessionID string
	// hash identifies the script body without carrying it; empty if the call
	// failed before a script was read.
	hash string
	// engine is what the engine reported; zero if the script never ran.
	engine script.Stats
	// failure is why the call did not succeed: an argument error, the engine's
	// error, or a transport error. Nil on success.
	failure error
	// execCtx is the script's deadline-bound context, nil if it never ran.
	execCtx context.Context
}

// outcome classifies how the call ended. Every path that fails before the
// engine runs (invalid arguments, a failed tool listing) is an error.
func (r *scriptRun) outcome() ScriptOutcome {
	if r.failure == nil {
		return OutcomeSuccess
	}
	if r.execCtx == nil {
		return OutcomeError
	}
	return classifyOutcome(r.execCtx, r.failure, r.timedOut.Load())
}

// runScript validates the arguments and executes the script. It returns the
// tool result and transport error exactly as CallTool does, and fills run.
func (d *decorator) runScript(
	ctx context.Context, identity *auth.Identity, args map[string]any, run *scriptRun,
) (*vmcp.ToolCallResult, error) {
	src, ok := args["script"].(string)
	if !ok || src == "" {
		msg := fmt.Sprintf("%s requires a non-empty 'script' string argument", script.ExecuteToolScriptName)
		run.failure = errors.New(msg)
		return errorResult(msg), nil
	}
	run.hash = scriptHash(src)

	// Record that a script started, without logging its body (which may carry
	// sensitive arguments): the hash correlates repeated runs of one script.
	slog.DebugContext(ctx, "codemode: script started",
		"script_hash", run.hash, "session_id", run.sessionID,
		"principal", principalOf(identity), "script_len", len(src))

	data, err := extractData(args)
	if err != nil {
		run.failure = err
		return errorResult(err.Error()), nil
	}

	// Bind the script to the identity's admission-filtered tool set. Each inner call
	// re-enters inner.CallTool, so admission is enforced per call by the real tool name.
	// innerTools fails loud on a reserved-name collision, so a shadowing backend tool
	// surfaces as a transport error here rather than silently binding under the wrong
	// admission (#5845).
	tools, _, err := d.innerTools(ctx, identity)
	if err != nil {
		run.failure = fmt.Errorf("codemode: list tools for script execution: %w", err)
		return nil, run.failure
	}
	d.reportUnbound(ctx, tools, run)

	// Bound the total wall-clock time of the whole script. The engine stops running
	// Starlark code when this deadline passes, and the inner tool calls inherit it (they
	// derive their context from execCtx), so it caps a long computation, a single slow
	// call and a long sequence of fast ones. execCtx carries the script
	// span, so every inner call span, including those under parallel(), is its child.
	execCtx, cancel := context.WithTimeout(ctx, defaultScriptTimeout)
	defer cancel()

	cfg := d.cfg.scriptConfig()
	cfg.Sandbox = d.sandbox
	// OnStats runs on this goroutine before Execute returns, so no lock is needed.
	cfg.OnStats = func(s script.Stats) { run.engine = s }
	exec := script.New(d.bindTools(identity, tools, run), cfg)
	result, err := exec.Execute(execCtx, src, data)
	run.execCtx, run.failure = execCtx, err
	if err != nil {
		// The engine already produces descriptive messages (runtime errors, step-limit
		// and tool-timeout failures); surface them verbatim as an IsError result so the
		// calling agent can correct the script rather than seeing a transport error.
		return errorResult(err.Error()), nil
	}
	return fromMCPResult(result), nil
}

// reportUnbound logs the tools the script cannot call as a function of their
// own (script.UnboundTools), because their name shadows a builtin or collides
// with another tool's: at WARN the first time an identifier is seen, so an
// operator learns of it, and at DEBUG on every later run. It runs here, in
// the parent, because a sandbox child's log output is dropped when the script
// succeeds. Identifiers past maxUnboundWarned are logged at DEBUG only.
func (d *decorator) reportUnbound(ctx context.Context, tools []vmcp.Tool, run *scriptRun) {
	names := make([]string, 0, len(tools))
	for _, t := range tools {
		if t.Name != script.ExecuteToolScriptName {
			names = append(names, t.Name)
		}
	}
	for _, u := range script.UnboundTools(names) {
		reason := "collision"
		if u.Builtin {
			reason = "builtin"
		}
		attrs := []any{
			"identifier", u.Identifier, "reason", reason,
			"tool_count", len(u.Tools), "tools", u.Tools[:min(len(u.Tools), maxLoggedTools)],
		}
		const msg = "codemode: tool has no function of its own in scripts; callable only through call_tool"
		if d.firstUnbound(u.Identifier) {
			slog.WarnContext(ctx, msg, attrs...)
			continue
		}
		slog.DebugContext(ctx, msg, append(attrs, "script_hash", run.hash, "session_id", run.sessionID)...)
	}
}

// firstUnbound records identifier in d.unboundWarned and reports whether it
// was new. It reports false once the set is full.
func (d *decorator) firstUnbound(identifier string) bool {
	d.unboundMu.Lock()
	defer d.unboundMu.Unlock()
	if _, seen := d.unboundWarned[identifier]; seen || len(d.unboundWarned) >= maxUnboundWarned {
		return false
	}
	if d.unboundWarned == nil {
		d.unboundWarned = make(map[string]struct{})
	}
	d.unboundWarned[identifier] = struct{}{}
	return true
}

// finishScript logs the end of a script, records its telemetry and notifies the
// observer. None of these can change the tool result.
func (d *decorator) finishScript(
	ctx context.Context, span trace.Span, run *scriptRun, callErr error, elapsed time.Duration,
) {
	if callErr != nil && run.failure == nil {
		run.failure = callErr
	}
	stats := ScriptStats{
		ToolCalls:     int(run.toolCalls.Load()),
		Outcome:       run.outcome(),
		Duration:      elapsed,
		Steps:         run.engine.Steps,
		ParallelCalls: run.engine.ParallelCalls,
		ParallelTasks: run.engine.ParallelTasks,
	}

	// A failed script is the caller's error, triggered at request rate, so it
	// stays at DEBUG; toolhive_vmcp_script_executions{status} is the operator
	// signal. The error text is what the caller already received.
	logArgs := []any{
		"script_hash", run.hash, "session_id", run.sessionID,
		"status", string(stats.Outcome), "duration", elapsed,
		"tool_calls", stats.ToolCalls, "steps", stats.Steps,
		"parallel_calls", stats.ParallelCalls, "parallel_tasks", stats.ParallelTasks,
	}
	if run.failure != nil {
		logArgs = append(logArgs, "error", run.failure.Error())
	}
	slog.DebugContext(ctx, "codemode: script finished", logArgs...)
	// Unlike other failures these are logged at WARN: they are how an operator
	// finds that scripts need more memory than the sandbox allows, or that
	// someone is trying to exhaust it (the Go runtime of the sandbox can also
	// fault, rather than report running out of memory, when the OS refuses it
	// memory). Callers cannot raise their volume much: each line takes an
	// authenticated script that starts a process and fills its memory, and by
	// default at most two such scripts run at once.
	switch {
	case stats.Outcome == OutcomeMemoryLimit:
		slog.WarnContext(ctx, "codemode: script exceeded its memory limit",
			"script_hash", run.hash, "session_id", run.sessionID,
			"memory_limit_bytes", scriptMemoryLimit)
	case errors.Is(run.failure, script.ErrSandboxCrashed):
		slog.WarnContext(ctx, "codemode: script sandbox crashed",
			"script_hash", run.hash, "session_id", run.sessionID,
			"memory_limit_bytes", scriptMemoryLimit, "error", run.failure.Error())
	}

	d.cfg.Telemetry.finishScript(ctx, span, run.hash, stats)
	notify(ctx, d.cfg.OnScript, stats)
}

// virtualTool builds the execute_tool_script definition whose description enumerates the
// callable tools (everything in innerTools except the virtual tool itself).
func virtualTool(innerTools []vmcp.Tool) vmcp.Tool {
	meta := make([]script.Tool, 0, len(innerTools))
	for _, t := range innerTools {
		if t.Name == script.ExecuteToolScriptName {
			continue
		}
		meta = append(meta, script.Tool{Name: t.Name, Description: t.Description})
	}
	return vmcp.Tool{
		Name:        script.ExecuteToolScriptName,
		Description: script.GenerateToolDescription(meta),
		InputSchema: virtualToolInputSchema(),
	}
}

// bindTools converts the identity's advertised tools into engine-callable [script.Tool]
// values. Each Call closure routes through inner.CallTool with the captured identity, so
// the inner target is admission-checked, and applies the configured per-call timeout (the
// engine itself imposes none — see the [script.Tool].Call contract). The virtual tool is
// never bound, so a script cannot recurse into execute_tool_script. Every call,
// including one that fails or is denied, is counted on run, and runs in its own
// child span of the script span. Arguments are normalized by normalizeArguments
// before the inner call, so a call it rejects never reaches authorization or a
// backend.
func (d *decorator) bindTools(identity *auth.Identity, tools []vmcp.Tool, run *scriptRun) []script.Tool {
	out := make([]script.Tool, 0, len(tools))
	for _, t := range tools {
		if t.Name == script.ExecuteToolScriptName {
			continue
		}
		name := t.Name // capture per iteration for the closure
		out = append(out, script.Tool{
			Name:        name,
			Description: t.Description,
			Call: func(callCtx context.Context, arguments map[string]any) (*mcp.CallToolResult, error) {
				run.toolCalls.Add(1)
				callCtx, span := d.cfg.Telemetry.startToolCall(callCtx, name)
				// Authorization and the backend both get the normalized
				// arguments, so the backend acts on exactly what was authorized.
				arguments, err := normalizeArguments(arguments)
				if err != nil {
					endToolCall(span, true)
					return nil, err
				}
				if d.cfg.ToolCallTimeout > 0 {
					var cancel context.CancelFunc
					callCtx, cancel = context.WithTimeout(callCtx, d.cfg.ToolCallTimeout)
					defer cancel()
				}
				// Inner calls carry no client _meta: the script originates them, so there is
				// no protocol metadata to forward.
				res, err := d.VMCP.CallTool(callCtx, identity, name, arguments, nil)
				endToolCall(span, err != nil || (res != nil && res.IsError))
				if err != nil {
					if errors.Is(callCtx.Err(), context.DeadlineExceeded) {
						run.timedOut.Store(true)
					}
					// Don't echo the denied tool name back into the script result: a generic
					// message keeps code mode from becoming a probe for which tools exist vs.
					// which are denied. (The admission filter already excludes denied tools
					// from the bound set; this guards the narrower allow-list/deny-call gap.)
					if errors.Is(err, vmcp.ErrAuthorizationFailed) {
						return nil, errors.New(vmcp.DenyMessageToolCall)
					}
					return nil, err
				}
				return toMCPResult(res), nil
			},
		})
	}
	return out
}

// scriptHash returns a short, stable identifier for a script body: the first
// 16 hex characters of its SHA-256. It lets logs and spans correlate runs of
// the same script without carrying the body.
func scriptHash(src string) string {
	sum := sha256.Sum256([]byte(src))
	return hex.EncodeToString(sum[:8])
}

// sessionIDOf returns the MCP session ID of the request ctx belongs to, or ""
// for a request without one (a Modern stateless request, or a direct call).
// It reads the session the SDK put on ctx; core.VMCP.CallTool has no session
// parameter, and this is for logs only.
func sessionIDOf(ctx context.Context) string {
	if session := server.ClientSessionFromContext(ctx); session != nil {
		return session.SessionID()
	}
	return ""
}

// principalOf returns a log-safe principal identifier for identity, or "anonymous" when
// no identity is bound. It returns only the subject — never the token or other claims.
func principalOf(identity *auth.Identity) string {
	if identity == nil || identity.Subject == "" {
		return "anonymous"
	}
	return identity.Subject
}

// extractData reads the optional "data" argument as a string-keyed map. A nil/absent
// value yields a nil map (no injected variables); any other type is a usage error.
func extractData(args map[string]any) (map[string]any, error) {
	raw, ok := args["data"]
	if !ok || raw == nil {
		return nil, nil
	}
	data, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("'data' argument must be an object, got %T", raw)
	}
	return data, nil
}

// errorResult builds an IsError tool result carrying msg as text content.
func errorResult(msg string) *vmcp.ToolCallResult {
	return &vmcp.ToolCallResult{
		Content: []vmcp.Content{{Type: vmcp.ContentTypeText, Text: msg}},
		IsError: true,
	}
}

// toMCPResult converts a core [vmcp.ToolCallResult] into the mcp-go result the script
// engine consumes for an inner tool call.
//
// StructuredContent goes through conversion.ToMCPStructuredContent: a nil map[string]any
// placed in the mcp-go `any` field directly would be a non-nil interface wrapping a typed
// nil, which the engine's result parser treats as present and prefers over the text
// content — silently dropping it.
//
// vMCP no longer synthesizes StructuredContent from Content, so an inner result without
// structuredContent and without a text item (for example only an image or a blob
// resource) reaches the script as None: binary payloads are not passed into scripts.
func toMCPResult(r *vmcp.ToolCallResult) *mcp.CallToolResult {
	if r == nil {
		return nil
	}
	return &mcp.CallToolResult{
		Result:            mcp.Result{Meta: conversion.ToMCPMeta(r.Meta)},
		Content:           conversion.ToMCPContents(r.Content),
		StructuredContent: conversion.ToMCPStructuredContent(r.StructuredContent),
		IsError:           r.IsError,
	}
}

// fromMCPResult converts the engine's mcp-go script result back into a core
// [vmcp.ToolCallResult] so it can cross the core.VMCP boundary (no mcp-go types leak out).
func fromMCPResult(r *mcp.CallToolResult) *vmcp.ToolCallResult {
	if r == nil {
		return nil
	}
	out := &vmcp.ToolCallResult{
		Content: conversion.ConvertMCPContents(r.Content),
		IsError: r.IsError,
		Meta:    conversion.FromMCPMeta(r.Meta),
	}
	// Per the MCP spec, structuredContent is "returned as a JSON object", so it maps to
	// map[string]any. A non-object value is a protocol violation; the type assertion
	// intentionally drops it (leaving the text content as the result) rather than
	// propagating malformed structured output. vmcp.ToolCallResult.StructuredContent is
	// itself typed map[string]any, so a non-object could not round-trip regardless.
	if sc, ok := r.StructuredContent.(map[string]any); ok {
		out.StructuredContent = sc
	}
	return out
}
