// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mcpserver "github.com/stacklok/toolhive-core/mcpcompat/server"
	"github.com/stacklok/toolhive/pkg/mcp/instructions"
	"github.com/stacklok/toolhive/pkg/mcp/toolcalldetails"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/aggregator"
	"github.com/stacklok/toolhive/pkg/vmcp/callbinding"
	"github.com/stacklok/toolhive/pkg/vmcp/optimizer"
	"github.com/stacklok/toolhive/pkg/vmcp/server"
)

const (
	gitInstructions  = "[git]\nUse git."
	jiraInstructions = "[jira]\nUse jira."
)

// newInstructionsServer builds a vMCP over three backends with one tool each:
// git, a Legacy one, and jira, a Modern one, send instructions, and silent
// sends none. Its Cedar policies admit alice to every tool, bob to the tool of
// jira alone, and anyone else to none.
func newInstructionsServer(t *testing.T, cfg *instructions.Config, configure ...func(*server.Config)) *lcServer {
	t.Helper()
	git := mcp.NewServer(&mcp.Implementation{Name: "git", Version: "1.0.0"}, &mcp.ServerOptions{Instructions: "Use git."})
	mcp.AddTool(git, &mcp.Tool{Name: "clone"}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{}, nil, nil
	})
	gitServer := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return git }, nil))
	t.Cleanup(func() {
		// The session a caller starts keeps a stream to git open.
		gitServer.CloseClientConnections()
		gitServer.Close()
	})

	return newLCServerWithConfig(t, map[string]string{
		"git":    gitServer.URL,
		"jira":   (&lcModernBackend{tools: []string{"create_issue"}, instructions: "Use jira."}).start(t),
		"silent": (&lcModernBackend{tools: []string{"ping"}}).start(t),
	}, func(serverCfg *server.Config) {
		serverCfg.Instructions = cfg
		for _, change := range configure {
			change(serverCfg)
		}
	},
		`permit(principal == Client::"alice", action == Action::"call_tool", resource);`,
		`permit(principal == Client::"bob", action == Action::"call_tool", resource == Tool::"create_issue");`)
}

// token registers a token of subject, bound to the call entry names unless it is
// nil, and returns it.
func (s *lcServer) token(subject string, entry map[string]any) string {
	n := s.tokens.Add(1)
	token := fmt.Sprintf("token-%d", n)
	claims := map[string]any{"iss": "https://issuer.example.com", "sub": subject}
	if entry != nil {
		claims["jti"] = token
		claims["exp"] = float64(time.Now().Add(time.Hour).Unix())
		claims["authorization_details"] = []any{entry}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.claims[token] = claims
	return token
}

// connect sends the request a client connects with, an initialize or a
// server/discover one, as the holder of token, and returns the result.
func (s *lcServer) connect(ctx context.Context, token, method string) (map[string]any, error) {
	params := `{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}`
	if method == "server/discover" {
		params = `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",` +
			`"io.modelcontextprotocol/clientCapabilities":{}}}`
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url+"/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":`+params+`}`))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	if method == "server/discover" {
		req.Header.Set("Mcp-Protocol-Version", "2026-07-28")
		req.Header.Set("Mcp-Method", method)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err == nil && strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		body, err = callbinding.SSEResponse(body)
	}
	if err != nil {
		return nil, err
	}
	var response struct {
		Result map[string]any `json:"result"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK || response.Result == nil {
		return nil, fmt.Errorf("%s: status %d, body %s", method, resp.StatusCode, body)
	}
	return response.Result, nil
}

// connectPaths are the ways a client receives vMCP's instructions.
var connectPaths = []struct {
	name      string
	method    string
	configure func(*server.Config)
	// silent is set for the answer that has no forwarded text. The SDK gives
	// it while the Modern gate is closed, as it is with the optimizer, and asks
	// no backend for it. It offers no Modern version, so a client that receives
	// it sends an initialize next.
	silent bool
}{
	{name: "initialize", method: "initialize", configure: func(*server.Config) {}},
	{name: "server/discover", method: "server/discover", configure: func(*server.Config) {}},
	{name: "initialize with the optimizer", method: "initialize", configure: withOptimizer},
	{name: "server/discover with the optimizer", method: "server/discover", configure: withOptimizer, silent: true},
}

func withOptimizer(cfg *server.Config) {
	cfg.OptimizerFactory = func(context.Context, []mcpserver.ServerTool) (optimizer.Optimizer, error) {
		return &fakeOptimizer{}, nil
	}
}

// TestIntegration_ForwardInstructions verifies that every way to connect gives
// a caller the instructions of exactly the backends it may use, and that no
// shared cache may keep them.
func TestIntegration_ForwardInstructions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cfg  *instructions.Config
		// want maps a caller to the instructions it receives, empty when the
		// result has none.
		want map[string]string
	}{
		{
			name: "forward and a value",
			cfg:  &instructions.Config{Value: "policy", Forward: &instructions.Forward{}},
			want: map[string]string{
				"alice": gitInstructions + "\n\n" + jiraInstructions + "\n\npolicy",
				"bob":   jiraInstructions + "\n\npolicy",
				"carol": "policy",
			},
		},
		{
			name: "forward alone",
			cfg:  &instructions.Config{Forward: &instructions.Forward{}},
			want: map[string]string{
				"alice": gitInstructions + "\n\n" + jiraInstructions,
				"bob":   jiraInstructions,
				"carol": "",
			},
		},
		{
			name: "instructions that do not fit are left out",
			cfg:  &instructions.Config{Forward: &instructions.Forward{MaxLength: len(gitInstructions)}},
			want: map[string]string{"alice": gitInstructions, "bob": "", "carol": ""},
		},
		{
			name: "forward not set",
			cfg:  &instructions.Config{Value: "policy"},
			want: map[string]string{"alice": "policy", "bob": "policy", "carol": "policy"},
		},
		{name: "instructions not set", want: map[string]string{"alice": "", "bob": "", "carol": ""}},
	}
	for _, tt := range tests {
		for _, path := range connectPaths {
			t.Run(tt.name+"/"+path.name, func(t *testing.T) {
				t.Parallel()
				s := newInstructionsServer(t, tt.cfg, path.configure)
				for subject, want := range tt.want {
					result, err := s.connect(t.Context(), s.token(subject, nil), path.method)
					require.NoError(t, err)
					if path.silent && tt.cfg != nil {
						want = tt.cfg.Value
					}
					if want == "" {
						assert.NotContains(t, result, "instructions", subject)
						continue
					}
					assert.Equal(t, want, result["instructions"], subject)
					if path.method == "server/discover" && !path.silent {
						assert.Equal(t, "private", result["cacheScope"], subject)
					}
				}
			})
		}
	}
}

// TestIntegration_ForwardInstructions_BoundToken verifies that a token bound to
// one call gets the instructions of that call's server alone, also after its
// subject connected with a token that is not bound: both share one cached view.
func TestIntegration_ForwardInstructions_BoundToken(t *testing.T) {
	t.Parallel()

	hash, err := callbinding.ArgumentsSHA256(json.RawMessage(`{}`))
	require.NoError(t, err)
	entries := map[string]map[string]any{
		"list call": {"type": toolcalldetails.Type, "server": "jira", "method": "tools/list"},
		"tool call": {
			"type": toolcalldetails.Type, "server": "jira", "tool": "create_issue",
			"arguments_sha256": hash, "operation_id": "op-1",
		},
		"list call of a server without instructions": {"type": toolcalldetails.Type, "server": "silent", "method": "tools/list"},
	}
	want := map[string]any{"list call": jiraInstructions, "tool call": jiraInstructions}
	for _, path := range connectPaths[:2] {
		t.Run(path.name, func(t *testing.T) {
			t.Parallel()
			s := newInstructionsServer(t, &instructions.Config{Forward: &instructions.Forward{}})
			result, err := s.connect(t.Context(), s.token("alice", nil), path.method)
			require.NoError(t, err)
			require.Equal(t, gitInstructions+"\n\n"+jiraInstructions, result["instructions"])
			for name, entry := range entries {
				result, err := s.connect(t.Context(), s.token("alice", entry), path.method)
				require.NoError(t, err, name)
				assert.Equal(t, want[name], result["instructions"], name)
			}
		})
	}
}

// TestIntegration_ForwardInstructions_NoExtraAggregation verifies that
// forwarding adds no round of backend queries to a connect.
func TestIntegration_ForwardInstructions_NoExtraAggregation(t *testing.T) {
	t.Parallel()

	for _, path := range connectPaths {
		t.Run(path.name, func(t *testing.T) {
			t.Parallel()
			var rounds [2]int32
			for i, forward := range []*instructions.Forward{nil, {}} {
				s := newInstructionsServer(t, &instructions.Config{Value: "policy", Forward: forward}, path.configure)
				_, err := s.connect(t.Context(), s.token("alice", nil), path.method)
				require.NoError(t, err)
				rounds[i] = s.agg.calls.Load()
			}
			assert.Equal(t, rounds[0], rounds[1])
		})
	}
}

// TestIntegration_ForwardInstructions_ConcurrentCallers verifies that callers
// who connect at the same time each receive their own text.
func TestIntegration_ForwardInstructions_ConcurrentCallers(t *testing.T) {
	t.Parallel()

	s := newInstructionsServer(t, &instructions.Config{Forward: &instructions.Forward{}})
	want := map[string]any{"alice": gitInstructions + "\n\n" + jiraInstructions, "bob": jiraInstructions, "carol": nil}
	var wg sync.WaitGroup
	for range 10 {
		for subject, text := range want {
			for _, path := range connectPaths[:2] {
				wg.Go(func() {
					result, err := s.connect(t.Context(), s.token(subject, nil), path.method)
					if assert.NoError(t, err) {
						assert.Equal(t, text, result["instructions"], subject)
					}
				})
			}
		}
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("timeout waiting for the concurrent callers")
	}
}

// TestIntegration_ForwardInstructions_BackendTrouble verifies that a backend
// vMCP does not use adds no instructions, and that a client connects as it does
// without forwarding, after one round of backend queries, when no backend can
// be read.
func TestIntegration_ForwardInstructions_BackendTrouble(t *testing.T) {
	t.Parallel()

	forward := &instructions.Config{Value: "policy", Forward: &instructions.Forward{}}
	t.Run("unhealthy backend", func(t *testing.T) {
		t.Parallel()
		s := newInstructionsServer(t, forward)
		s.registry.setStatus("jira", vmcp.BackendUnhealthy)
		result, err := s.connect(t.Context(), s.token("alice", nil), "initialize")
		require.NoError(t, err)
		assert.Equal(t, gitInstructions+"\n\npolicy", result["instructions"])
	})
	t.Run("aggregation fails", func(t *testing.T) {
		t.Parallel()
		broken := &brokenAggregator{}
		s := newInstructionsServer(t, forward, func(cfg *server.Config) { cfg.Aggregator = broken })
		result, err := s.connect(t.Context(), s.token("alice", nil), "initialize")
		require.NoError(t, err)
		assert.Equal(t, "policy", result["instructions"])
		assert.Equal(t, int32(1), broken.calls.Load())
	})
}

// brokenAggregator counts the aggregations and fails each one.
type brokenAggregator struct {
	aggregator.Aggregator
	calls atomic.Int32
}

func (a *brokenAggregator) AggregateCapabilities(
	context.Context, []vmcp.Backend,
) (*aggregator.AggregatedCapabilities, error) {
	a.calls.Add(1)
	return nil, aggregator.ErrNoBackendCapabilities
}
