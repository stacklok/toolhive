// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package script

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
	"github.com/stacklok/toolhive/pkg/script/internal/sandbox"
)

// init turns this process into a sandbox child when it was started as one.
// It runs at package initialization, before main, so every executable that
// can run scripts can also be their sandbox, with no hook in its main, and
// the child never runs the server's own startup. The packages this one
// imports are initialized by then, and the child needs no others.
func init() {
	if len(os.Args) == 3 && os.Args[1] == sandbox.Arg {
		os.Exit(runSandboxChild(os.Args[2]))
	}
}

// runSandboxChild runs one script for the parent at the other end of stdin
// and stdout, and returns the process exit code.
func runSandboxChild(limitArg string) int {
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "script sandbox:", err)
		return 2
	}
	limit, err := strconv.ParseUint(limitArg, 10, 64)
	if err != nil {
		return fail(fmt.Errorf("invalid memory limit: %w", err))
	}
	// Before anything of the script is read.
	if err := sandbox.LimitMemory(limit); err != nil {
		return fail(err)
	}

	// Only protocol messages go to stdout; anything else that writes to
	// os.Stdout lands on stderr instead.
	out := os.Stdout
	os.Stdout = os.Stderr
	conn := sandbox.NewConn(os.Stdin, out)

	msg, err := conn.Receive()
	if err != nil {
		return fail(err)
	}
	if msg.Start == nil {
		return fail(errors.New("first message is not start"))
	}
	done := runSandboxed(conn, msg.Start)
	if err := conn.Send(&sandbox.Message{Done: done}); err != nil {
		if !errors.Is(err, sandbox.ErrMessageTooLarge) {
			return fail(err)
		}
		done.Result = nil
		done.Error = fmt.Sprintf("script execution failed: script result is larger than %d MiB",
			sandbox.MaxMessageBytes>>20)
		if err := conn.Send(&sandbox.Message{Done: done}); err != nil {
			return fail(err)
		}
	}
	return 0
}

// runSandboxed runs the script start describes, with each tool call going to
// the parent, and returns how it ended.
func runSandboxed(conn *sandbox.Conn, start *sandbox.Start) *sandbox.Done {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := sandbox.NewClient(conn)
	// When the parent goes away, stop the script at its next step.
	go client.Run(cancel)

	done := &sandbox.Done{}
	decoded, err := sandbox.DecodeData(start.Data)
	if err != nil {
		done.Error = err.Error()
		return done
	}
	data, _ := decoded.(map[string]any)

	tools := make([]Tool, len(start.Tools))
	for i, t := range start.Tools {
		tools[i] = Tool{
			Name:        t.Name,
			Description: t.Description,
			Call: func(ctx context.Context, args map[string]any) (*mcp.CallToolResult, error) {
				raw, err := client.Call(ctx, t.Name, args)
				if err != nil {
					return nil, err
				}
				var res mcp.CallToolResult
				if err := json.Unmarshal(raw, &res); err != nil {
					return nil, fmt.Errorf("decode tool result: %w", err)
				}
				return &res, nil
			},
		}
	}

	cfg := &Config{
		StepLimit:   start.StepLimit,
		ParallelMax: start.ParallelMax,
		OnStats: func(s Stats) {
			done.Stats = sandbox.Stats{Steps: s.Steps, ParallelCalls: s.ParallelCalls, ParallelTasks: s.ParallelTasks}
		},
	}
	result, err := New(tools, cfg).Execute(ctx, start.Script, data)
	if err != nil {
		done.Error = err.Error()
		done.StepLimit = errors.Is(err, ErrStepLimitExceeded)
		return done
	}
	if done.Result, err = json.Marshal(result); err != nil {
		done.Error = fmt.Sprintf("script execution failed: encode result: %v", err)
	}
	return done
}
