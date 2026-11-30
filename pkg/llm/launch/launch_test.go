// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package launch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/llm"
	"github.com/stacklok/toolhive/pkg/llmgateway"
)

// helperEnv marks the test binary re-executed as the fake child tool.
const helperEnv = "LAUNCH_TEST_HELPER"

// TestMain lets the test binary double as the launched tool: when helperEnv
// is set it prints what it received and exits with LAUNCH_TEST_EXIT.
func TestMain(m *testing.M) {
	if os.Getenv(helperEnv) == "1" {
		fmt.Printf("base=%s path=%s args=%s\n",
			os.Getenv("GOOGLE_GEMINI_BASE_URL"), os.Getenv("PATH"), strings.Join(os.Args[1:], " "))
		code, _ := strconv.Atoi(os.Getenv("LAUNCH_TEST_EXIT"))
		os.Exit(code)
	}
	os.Exit(m.Run())
}

type stubTokenSource struct {
	err   error
	calls atomic.Int32
}

func (s *stubTokenSource) Token(context.Context) (string, error) {
	s.calls.Add(1)
	return "tok", s.err
}

// fakeResolver resolves any name to the test binary acting as the tool.
type fakeResolver struct {
	binary   string
	exitCode int
	err      error
}

func (r *fakeResolver) ResolveLLMLaunch(_, proxyBaseURL string) (llmgateway.LaunchSpec, error) {
	if r.err != nil {
		return llmgateway.LaunchSpec{}, r.err
	}
	return llmgateway.LaunchSpec{
		Client: "fake",
		Binary: r.binary,
		Env: []string{
			helperEnv + "=1",
			"LAUNCH_TEST_EXIT=" + strconv.Itoa(r.exitCode),
			"GOOGLE_GEMINI_BASE_URL=" + llmgateway.ProxyOriginOf(proxyBaseURL),
			// Overrides the inherited PATH, proving launch values win.
			"PATH=launch-override",
		},
		Args: []string{"--settings", "x"},
	}, nil
}

func TestRun(t *testing.T) {
	t.Parallel()

	self, err := os.Executable()
	require.NoError(t, err)

	tests := []struct {
		name       string
		resolver   *fakeResolver
		loginErr   error
		wantErr    string
		wantCode   int
		wantLogin  bool
		wantOutput bool
	}{
		{
			name:       "passes env and args and succeeds",
			resolver:   &fakeResolver{binary: self},
			wantLogin:  true,
			wantOutput: true,
		},
		{
			name:       "propagates the child's exit code",
			resolver:   &fakeResolver{binary: self, exitCode: 3},
			wantErr:    "exited with status 3",
			wantCode:   3,
			wantLogin:  true,
			wantOutput: true,
		},
		{
			name:      "login failure stops before the child starts",
			resolver:  &fakeResolver{binary: self},
			loginErr:  errors.New("idp down"),
			wantErr:   "LLM gateway login failed: idp down",
			wantLogin: true,
		},
		{
			name:     "resolver error stops before login",
			resolver: &fakeResolver{err: errors.New(`unknown client "nope"`)},
			wantErr:  `unknown client "nope"`,
		},
		{
			name:     "missing binary stops before login",
			resolver: &fakeResolver{binary: "thv-launch-test-no-such-binary"},
			wantErr:  "was not found on PATH",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			login := &stubTokenSource{err: tt.loginErr}
			var stdout, stderr bytes.Buffer

			err := Run(context.Background(), Options{
				Client:   "fake",
				Args:     []string{"-p=hello"},
				Config:   &llm.Config{GatewayURL: "https://gateway.example.com"},
				Login:    login,
				Session:  &stubTokenSource{},
				Resolver: tt.resolver,
				Stdout:   &stdout,
				Stderr:   &stderr,
			})

			if tt.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tt.wantErr)
			}
			var exitErr *ExitError
			if tt.wantCode != 0 {
				require.ErrorAs(t, err, &exitErr)
				assert.Equal(t, tt.wantCode, exitErr.Code)
			} else {
				assert.False(t, errors.As(err, &exitErr))
			}
			assert.Equal(t, tt.wantLogin, login.calls.Load() == 1, "login pre-warm calls")

			if !tt.wantOutput {
				assert.Empty(t, stdout.String(), "the child must not have run")
				return
			}
			out := stdout.String()
			assert.Regexp(t, `base=http://127\.0\.0\.1:[1-9][0-9]* `, out, "base URL is the ephemeral proxy origin")
			assert.Contains(t, out, "path=launch-override")
			assert.Contains(t, out, "args=--settings x -p=hello", "launch args precede the user's")
		})
	}
}
