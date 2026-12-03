// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package gitresolver

import (
	"bytes"
	"log/slog"
	"testing"

	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeEnv builds an EnvFunc that returns values from the given map.
func fakeEnv(vars map[string]string) EnvFunc {
	return func(key string) string {
		return vars[key]
	}
}

func TestResolveAuthWith(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		cloneURL    string
		envVars     map[string]string
		expectNil   bool
		expectToken string
	}{
		{
			name:      "no env vars set",
			cloneURL:  "https://github.com/org/repo",
			envVars:   map[string]string{},
			expectNil: true,
		},
		{
			name:        "GITHUB_TOKEN sent to github.com",
			cloneURL:    "https://github.com/org/repo",
			envVars:     map[string]string{"GITHUB_TOKEN": "ghp_test123"},
			expectToken: "ghp_test123",
		},
		{
			name:      "GITHUB_TOKEN NOT sent to gitlab.com",
			cloneURL:  "https://gitlab.com/org/repo",
			envVars:   map[string]string{"GITHUB_TOKEN": "ghp_test123"},
			expectNil: true,
		},
		{
			name:      "GITHUB_TOKEN NOT sent to evil host",
			cloneURL:  "https://evil.com/org/repo",
			envVars:   map[string]string{"GITHUB_TOKEN": "ghp_secret"},
			expectNil: true,
		},
		{
			name:        "GITLAB_TOKEN sent to gitlab.com",
			cloneURL:    "https://gitlab.com/org/repo",
			envVars:     map[string]string{"GITLAB_TOKEN": "glpat-test123"},
			expectToken: "glpat-test123",
		},
		{
			name:      "GITLAB_TOKEN NOT sent to github.com",
			cloneURL:  "https://github.com/org/repo",
			envVars:   map[string]string{"GITLAB_TOKEN": "glpat-test123"},
			expectNil: true,
		},
		{
			name:        "GIT_TOKEN sent to any host",
			cloneURL:    "https://custom-git.example.com/org/repo",
			envVars:     map[string]string{"GIT_TOKEN": "token123"},
			expectToken: "token123",
		},
		{
			name:     "GITHUB_TOKEN takes precedence over GIT_TOKEN on github.com",
			cloneURL: "https://github.com/org/repo",
			envVars: map[string]string{
				"GITHUB_TOKEN": "ghp_first",
				"GIT_TOKEN":    "fallback",
			},
			expectToken: "ghp_first",
		},
		{
			name:     "GIT_TOKEN used on github.com when GITHUB_TOKEN absent",
			cloneURL: "https://github.com/org/repo",
			envVars: map[string]string{
				"GIT_TOKEN": "fallback",
			},
			expectToken: "fallback",
		},
		{
			name:     "GIT_TOKEN sent to a host listed in GIT_TOKEN_HOSTS",
			cloneURL: "https://git.example.com/org/repo",
			envVars: map[string]string{
				"GIT_TOKEN":       "scoped",
				"GIT_TOKEN_HOSTS": "git.example.com",
			},
			expectToken: "scoped",
		},
		{
			name:     "GIT_TOKEN_HOSTS entries are trimmed and case-insensitive",
			cloneURL: "https://GIT.Example.com/org/repo",
			envVars: map[string]string{
				"GIT_TOKEN":       "scoped",
				"GIT_TOKEN_HOSTS": " other.example.org , git.example.COM ",
			},
			expectToken: "scoped",
		},
		{
			name:     "GIT_TOKEN_HOSTS entries with a port match the hostname",
			cloneURL: "https://git.example.com:8443/org/repo",
			envVars: map[string]string{
				"GIT_TOKEN":       "scoped",
				"GIT_TOKEN_HOSTS": "git.example.com:8443,[fd00::1]:3000",
			},
			expectToken: "scoped",
		},
		{
			name:     "GIT_TOKEN NOT sent to a host missing from GIT_TOKEN_HOSTS",
			cloneURL: "https://attacker.example/org/repo",
			envVars: map[string]string{
				"GIT_TOKEN":       "scoped",
				"GIT_TOKEN_HOSTS": "git.example.com",
			},
			expectNil: true,
		},
		{
			name:     "GIT_TOKEN_HOSTS matches the hostname exactly, not a suffix",
			cloneURL: "https://git.example.com.attacker.example/org/repo",
			envVars: map[string]string{
				"GIT_TOKEN":       "scoped",
				"GIT_TOKEN_HOSTS": "git.example.com",
			},
			expectNil: true,
		},
		{
			name:     "GIT_TOKEN NOT used on github.com when GIT_TOKEN_HOSTS omits it",
			cloneURL: "https://github.com/org/repo",
			envVars: map[string]string{
				"GIT_TOKEN":       "scoped",
				"GIT_TOKEN_HOSTS": "git.example.com",
			},
			expectNil: true,
		},
		{
			name:     "GIT_TOKEN_HOSTS does not affect GITHUB_TOKEN",
			cloneURL: "https://github.com/org/repo",
			envVars: map[string]string{
				"GITHUB_TOKEN":    "ghp_first",
				"GIT_TOKEN":       "scoped",
				"GIT_TOKEN_HOSTS": "git.example.com",
			},
			expectToken: "ghp_first",
		},
		{
			name:     "GIT_TOKEN_HOSTS with no usable entry sends GIT_TOKEN nowhere",
			cloneURL: "https://git.example.com/org/repo",
			envVars: map[string]string{
				"GIT_TOKEN":       "scoped",
				"GIT_TOKEN_HOSTS": " , ,",
			},
			expectNil: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			auth := ResolveAuthWith(fakeEnv(tt.envVars), tt.cloneURL)

			if tt.expectNil {
				assert.Nil(t, auth)
				return
			}

			require.NotNil(t, auth)
			basicAuth, ok := auth.(*githttp.BasicAuth)
			require.True(t, ok, "expected *githttp.BasicAuth")
			assert.Equal(t, "x-access-token", basicAuth.Username)
			assert.Equal(t, tt.expectToken, basicAuth.Password)
		})
	}
}

func TestUnscopedTokenWarner(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		hosts []string
		want  []bool
	}{
		{
			name:  "first use of a host warns, repeats do not",
			hosts: []string{"a.example", "a.example", "b.example", "a.example"},
			want:  []bool{true, false, true, false},
		},
		{
			name:  "host comparison is case-insensitive",
			hosts: []string{"a.example", "A.Example"},
			want:  []bool{true, false},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w := newUnscopedTokenWarner(8)
			for i, host := range tt.hosts {
				assert.Equal(t, tt.want[i], w.firstUse(host), "call %d (%s)", i, host)
			}
		})
	}
}

// The set of remembered hosts is bounded: once full it starts over, so a
// stream of distinct hosts cannot grow it without limit. A host seen before
// the reset warns again afterwards, at most once per reset.
func TestUnscopedTokenWarnerIsBounded(t *testing.T) {
	t.Parallel()

	w := newUnscopedTokenWarner(2)
	assert.True(t, w.firstUse("a.example"))
	assert.True(t, w.firstUse("b.example"))
	assert.True(t, w.firstUse("c.example")) // set full: reset, then remember c
	assert.LessOrEqual(t, len(w.seen), 2)
	assert.True(t, w.firstUse("a.example"))
	assert.False(t, w.firstUse("c.example"))
}

//nolint:paralleltest // slog.SetDefault and unscopedWarner are process-global state
func TestResolveAuthWithWarnsOncePerHostWhenUnscoped(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	// A fresh warner, so the test does not depend on which hosts earlier
	// tests or earlier runs (-count=N) have already warned about.
	prevWarner := unscopedWarner
	unscopedWarner = newUnscopedTokenWarner(unscopedTokenWarnHosts)
	t.Cleanup(func() { unscopedWarner = prevWarner })

	const host = "warn-once.example"
	env := fakeEnv(map[string]string{"GIT_TOKEN": "tok-canary-123"})

	for range 3 {
		require.NotNil(t, ResolveAuthWith(env, "https://"+host+"/org/repo"))
	}

	out := buf.String()
	assert.Equal(t, 1, bytes.Count(buf.Bytes(), []byte("level=WARN")), "expected exactly one WARN, got:\n%s", out)
	assert.Contains(t, out, "set GIT_TOKEN_HOSTS")
	assert.Contains(t, out, host)
	assert.Contains(t, out, "future release")
	assert.NotContains(t, out, "tok-canary-123", "the token value must never be logged")

	// A scoped GIT_TOKEN never warns.
	buf.Reset()
	scoped := fakeEnv(map[string]string{"GIT_TOKEN": "scoped-value", "GIT_TOKEN_HOSTS": host})
	require.NotNil(t, ResolveAuthWith(scoped, "https://"+host+"/org/repo"))
	assert.Empty(t, buf.String())
}
