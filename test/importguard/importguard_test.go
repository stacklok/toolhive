// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package importguard_test keeps heavy dependencies out of the transitive,
// non-test imports of light packages, which golangci depguard cannot see.
package importguard_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const thv = "github.com/stacklok/toolhive/"

// A trailing slash forbids the path and everything below it; otherwise the
// match is exact, so light subpackages such as pkg/container/runtime pass.
var heavyModules = []string{
	"k8s.io/client-go/",
	"sigs.k8s.io/controller-runtime/",
	"github.com/redis/go-redis/",
	"modernc.org/sqlite/",
	"github.com/mattn/go-sqlite3/",
	"github.com/ncruces/go-sqlite3/",
	"github.com/docker/",
	"github.com/moby/",
}

var heavyBackends = slices.Concat(heavyModules, []string{
	thv + "pkg/workloads",
	thv + "pkg/runner",
	thv + "pkg/container",
	thv + "pkg/k8s",
	thv + "pkg/vmcp/status",
	thv + "pkg/vmcp/workloads",
	thv + "pkg/vmcp/optimizer/internal/toolstore",
})

var runtimeBackends = slices.Concat(heavyModules, []string{
	thv + "pkg/container/docker/",
	thv + "pkg/container/kubernetes/",
	thv + "pkg/runner",
	thv + "pkg/transport",
	thv + "pkg/k8s",
})

var listerBackends = slices.Concat(runtimeBackends, []string{
	thv + "pkg/client/",
	thv + "pkg/workloads",
	thv + "pkg/vmcp/workloads/",
})

var leafExtras = []string{
	"github.com/1password/onepassword-sdk-go/",
	"github.com/tetratelabs/wazero/",
	"authelia.com/provider/oauth2/",
	"go.opentelemetry.io/otel/sdk/",
}

var leaf = slices.Concat(heavyBackends, leafExtras)

var guarded = map[string][]string{
	"pkg/config":          leaf,
	"pkg/secrets":         leaf,
	"pkg/llm":             leaf,
	"pkg/core":            leaf,
	"pkg/transport/types": leaf,
	"pkg/networking":      leaf,
	"pkg/fileutils":       leaf,
	"pkg/workloads/types": leaf,
	"pkg/oauthproto":      leaf,

	"pkg/container":          runtimeBackends,
	"pkg/workloads/statuses": runtimeBackends,
	"pkg/workloads/lister":   listerBackends,

	"pkg/vmcp":                            heavyBackends,
	"pkg/vmcp/aggregator":                 heavyBackends,
	"pkg/vmcp/server":                     heavyBackends,
	"pkg/vmcp/router":                     heavyBackends,
	"pkg/vmcp/session":                    heavyBackends,
	"pkg/vmcp/client":                     heavyBackends,
	"pkg/vmcp/config":                     heavyBackends,
	"pkg/vmcp/auth":                       heavyBackends,
	"pkg/vmcp/auth/factory":               heavyBackends,
	"pkg/vmcp/auth/strategies":            heavyBackends,
	"pkg/vmcp/callbinding":                heavyBackends,
	"pkg/authserver":                      heavyBackends,
	"pkg/authserver/storage":              heavyBackends,
	"pkg/authserver/runner":               heavyBackends,
	"pkg/authserver/server/registration":  heavyBackends,
	"pkg/authserver/server/tokenexchange": heavyBackends,
	"pkg/auth":                            heavyBackends,
	"pkg/auth/upstreamtoken":              heavyBackends,
	"pkg/audit":                           heavyBackends,
}

func TestLightPackagesAvoidHeavyDeps(t *testing.T) {
	t.Parallel()

	for _, cfg := range buildConfigs() {
		t.Run(strings.Join(cfg, ","), func(t *testing.T) {
			t.Parallel()

			graph := importGraph(t, cfg)
			for _, rel := range slices.Sorted(maps.Keys(guarded)) {
				for _, chain := range forbiddenChains(graph, thv+rel, guarded[rel]) {
					t.Errorf("%s must not import %s; chain:\n\t%s",
						thv+rel,
						chain[len(chain)-1],
						strings.Join(chain, "\n\t-> "))
				}
			}
		})
	}
}

func TestMatchRule(t *testing.T) {
	t.Parallel()

	for path, want := range map[string]bool{
		"github.com/redis/go-redis/v9":        true,
		"modernc.org/sqlite":                  true,
		"github.com/moby/moby/client":         true,
		thv + "pkg/container":                 true,
		thv + "pkg/container/runtime":         false,
		thv + "pkg/workloads/naming":          false,
		"github.com/redis/go-redisextra":      false,
		"go.opentelemetry.io/otel/sdk/metric": true,
	} {
		_, got := matchRule(path, leaf)
		require.Equal(t, want, got, path)
	}
}

// buildConfigs covers the released platforms as released
// (`CGO_ENABLED=0 -tags=netgo`) and with cgo.
func buildConfigs() [][]string {
	var cfgs [][]string
	for _, goos := range []string{"linux", "darwin", "windows"} {
		for _, goarch := range []string{"amd64", "arm64"} {
			target := []string{"GOOS=" + goos, "GOARCH=" + goarch}
			cfgs = append(
				cfgs,
				append(slices.Clone(target), "CGO_ENABLED=0", "-tags=netgo"),
				append(slices.Clone(target), "CGO_ENABLED=1"),
			)
		}
	}
	return cfgs
}

type listedPackage struct {
	ImportPath        string
	Dir               string
	GoFiles           []string
	CgoFiles          []string
	IgnoredGoFiles    []string
	IgnoredOtherFiles []string
	Imports           []string
	Module            *struct {
		Main  bool
		GoMod string
	}
}

func importGraph(t *testing.T, cfg []string) map[string][]string {
	t.Helper()

	args := []string{
		"list",
		"-deps",
		"-json=ImportPath,Dir,GoFiles,CgoFiles,IgnoredGoFiles,IgnoredOtherFiles,Imports,Module",
	}
	var env []string
	for _, c := range cfg {
		if strings.HasPrefix(c, "-") {
			args = append(args, c)
		} else {
			env = append(env, c)
		}
	}
	for rel := range guarded {
		args = append(args, thv+rel)
	}
	cmd := exec.Command("go", args...)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.Output()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		t.Fatalf("go list: %v\n%s", err, exitErr.Stderr)
	}
	require.NoError(t, err)

	graph := map[string][]string{}
	dec := json.NewDecoder(bytes.NewReader(out))
	for dec.More() {
		var pkg listedPackage
		require.NoError(t, dec.Decode(&pkg))
		graph[pkg.ImportPath] = pkg.Imports
		if pkg.Module != nil && pkg.Module.Main {
			statSources(t, pkg)
		}
	}
	return graph
}

// statSources makes go test's cache depend on the package sources, which
// the test binary does not; stating the directory catches added files.
func statSources(t *testing.T, pkg listedPackage) {
	t.Helper()

	paths := []string{pkg.Module.GoMod, pkg.Dir}
	files := slices.Concat(
		pkg.GoFiles,
		pkg.CgoFiles,
		pkg.IgnoredGoFiles,
		pkg.IgnoredOtherFiles,
	)
	for _, f := range files {
		paths = append(paths, filepath.Join(pkg.Dir, f))
	}
	for _, p := range paths {
		_, err := os.Stat(p)
		require.NoError(t, err)
	}
}

// forbiddenChains returns a shortest import chain from root to each
// forbidden rule it reaches.
func forbiddenChains(graph map[string][]string, root string, forbidden []string) [][]string {
	parent := map[string]string{root: ""}
	queue := []string{root}
	reported := map[string]bool{}
	var chains [][]string
	for len(queue) > 0 {
		pkg := queue[0]
		queue = queue[1:]
		if rule, ok := matchRule(pkg, forbidden); ok {
			if reported[rule] {
				continue
			}
			reported[rule] = true
			chain := []string{}
			for p := pkg; p != ""; p = parent[p] {
				chain = append(chain, p)
			}
			slices.Reverse(chain)
			chains = append(chains, chain)
			continue
		}
		for _, dep := range graph[pkg] {
			if _, seen := parent[dep]; !seen {
				parent[dep] = pkg
				queue = append(queue, dep)
			}
		}
	}
	return chains
}

func matchRule(pkg string, forbidden []string) (string, bool) {
	for _, f := range forbidden {
		prefix, isTree := strings.CutSuffix(f, "/")
		if pkg == prefix || isTree && strings.HasPrefix(pkg, f) {
			return f, true
		}
	}
	return "", false
}
