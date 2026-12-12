// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package conventions holds repository-wide checks for conventions that
// golangci-lint cannot express.
package conventions

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/tools/go/packages"
)

const jsonrpc2Path = "golang.org/x/exp/jsonrpc2"

// TestJSONRPCEnvelopes rejects two ways of emitting a malformed JSON-RPC
// envelope:
//
//   - encoding a jsonrpc2 type with encoding/json. jsonrpc2.Response has no
//     json tags and jsonrpc2.ID's only field is unexported, so reflection drops
//     "jsonrpc":"2.0" and renders every id as {} (#5950). Use
//     jsonrpc2.EncodeMessage, or pkg/mcp.EncodeJSONRPCError /
//     WriteJSONRPCError for HTTP error bodies.
//   - a hand-built envelope map with "id": nil. MCP ids are string | number,
//     and the TypeScript SDK client throws on null (#6038); omit the key.
func TestJSONRPCEnvelopes(t *testing.T) {
	t.Parallel()

	root := repoRoot(t)
	targets := packagesImporting(t, root, jsonrpc2Path)
	require.NotEmpty(t, targets, "no package imports %s; the check would be vacuous", jsonrpc2Path)

	findings := checkJSONRPCEnvelopes(t, root, targets...)
	assert.Empty(t, findings, "malformed JSON-RPC envelope construction:\n%s", strings.Join(findings, "\n"))
}

// TestJSONRPCEnvelopesCatchesViolations proves the check sees each violation
// shape, so a refactor of the checker cannot quietly make it vacuous.
func TestJSONRPCEnvelopesCatchesViolations(t *testing.T) {
	t.Parallel()

	root := repoRoot(t)
	findings := checkJSONRPCEnvelopes(t, root, "./test/conventions/testdata/jsonrpcbad")
	require.Len(t, findings, 4, strings.Join(findings, "\n"))
	for i, want := range []string{"*jsonrpc2.Response", "jsonrpc2.ID", "jsonrpc2.Message", `"id": nil`} {
		assert.Contains(t, findings[i], want)
	}
}

func checkJSONRPCEnvelopes(t *testing.T, root string, patterns ...string) []string {
	t.Helper()
	cfg := &packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedSyntax |
			packages.NeedTypes | packages.NeedTypesInfo,
		Dir: root,
	}
	pkgs, err := packages.Load(cfg, patterns...)
	require.NoError(t, err)

	var findings []string
	for _, pkg := range pkgs {
		require.Empty(t, pkg.Errors, "loading %s", pkg.PkgPath)
		for _, file := range pkg.Syntax {
			ast.Inspect(file, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.CallExpr:
					if arg := reflectiveJSONRPCArg(pkg.TypesInfo, n); arg != "" {
						findings = append(findings, position(root, pkg.Fset, n.Pos())+
							": encoding/json encodes "+arg+"; use jsonrpc2.EncodeMessage or pkg/mcp.EncodeJSONRPCError")
					}
				case *ast.CompositeLit:
					if isNullIDEnvelope(n) {
						findings = append(findings, position(root, pkg.Fset, n.Pos())+
							`: JSON-RPC envelope map has "id": nil; omit the id key when there is no id`)
					}
				}
				return true
			})
		}
	}
	return findings
}

// reflectiveJSONRPCArg returns the jsonrpc2 type name when call hands one to
// json.Marshal, json.MarshalIndent, or (*json.Encoder).Encode.
func reflectiveJSONRPCArg(info *types.Info, call *ast.CallExpr) string {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || len(call.Args) == 0 {
		return ""
	}
	fn, ok := info.Uses[sel.Sel].(*types.Func)
	if !ok || fn.Pkg() == nil || fn.Pkg().Path() != "encoding/json" {
		return ""
	}
	switch fn.FullName() {
	case "encoding/json.Marshal", "encoding/json.MarshalIndent", "(*encoding/json.Encoder).Encode":
	default:
		return ""
	}
	typ := info.TypeOf(call.Args[0])
	if typ == nil {
		return ""
	}
	inner := typ
	if ptr, ok := typ.(*types.Pointer); ok {
		inner = ptr.Elem()
	}
	named, ok := inner.(*types.Named)
	if !ok || named.Obj().Pkg() == nil || named.Obj().Pkg().Path() != jsonrpc2Path {
		return ""
	}
	return types.TypeString(typ, func(p *types.Package) string { return p.Name() })
}

// isNullIDEnvelope reports a map literal carrying both a "jsonrpc" key and
// "id": nil.
func isNullIDEnvelope(lit *ast.CompositeLit) bool {
	if _, ok := lit.Type.(*ast.MapType); !ok {
		return false
	}
	var hasJSONRPC, nullID bool
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.BasicLit)
		if !ok || key.Kind != token.STRING {
			continue
		}
		name, err := strconv.Unquote(key.Value)
		if err != nil {
			continue
		}
		switch name {
		case "jsonrpc":
			hasJSONRPC = true
		case "id":
			if ident, ok := kv.Value.(*ast.Ident); ok && ident.Name == "nil" {
				nullID = true
			}
		}
	}
	return hasJSONRPC && nullID
}

// packagesImporting lists the module's non-test packages that import path
// directly, so the typed load stays small.
func packagesImporting(t *testing.T, root, path string) []string {
	t.Helper()
	cmd := exec.Command("go", "list", "-f", `{{.ImportPath}}{{range .Imports}} {{.}}{{end}}`, "./...")
	cmd.Dir = root
	out, err := cmd.Output()
	require.NoError(t, err)

	var pkgs []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		for _, imp := range fields[1:] {
			if imp == path {
				pkgs = append(pkgs, fields[0])
				break
			}
		}
	}
	return pkgs
}

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	require.FileExists(t, filepath.Join(root, "go.mod"))
	return root
}

func position(root string, fset *token.FileSet, pos token.Pos) string {
	p := fset.Position(pos)
	rel, err := filepath.Rel(root, p.Filename)
	if err != nil {
		rel = p.Filename
	}
	return fmt.Sprintf("%s:%d", rel, p.Line)
}
