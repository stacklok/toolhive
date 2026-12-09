// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package conventions holds repository-wide checks for conventions that
// golangci-lint cannot express.
package conventions

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"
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
	pkgs := modulePackages(t)
	require.True(t, slices.ContainsFunc(pkgs, importsJSONRPC2),
		"no loaded package imports %s; the encoding/json check would be vacuous", jsonrpc2Path)

	// The null-id check runs on every package, not only jsonrpc2 importers:
	// most hand-built envelopes (middleware and session error responders)
	// never import jsonrpc2.
	findings := checkJSONRPCEnvelopes(root, pkgs)
	assert.Empty(t, findings, "malformed JSON-RPC envelope construction:\n%s", strings.Join(findings, "\n"))
}

// TestJSONRPCEnvelopesCatchesViolations proves the check sees each violation
// shape, so a refactor of the checker cannot quietly make it vacuous.
func TestJSONRPCEnvelopesCatchesViolations(t *testing.T) {
	t.Parallel()

	root := repoRoot(t)
	pkgs, err := loadPackages(root, "./test/conventions/testdata/jsonrpcbad")
	require.NoError(t, err)
	findings := checkJSONRPCEnvelopes(root, pkgs)
	require.Len(t, findings, 4, strings.Join(findings, "\n"))
	for i, want := range []string{"*jsonrpc2.Response", "jsonrpc2.ID", "jsonrpc2.Message", `"id": nil`} {
		assert.Contains(t, findings[i], want)
	}
}

func importsJSONRPC2(pkg *packages.Package) bool {
	if pkg.Types == nil {
		return false
	}
	return slices.ContainsFunc(pkg.Types.Imports(), func(p *types.Package) bool {
		return p.Path() == jsonrpc2Path
	})
}

func checkJSONRPCEnvelopes(root string, pkgs []*packages.Package) []string {
	var findings []string
	for _, pkg := range pkgs {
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
