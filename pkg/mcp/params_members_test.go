// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestParamsMembersReadCoverHandlers pins paramsMembersRead,
// paramsNestedMembersRead and paramsHintMembersRead to the handlers: every
// member a method handler reads by name must be listed, or admission would
// not refuse its aliases. A Go map cannot record which keys are looked up, so
// the test reads the handlers' source: each paramsMap["…"] must be a listed
// params member, and each other map index a listed nested member.
//
// It does not tell which object a nested member is read from: the nested
// lists are checked as one set. It covers only the handlers in parser.go;
// members read elsewhere, such as by the derived checks in
// pkg/authz/derived_authz.go, must be added to the lists by hand.
func TestParamsMembersReadCoverHandlers(t *testing.T) {
	t.Parallel()

	file, err := parser.ParseFile(token.NewFileSet(), "parser.go", nil, 0)
	require.NoError(t, err)

	var nested []string
	for _, members := range paramsNestedMembersRead {
		nested = append(nested, members...)
	}
	nested = append(nested, paramsHintMembersRead...)

	visited := map[string]bool{}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || !strings.HasPrefix(fn.Name.Name, "handle") || fn.Type.Params.NumFields() != 1 ||
			fn.Type.Params.List[0].Names[0].Name != "paramsMap" {
			continue
		}
		visited[fn.Name.Name] = true
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			index, ok := n.(*ast.IndexExpr)
			if !ok {
				return true
			}
			literal, ok := index.Index.(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				return true
			}
			key, err := strconv.Unquote(literal.Value)
			require.NoError(t, err)
			if x, ok := index.X.(*ast.Ident); ok && x.Name == "paramsMap" {
				assert.Contains(t, paramsMembersRead, key, "%s reads params member %q", fn.Name.Name, key)
			} else {
				assert.True(t, slices.Contains(nested, key), "%s reads nested member %q", fn.Name.Name, key)
			}
			return true
		})
	}

	for method, handler := range methodHandlers {
		name := runtime.FuncForPC(reflect.ValueOf(handler).Pointer()).Name()
		name = name[strings.LastIndex(name, ".")+1:]
		assert.True(t, visited[name], "handler %s for %s was not checked", name, method)
	}
}
