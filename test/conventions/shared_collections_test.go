// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package conventions

import (
	"go/ast"
	"go/types"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// legacySharedReturns predate TestNoSharedCollectionReturns. Remove an entry
// once its function returns a copy; never add one.
var legacySharedReturns = []string{
	"cmd/thv-operator/controllers/virtualmcpserver_controller.go:vmcpDiscoveredRBACRules",
	"cmd/thv-operator/controllers/virtualmcpserver_controller.go:vmcpInlineRBACRules",
	// Found when the check learned qualified names (pkg.Var); predates it.
	"pkg/authserver/spiffe_trust.go:DefaultScopes",
	"pkg/authserver/upstream/userinfo_config.go:DefaultEmailFields",
	"pkg/authserver/upstream/userinfo_config.go:DefaultNameFields",
	"pkg/authserver/upstream/userinfo_config.go:DefaultSubjectFields",
	"pkg/plugins/adapters/antigravity.go:antigravitySupported",
	"pkg/plugins/adapters/claudecode.go:claudeCodeSupported",
	"pkg/plugins/adapters/codex.go:codexSupported",
}

// TestNoSharedCollectionReturns rejects returning a package-level slice or map
// variable. The caller gets the shared backing store, so an append or write
// through the result changes every later caller's view. Return
// slices.Clone / maps.Clone instead.
func TestNoSharedCollectionReturns(t *testing.T) {
	t.Parallel()

	root := repoRoot(t)
	var found []string
	for _, pkg := range modulePackages(t) {
		for _, file := range pkg.Syntax {
			ast.Inspect(file, func(n ast.Node) bool {
				ret, ok := n.(*ast.ReturnStmt)
				if !ok {
					return true
				}
				for _, result := range ret.Results {
					if name := sharedCollection(pkg.TypesInfo, result); name != "" {
						pos := position(root, pkg.Fset, result.Pos())
						found = append(found, pos[:strings.LastIndexByte(pos, ':')]+":"+name)
					}
				}
				return true
			})
		}
	}
	slices.Sort(found)
	found = slices.Compact(found)

	for _, f := range found {
		assert.Contains(t, legacySharedReturns, f,
			"%s returns a package-level collection; return slices.Clone or maps.Clone of it", f)
	}
	for _, legacy := range legacySharedReturns {
		assert.Contains(t, found, legacy, "%s no longer returns a shared collection; drop it from legacySharedReturns", legacy)
	}
}

// sharedCollection returns the variable's name when expr is a package-level
// variable of slice or map type: a bare name, a qualified name from another
// package (pkg.Var), or a full reslice (Var[:]) of one. A partial reslice
// (Var[1:]) still shares the backing array but is rare enough to leave out.
func sharedCollection(info *types.Info, expr ast.Expr) string {
	if sl, ok := expr.(*ast.SliceExpr); ok && sl.Low == nil && sl.High == nil && sl.Max == nil {
		expr = sl.X
	}
	var id *ast.Ident
	switch e := expr.(type) {
	case *ast.Ident:
		id = e
	case *ast.SelectorExpr:
		id = e.Sel
	default:
		return ""
	}
	v, ok := info.Uses[id].(*types.Var)
	if !ok || v.Pkg() == nil || v.Parent() != v.Pkg().Scope() {
		return ""
	}
	switch v.Type().Underlying().(type) {
	case *types.Slice, *types.Map:
		return v.Name()
	}
	return ""
}
