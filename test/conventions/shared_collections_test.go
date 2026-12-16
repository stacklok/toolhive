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
	"github.com/stretchr/testify/require"
	"golang.org/x/tools/go/packages"
)

// legacySharedReturns predate TestNoSharedCollectionReturns. Remove an entry
// once its function returns a copy; never add one.
var legacySharedReturns = []string{
	"cmd/thv-operator/controllers/virtualmcpserver_controller.go:vmcpDiscoveredRBACRules",
	"cmd/thv-operator/controllers/virtualmcpserver_controller.go:vmcpInlineRBACRules",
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
	cfg := &packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedSyntax |
			packages.NeedTypes | packages.NeedTypesInfo,
		Dir: root,
	}
	pkgs, err := packages.Load(cfg, "./pkg/...", "./cmd/...")
	require.NoError(t, err)

	var found []string
	for _, pkg := range pkgs {
		require.Empty(t, pkg.Errors, "loading %s", pkg.PkgPath)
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
// variable of slice or map type.
func sharedCollection(info *types.Info, expr ast.Expr) string {
	id, ok := expr.(*ast.Ident)
	if !ok {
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
