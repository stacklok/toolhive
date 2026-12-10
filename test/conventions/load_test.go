// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package conventions

import (
	"fmt"
	"go/token"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/tools/go/packages"
)

// moduleLoad caches one typed load of ./pkg/... and ./cmd/..., which every
// AST convention check in this package walks. Loading and type-checking the
// tree is the expensive part, so it happens once per test binary.
var moduleLoad = sync.OnceValues(func() ([]*packages.Package, error) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		return nil, err
	}
	return loadPackages(root, "./pkg/...", "./cmd/...")
})

// modulePackages returns the cached load of ./pkg/... and ./cmd/....
func modulePackages(t *testing.T) []*packages.Package {
	t.Helper()
	pkgs, err := moduleLoad()
	require.NoError(t, err)
	return pkgs
}

func loadPackages(root string, patterns ...string) ([]*packages.Package, error) {
	cfg := &packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedSyntax |
			packages.NeedTypes | packages.NeedTypesInfo,
		Dir: root,
	}
	pkgs, err := packages.Load(cfg, patterns...)
	if err != nil {
		return nil, err
	}
	for _, pkg := range pkgs {
		if len(pkg.Errors) > 0 {
			return nil, fmt.Errorf("loading %s: %v", pkg.PkgPath, pkg.Errors)
		}
	}
	return pkgs, nil
}

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	require.FileExists(t, filepath.Join(root, "go.mod"))
	return root
}

// position renders pos as a slash-separated, repository-relative file:line,
// so findings compare equal on every OS.
func position(root string, fset *token.FileSet, pos token.Pos) string {
	p := fset.Position(pos)
	rel, err := filepath.Rel(root, p.Filename)
	if err != nil {
		rel = p.Filename
	}
	return fmt.Sprintf("%s:%d", filepath.ToSlash(rel), p.Line)
}
