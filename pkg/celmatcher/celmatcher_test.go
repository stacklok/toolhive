// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package celmatcher

import (
	"fmt"
	"runtime"
	"strings"
	"testing"

	celgo "cel.dev/cel-go/cel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/cel"
)

// nestedList returns a list literal nested depth levels deep around leaf.
func nestedList(leaf string, depth int) string {
	return strings.Repeat("[", depth) + leaf + strings.Repeat("]", depth)
}

// mapTree returns a balanced map literal depth levels deep whose keys and
// values at the bottom are leaf.
func mapTree(leaf string, depth int) string {
	if depth == 0 {
		return leaf
	}
	inner := mapTree(leaf, depth-1)
	return "{" + inner + ": " + inner + "}"
}

// literalRangeExploit nests five macros ranging over empty lists, whose
// element type the checker unifies with the predicate's comparand, inside
// chains of map macros that double that type with every link. Without the
// shape check, type checking it takes about 2.4s and 212MiB of live heap.
const literalRangeExploit = "[].map(a, a == [].map(a, a == [].map(a, a == [].map(a, a == [].map(a, a == [1], " +
	"{a: a}).map(a, {a: a}).map(a, {a: a}), {a: a}).map(a, {a: a}).map(a, {a: a}), {a: a}).map(a, {a: a})" +
	".map(a, {a: a}), {a: a}).map(a, {a: a}).map(a, {a: a}), {a: a}).map(a, {a: a}).map(a, {a: a}).size() > 0"

func TestCompile(t *testing.T) {
	t.Parallel()

	clientIDs := make([]string, 300)
	for i := range clientIDs {
		clientIDs[i] = fmt.Sprintf("'client-%d'", i)
	}

	tests := []struct {
		name string
		expr string
		// rejected, when set, is the sentinel the shape check returns and
		// msg a substring of its message.
		rejected error
		msg      string
		// otherErr marks a compile error from parsing or type checking.
		otherErr bool
	}{
		{name: "membership", expr: `claims.azp in ["client-a", "client-b"]`},
		{name: "has guard", expr: `has(claims.roles) && "trusted-delegator" in claims.roles`},
		{name: "index syntax", expr: `"admins" in claims["groups"] && !("act" in claims)`},
		{
			name: "macro with string predicates",
			expr: `claims.groups.exists(g, g.startsWith("platform-")) && claims.iss == "https://idp.example.com"`,
		},
		{name: "claim tested against a list of values", expr: `claims.groups.exists(g, g in ["a", "b"])`},
		{name: "all", expr: `claims.groups.all(g, g.endsWith("-ro"))`},
		{name: "exists_one", expr: `claims.groups.exists_one(g, g == "admin")`},
		{name: "filter result size", expr: `claims.groups.filter(g, g.startsWith("x")).size() > 0`},
		{name: "map with filter", expr: `"x" in claims.groups.map(g, g.startsWith("x"), g)`},
		{name: "range over claims keys", expr: `claims.exists(k, k.startsWith("urn:"))`},
		{name: "range over an index chain", expr: `claims["realm_access"].roles.exists(r, r == "admin")`},
		{name: "nested macros over claims", expr: `claims.a.exists(x, claims.b.exists(y, x == y))`},
		{
			name: "nested macro over an iteration variable",
			expr: `claims.orgs.exists(o, o.name == "acme" && o.roles.exists(r, r == "admin"))`,
		},
		{name: "empty list test", expr: `type(claims.groups) == list && size(claims.groups) == 0`},
		{name: "empty map test", expr: `type(claims.labels) == map && size(claims.labels) == 0`},
		{name: "long allowlist", expr: "claims.azp in [" + strings.Join(clientIDs, ", ") + "]"},
		{
			name: "several macros with compound predicates",
			expr: `claims["realm_access"].roles.exists(r, r in ["a", "b"]) && ` +
				`claims.groups.exists(g, g.startsWith("x") && size(g) < 64) && claims.iss == "https://x"`,
		},
		{name: "non-bool result still compiles", expr: `claims.sub`},
		{name: "depth at limit", expr: nestedList("1", MaxDepth-2) + " == claims.x"},
		{name: "syntax error", expr: `claims.azp ==`, otherErr: true},
		{name: "type error", expr: `claims.azp + 1 == 2 && 1 + "a" == "b"`, otherErr: true},
		{
			// The accumulator has a name source cannot spell, so the
			// traditional name is an undeclared variable.
			name:     "accumulator is not addressable",
			expr:     `claims.groups.map(g, __result__).size() > 0`,
			otherErr: true,
		},
		{
			name:     "depth over limit",
			expr:     nestedList("1", MaxDepth-1) + " == claims.x",
			rejected: ErrTooComplex,
			msg:      "line 1, column 24: nesting deeper than 24",
		},
		{
			name:     "literal range",
			expr:     `["a", "b"].exists(x, x in claims.groups)`,
			rejected: ErrUnsupportedShape,
			msg: `line 1, column 1: a macro ranges over a list literal; a macro may only range over claims, ` +
				`or a field or index of claims or of an enclosing macro's variable, such as claims.groups. ` +
				`To test a claim against a list of values, range over the claim, as in ` +
				`claims.groups.exists(g, g in ["a", "b"])`,
		},
		{
			name:     "map literal range",
			expr:     `{"a": 1}.exists(k, k in claims)`,
			rejected: ErrUnsupportedShape,
			msg:      "ranges over a map literal",
		},
		{
			name:     "chained macros",
			expr:     `claims.groups.filter(g, g.startsWith("x")).exists(g, g == "xa")`,
			rejected: ErrUnsupportedShape,
			msg:      "ranges over another macro's result",
		},
		{
			name:     "operator result range",
			expr:     `(claims.a + claims.b).exists(x, x == 1)`,
			rejected: ErrUnsupportedShape,
			msg:      "ranges over a function or operator result",
		},
		{
			name:     "has() range",
			expr:     `has(claims.a).exists(x, x)`,
			rejected: ErrUnsupportedShape,
			msg:      "ranges over a has() test",
		},
		{
			name:     "range over a field of an operator result",
			expr:     `(claims.a + claims.b).items.exists(x, x == 1)`,
			rejected: ErrUnsupportedShape,
			msg:      "ranges over a function or operator result",
		},
		{
			name:     "range over an out-of-scope variable",
			expr:     `claims.a.exists(x, true) && x.exists(y, true)`,
			rejected: ErrUnsupportedShape,
			msg:      "ranges over a variable other than claims or an enclosing macro's variable",
		},
		{
			name:     "literal range nested in a valid macro",
			expr:     `claims.groups.exists(g, [g].exists(h, h == "a"))`,
			rejected: ErrUnsupportedShape,
			msg:      "line 1, column 25: a macro ranges over a list literal",
		},
		{
			name:     "literal range exploit",
			expr:     literalRangeExploit,
			rejected: ErrUnsupportedShape,
			msg:      "ranges over another macro's result",
		},
		{
			// Each link doubles the inferred type; twenty need gigabytes.
			name:     "doubling map chain",
			expr:     "[1]" + strings.Repeat(".map(a, {a: a})", 20) + ".size() > 0",
			rejected: ErrUnsupportedShape,
			msg:      "ranges over another macro's result",
		},
		{
			// One macro whose range has a large map type and whose body uses
			// the iteration variable many times multiplies the two.
			name:     "iteration variable inside nested map literals",
			expr:     "[" + mapTree("1", 6) + "].map(a, " + mapTree("a", 6) + ").size() > 0",
			rejected: ErrUnsupportedShape,
			msg:      "ranges over a list literal",
		},
		{
			name:     "empty list",
			expr:     `claims.groups == []`,
			rejected: ErrUnsupportedShape,
			msg: "line 1, column 18: empty list literal []; to test whether a claim is empty, compare its type " +
				"and size instead, as in type(claims.groups) == list && size(claims.groups) == 0",
		},
		{
			name:     "empty map",
			expr:     `claims.labels != {}`,
			rejected: ErrUnsupportedShape,
			msg:      "empty map literal {}",
		},
		{
			// Every [] takes the large literal's type, so memory grows with
			// the product of the two. Without the shape check, this shape
			// reaches about 37MiB of live heap and 260ms at 4096 characters.
			name:     "empty lists unified with a large literal",
			expr:     "[" + strings.Repeat("[], ", 600) + "[" + mapTree("1", 8) + "]] == claims.x",
			rejected: ErrUnsupportedShape,
			msg:      "empty list literal",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			compiled, err := Compile(tt.expr)
			switch {
			case tt.rejected != nil:
				require.ErrorIs(t, err, tt.rejected)
				require.ErrorIs(t, err, cel.ErrExpressionCheck)
				assert.Contains(t, err.Error(), tt.msg)
			case tt.otherErr:
				require.ErrorIs(t, err, cel.ErrExpressionCheck)
				assert.NotErrorIs(t, err, ErrTooComplex)
				assert.NotErrorIs(t, err, ErrUnsupportedShape)
			default:
				require.NoError(t, err)
				assert.Equal(t, tt.expr, compiled.Source())
			}
		})
	}
}

func TestCompile_Evaluate(t *testing.T) {
	t.Parallel()

	claims := map[string]any{
		"groups": []any{"a", "platform-x"},
		"orgs":   []any{map[string]any{"name": "acme", "roles": []any{"admin"}}},
	}

	tests := []struct {
		expr string
		want bool
	}{
		{expr: `claims.groups.exists(g, g in ["a", "b"])`, want: true},
		{expr: `claims.groups.exists(g, g in ["b", "c"])`, want: false},
		{expr: `claims.orgs.exists(o, o.name == "acme" && o.roles.exists(r, r == "admin"))`, want: true},
		{expr: `claims.groups.filter(g, g.startsWith("platform-")).size() == 1`, want: true},
	}

	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			t.Parallel()

			compiled, err := Compile(tt.expr)
			require.NoError(t, err)
			got, err := compiled.EvaluateBool(map[string]any{"claims": claims})
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestCheckShape_AccumulatorName walks a comprehension parsed without the
// hidden accumulator name, which Compile's environment never produces.
func TestCheckShape_AccumulatorName(t *testing.T) {
	t.Parallel()

	env, err := celgo.NewEnv(celgo.EnableHiddenAccumulatorName(false))
	require.NoError(t, err)
	parsed, issues := env.Parse(`claims.groups.exists(g, g == "a")`)
	require.NoError(t, issues.Err())

	w := &shapeWalker{sourceInfo: parsed.NativeRep().SourceInfo()}
	err = w.walk(parsed.NativeRep().Expr(), &scope{name: claimsName}, 1)
	require.ErrorIs(t, err, ErrUnsupportedShape)
	assert.Contains(t, err.Error(), `unsupported accumulator "__result__"`)
}

// TestCompile_WorstCaseAllocation compiles the most expensive accepted shape
// of up to 4096 characters found by a search over type() depth and map
// nesting: a list of type() spines, each around a map tree with claims at
// its leaves, nested exactly MaxDepth levels deep. It bounds the bytes
// allocated, not the time taken, so that it does not depend on the machine.
//
//nolint:paralleltest // TotalAlloc is process-wide, so the test must run alone
func TestCompile_WorstCaseAllocation(t *testing.T) {
	spine := strings.Repeat("type(", 14) + mapTree(claimsName, 7) + strings.Repeat(")", 14)
	expr := "[" + strings.Join([]string{spine, spine, spine}, ", ") + "]"
	require.LessOrEqual(t, len(expr), 4096)

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := Compile(expr)
	runtime.ReadMemStats(&after)
	require.NoError(t, err)

	allocated := after.TotalAlloc - before.TotalAlloc
	t.Logf("allocated %d bytes", allocated)
	assert.Less(t, allocated, uint64(256<<20))
}
