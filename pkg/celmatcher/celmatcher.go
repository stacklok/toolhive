// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package celmatcher compiles CEL matcher expressions evaluated against a JWT
// claims map, restricting the parsed expression's shape before it is type
// checked.
//
// The restriction exists because the time and memory CEL type checking takes
// is not linear in the expression's length. The checker stores a full type
// for every node, and two things let a short expression give many nodes a
// large type:
//
//   - A macro's iteration variable takes the element type of the macro's
//     range. Over a literal or another macro's result, that type can be
//     large, and using the variable twice in a literal doubles it, so twenty
//     links of [1].map(a, {a: a}).map(a, {a: a})... (under 300 characters)
//     need gigabytes.
//   - An empty list or map literal has a free element type, which the
//     checker unifies with whatever it is compared or listed with. A list of
//     a large literal followed by hundreds of [] gives every [] the large
//     type, so memory grows with the product of the two.
//
// Matchers are set on namespaced custom resources and compiled by the
// cluster-wide operator during reconcile, so an unbounded checker would let
// one namespace's resource stop the operator for all of them.
//
// Compile therefore parses first and rejects an expression unless:
//
//   - every macro (all, exists, exists_one, map, filter) ranges over claims,
//     or over a chain of field selections and index operations rooted at
//     claims or at an enclosing macro's iteration variable, such as
//     claims.groups or claims["realm_access"].roles. claims is a
//     map(string, dyn), so every iteration variable is a string key of
//     claims or a dyn;
//   - it contains no empty list or map literal, [] or {};
//   - it is nested no deeper than MaxDepth.
//
// The accumulator variable macros introduce is given a name source cannot
// spell, so claims and iteration variables are the only variables an
// expression can reference. Together the rules remove both sources above: no
// variable can carry a large type, and no literal has a free element type.
// What remains grows with the depth of the inferred types, which MaxDepth
// bounds: the checker renders a type as a string at every level it
// substitutes, so a deeply nested type costs time even when it is small.
// Measured with cel-go v0.33.4, the most expensive accepted expression of up
// to 4096 characters found by an adversarial search makes Compile return in
// about 75ms with a peak live heap of about 5MiB; at the engine's
// 10000-character limit, about 250ms and 12MiB.
//
// Ordinary matchers such as
//
//	claims.azp in ["client-a", "client-b"]
//	claims.groups.exists(g, g.startsWith("platform-")) && claims.iss == "https://idp.example.com"
//
// are unaffected. A test of a literal list against a claim, such as
// ["a", "b"].exists(x, x in claims.groups), must range over the claim
// instead: claims.groups.exists(g, g in ["a", "b"]). Macros cannot be
// chained, so claims.groups.filter(g, p(g)).exists(g, q(g)) must be written
// claims.groups.exists(g, p(g) && q(g)), and an emptiness test such as
// claims.groups == [] must be written
// type(claims.groups) == list && size(claims.groups) == 0.
package celmatcher

import (
	"errors"
	"fmt"
	"sync"

	celgo "cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/parser"

	"github.com/stacklok/toolhive-core/cel"
)

// MaxDepth is the maximum nesting depth of a matcher's expression tree after
// macro expansion, counting the root as 1. Chains of && and || are balanced
// by the parser, so long conjunctions stay shallow; list and map literals,
// field selections, function calls and macros each add depth (a macro adds
// three or four levels around its body), while parentheses do not.
const MaxDepth = 24

var (
	// ErrTooComplex is returned, wrapped, when an expression is nested deeper
	// than MaxDepth.
	ErrTooComplex = errors.New("expression is too complex")

	// ErrUnsupportedShape is returned, wrapped, when a macro ranges over
	// anything other than claims or a field or index chain rooted at claims
	// or at an enclosing macro's iteration variable, when the expression
	// contains an empty list or map literal, or when a comprehension's
	// accumulator is not the hidden name standard macros use.
	ErrUnsupportedShape = errors.New("unsupported matcher shape")
)

// claimsName is the variable bound to the JWT claims map.
const claimsName = "claims"

// envOptions returns the options for both the parse environment and the
// compile engines, so that both parse an expression into the same tree.
// Hiding the accumulator name keeps expressions from referencing a macro's
// accumulator, whose type the range rule does not bound.
func envOptions() []celgo.EnvOption {
	return []celgo.EnvOption{
		celgo.Variable(claimsName, celgo.MapType(celgo.StringType, celgo.DynType)),
		celgo.EnableHiddenAccumulatorName(true),
	}
}

// parseEnv parses matchers for the shape check. It also caps the source at
// the engine's own length limit, so an over-long matcher is not parsed in
// full.
var parseEnv = sync.OnceValues(func() (*celgo.Env, error) {
	return celgo.NewEnv(append(envOptions(),
		celgo.ParserExpressionSizeLimit(cel.DefaultMaxExpressionLength))...)
})

// CompiledExpression is a compiled matcher, so callers need not import the CEL
// engine package themselves.
type CompiledExpression = cel.CompiledExpression

// Compile parses expr, checks its shape as described in the package
// documentation, and then type checks and compiles it with the "claims"
// variable bound to a map[string]any.
//
// A syntax error, a type error or a rejected shape is returned as an error
// wrapping cel.ErrExpressionCheck; a rejected shape also wraps ErrTooComplex
// or ErrUnsupportedShape. Compile does not check the result type: an
// expression that type checks but does not return bool compiles, and is
// rejected when CompiledExpression.EvaluateBool runs.
func Compile(expr string) (*CompiledExpression, error) {
	if err := checkShape(expr); err != nil {
		return nil, err
	}
	// Each call builds its own engine rather than sharing one: cel-go
	// v0.33.4's type checker environment initializes its symbol catalog
	// lazily on the first undeclared reference and reads it without
	// synchronization when entering a macro's scope, so concurrent checks
	// against one environment race. Building an environment costs tens of
	// microseconds.
	return cel.NewEngine(envOptions()...).Compile(expr)
}

// checkShape parses expr and walks the parsed tree, failing on the first
// node that breaks a rule.
func checkShape(expr string) error {
	env, err := parseEnv()
	if err != nil {
		return fmt.Errorf("failed to create CEL environment: %w", err)
	}
	parsed, issues := env.Parse(expr)
	if issues.Err() != nil {
		// Report the syntax error here rather than through engine.Compile:
		// should the engine ever parse an expression this environment
		// cannot, it would type check it without a shape check.
		return fmt.Errorf("%w: %w", cel.ErrExpressionCheck, issues.Err())
	}

	w := &shapeWalker{sourceInfo: parsed.NativeRep().SourceInfo()}
	return w.walk(parsed.NativeRep().Expr(), &scope{name: claimsName}, 1)
}

// shapeWalker walks a parsed expression, checking it against the rules in
// the package documentation.
type shapeWalker struct {
	sourceInfo *ast.SourceInfo
}

// scope lists the variables a comprehension range may be rooted at: claims
// and the iteration variables of enclosing comprehensions. It is a linked
// list so that entering a comprehension does not copy the enclosing scope.
type scope struct {
	name   string
	parent *scope
}

// contains reports whether name is in scope.
func (s *scope) contains(name string) bool {
	for ; s != nil; s = s.parent {
		if s.name == name {
			return true
		}
	}
	return false
}

// walk visits e, at the given depth and with vars in scope. The depth check
// runs before descending, so recursion is bounded by MaxDepth.
func (w *shapeWalker) walk(e ast.Expr, vars *scope, depth int) error {
	if depth > MaxDepth {
		return w.errorAt(e, ErrTooComplex, fmt.Sprintf("nesting deeper than %d", MaxDepth))
	}
	switch e.Kind() {
	case ast.IdentKind, ast.LiteralKind:
		return nil
	case ast.SelectKind:
		return w.walk(e.AsSelect().Operand(), vars, depth+1)
	case ast.CallKind:
		call := e.AsCall()
		children := call.Args()
		if call.IsMemberFunction() {
			children = append([]ast.Expr{call.Target()}, children...)
		}
		return w.walkAll(children, vars, depth)
	case ast.ListKind:
		elements := e.AsList().Elements()
		if len(elements) == 0 {
			return w.shapeError(e, "empty list literal []; to test whether a claim is empty, "+
				"compare its type and size instead, as in type(claims.groups) == list && size(claims.groups) == 0")
		}
		return w.walkAll(elements, vars, depth)
	case ast.MapKind:
		return w.walkMap(e, vars, depth)
	case ast.StructKind:
		var values []ast.Expr
		for _, field := range e.AsStruct().Fields() {
			values = append(values, field.AsStructField().Value())
		}
		return w.walkAll(values, vars, depth)
	case ast.ComprehensionKind:
		return w.walkComprehension(e.AsComprehension(), vars, depth)
	case ast.UnspecifiedExprKind:
		// A successful parse produces no unspecified node; refuse one rather
		// than skip it.
		return w.shapeError(e, "unsupported expression")
	}
	// An expression kind added after this walker was written cannot be
	// checked, so refuse it rather than skip it.
	return w.shapeError(e, fmt.Sprintf("unsupported expression kind %v", e.Kind()))
}

// walkAll walks children one level below depth.
func (w *shapeWalker) walkAll(children []ast.Expr, vars *scope, depth int) error {
	for _, child := range children {
		if err := w.walk(child, vars, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// walkMap rejects an empty map literal and walks a non-empty one's keys and
// values one level below depth.
func (w *shapeWalker) walkMap(e ast.Expr, vars *scope, depth int) error {
	entries := e.AsMap().Entries()
	if len(entries) == 0 {
		return w.shapeError(e, "empty map literal {}; to test whether a claim is empty, "+
			"compare its type and size instead, as in type(claims.labels) == map && size(claims.labels) == 0")
	}
	children := make([]ast.Expr, 0, 2*len(entries))
	for _, entry := range entries {
		me := entry.AsMapEntry()
		children = append(children, me.Key(), me.Value())
	}
	return w.walkAll(children, vars, depth)
}

// walkComprehension checks a comprehension's range and walks its parts one
// level below depth.
//
// The accumulator's initial value is not walked: source cannot spell a
// comprehension, only a macro, and every macro initializes its accumulator
// with a literal (an empty list for map and filter, which is why the empty
// literal rule cannot apply to it). The accumulator is not added to the
// scope either, since source cannot spell its name. A comprehension with any
// other accumulator name did not come from a standard macro and is refused.
func (w *shapeWalker) walkComprehension(comp ast.ComprehensionExpr, vars *scope, depth int) error {
	iterRange := comp.IterRange()
	if comp.AccuVar() != parser.HiddenAccumulatorName {
		return w.shapeError(iterRange, fmt.Sprintf("unsupported accumulator %q", comp.AccuVar()))
	}
	if root := rangeRoot(iterRange); root.Kind() != ast.IdentKind || !vars.contains(root.AsIdent()) {
		return w.shapeError(iterRange, fmt.Sprintf("a macro ranges over %s; a macro may only range over "+
			"claims, or a field or index of claims or of an enclosing macro's variable, such as "+
			"claims.groups. To test a claim against a list of values, range over the claim, as in "+
			`claims.groups.exists(g, g in ["a", "b"])`, describe(root)))
	}
	if err := w.walk(iterRange, vars, depth+1); err != nil {
		return err
	}
	loopVars := &scope{name: comp.IterVar(), parent: vars}
	if comp.HasIterVar2() {
		loopVars = &scope{name: comp.IterVar2(), parent: loopVars}
	}
	if err := w.walkAll([]ast.Expr{comp.LoopCondition(), comp.LoopStep()}, loopVars, depth); err != nil {
		return err
	}
	return w.walk(comp.Result(), vars, depth+1)
}

// shapeError returns an error wrapping ErrUnsupportedShape that locates e in
// the source.
func (w *shapeWalker) shapeError(e ast.Expr, msg string) error {
	return w.errorAt(e, ErrUnsupportedShape, msg)
}

// errorAt returns an error wrapping sentinel that locates e in the source.
func (w *shapeWalker) errorAt(e ast.Expr, sentinel error, msg string) error {
	loc := w.sourceInfo.GetStartLocation(e.ID())
	return fmt.Errorf("%w: %w: line %d, column %d: %s",
		cel.ErrExpressionCheck, sentinel, loc.Line(), loc.Column()+1, msg)
}

// rangeRoot follows a chain of field selections and index operations from e
// to its innermost operand and returns it. A has() test ends the chain. The
// index arguments are not part of the chain; they are walked like any other
// expression.
func rangeRoot(e ast.Expr) ast.Expr {
	for {
		if e.Kind() == ast.SelectKind && !e.AsSelect().IsTestOnly() {
			e = e.AsSelect().Operand()
			continue
		}
		if e.Kind() == ast.CallKind {
			call := e.AsCall()
			if call.FunctionName() == operators.Index && !call.IsMemberFunction() && len(call.Args()) == 2 {
				e = call.Args()[0]
				continue
			}
		}
		return e
	}
}

// describe names the kind of a rejected range root for error messages.
func describe(root ast.Expr) string {
	switch root.Kind() {
	case ast.ListKind:
		return "a list literal"
	case ast.MapKind:
		return "a map literal"
	case ast.ComprehensionKind:
		return "another macro's result"
	case ast.CallKind:
		return "a function or operator result"
	case ast.LiteralKind:
		return "a literal"
	case ast.IdentKind:
		return "a variable other than claims or an enclosing macro's variable"
	case ast.SelectKind:
		return "a has() test"
	case ast.StructKind:
		return "a message literal"
	case ast.UnspecifiedExprKind:
		// Described by the fallback below, which also covers kinds added
		// after this function was written.
	}
	return "an unsupported expression"
}
