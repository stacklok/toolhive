// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package conversions provides bidirectional type conversion between Go
// values and Starlark values, MCP result parsing, and tool name sanitization.
package conversions

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"

	"go.starlark.net/starlark"
)

// GoToStarlark converts a Go value to a Starlark value.
//
//nolint:gocyclo // type switch over Go types is inherently branchy
func GoToStarlark(v interface{}) (starlark.Value, error) {
	switch v := v.(type) {
	case nil:
		return starlark.None, nil
	case bool:
		return starlark.Bool(v), nil
	case int:
		return starlark.MakeInt(v), nil
	case int64:
		return starlark.MakeInt64(v), nil
	case float64:
		return goFloat64ToStarlark(v), nil
	case string:
		return starlark.String(v), nil
	case []interface{}:
		return goSliceToStarlark(v)
	case map[string]interface{}:
		return goMapToStarlark(v)
	case json.Number:
		return goJSONNumberToStarlark(v)
	default:
		return nil, fmt.Errorf("unsupported Go type %T for Starlark conversion", v)
	}
}

// MaxNestingDepth is the deepest a value may nest lists, dicts and tuples for
// StarlarkToGo to convert it. It matches the nesting limit of encoding/json's
// decoder, so every value a tool result can carry into a script converts back,
// while the recursion stays a few MiB of stack.
const MaxNestingDepth = 10000

// ErrCyclicValue is returned by StarlarkToGo for a value that contains itself,
// such as a list appended to itself.
var ErrCyclicValue = errors.New("value contains itself")

// ErrValueTooDeep is returned by StarlarkToGo for a value nested deeper than
// MaxNestingDepth.
var ErrValueTooDeep = fmt.Errorf("value is nested more than %d levels deep", MaxNestingDepth)

// StarlarkToGo converts a Starlark value to a Go value. A script can build a
// list or dict that contains itself, or nest values arbitrarily deep, so the
// conversion fails with ErrCyclicValue or ErrValueTooDeep instead of recursing
// without bound.
func StarlarkToGo(v starlark.Value) (interface{}, error) {
	c := starlarkConverter{onPath: make(map[starlark.Value]struct{})}
	return c.convert(v, 0)
}

// starlarkConverter holds the state of one StarlarkToGo call.
type starlarkConverter struct {
	// onPath holds the lists and dicts between the root and the value being
	// converted. A value met again while it is on the path is a cycle. Values
	// shared without a cycle, such as [x, x], are converted once per reference.
	// Tuples are immutable, so a cycle always passes through a list or dict.
	onPath map[starlark.Value]struct{}
}

// convert converts v, which is nested inside depth lists, dicts and tuples.
func (c *starlarkConverter) convert(v starlark.Value, depth int) (interface{}, error) {
	switch v := v.(type) {
	case starlark.NoneType:
		return nil, nil
	case starlark.Bool:
		return bool(v), nil
	case starlark.Int:
		if i, ok := v.Int64(); ok {
			return i, nil
		}
		return v.String(), nil
	case starlark.Float:
		return float64(v), nil
	case starlark.String:
		return string(v), nil
	case *starlark.List:
		return c.convertList(v, depth)
	case *starlark.Dict:
		return c.convertDict(v, depth)
	case starlark.Tuple:
		if depth >= MaxNestingDepth {
			return nil, ErrValueTooDeep
		}
		return c.convertElems(v, depth+1)
	default:
		return v.String(), nil
	}
}

func (c *starlarkConverter) convertList(v *starlark.List, depth int) (interface{}, error) {
	leave, err := c.enter(v, depth)
	if err != nil {
		return nil, err
	}
	defer leave()
	return c.convertElems(v, depth+1)
}

func (c *starlarkConverter) convertDict(v *starlark.Dict, depth int) (interface{}, error) {
	leave, err := c.enter(v, depth)
	if err != nil {
		return nil, err
	}
	defer leave()
	result := make(map[string]interface{}, v.Len())
	for _, item := range v.Items() {
		key, err := c.convert(item[0], depth+1)
		if err != nil {
			return nil, err
		}
		keyStr, ok := key.(string)
		if !ok {
			keyStr = fmt.Sprintf("%v", key)
		}
		val, err := c.convert(item[1], depth+1)
		if err != nil {
			return nil, err
		}
		result[keyStr] = val
	}
	return result, nil
}

// convertElems converts the elements of a list or tuple, which are at depth.
func (c *starlarkConverter) convertElems(seq starlark.Indexable, depth int) (interface{}, error) {
	result := make([]interface{}, seq.Len())
	for i := range result {
		var err error
		if result[i], err = c.convert(seq.Index(i), depth); err != nil {
			return nil, err
		}
	}
	return result, nil
}

// enter puts the list or dict v on the path, or fails if it is already on it
// or would nest past MaxNestingDepth. The caller calls leave when v is done.
func (c *starlarkConverter) enter(v starlark.Value, depth int) (leave func(), err error) {
	if depth >= MaxNestingDepth {
		return nil, ErrValueTooDeep
	}
	if _, ok := c.onPath[v]; ok {
		return nil, ErrCyclicValue
	}
	c.onPath[v] = struct{}{}
	return func() { delete(c.onPath, v) }, nil
}

// goFloat64ToStarlark converts a float64 to a Starlark value, promoting
// whole numbers to Int for JSON number fidelity.
func goFloat64ToStarlark(v float64) starlark.Value {
	if v == math.Trunc(v) && !math.IsInf(v, 0) && !math.IsNaN(v) && math.Abs(v) < (1<<53) {
		return starlark.MakeInt64(int64(v))
	}
	return starlark.Float(v)
}

func goSliceToStarlark(v []interface{}) (starlark.Value, error) {
	elems := make([]starlark.Value, len(v))
	for i, e := range v {
		sv, err := GoToStarlark(e)
		if err != nil {
			return nil, err
		}
		elems[i] = sv
	}
	return starlark.NewList(elems), nil
}

func goMapToStarlark(v map[string]interface{}) (starlark.Value, error) {
	d := starlark.NewDict(len(v))
	for k, val := range v {
		sv, err := GoToStarlark(val)
		if err != nil {
			return nil, err
		}
		if err := d.SetKey(starlark.String(k), sv); err != nil {
			return nil, err
		}
	}
	return d, nil
}

func goJSONNumberToStarlark(v json.Number) (starlark.Value, error) {
	if i, err := v.Int64(); err == nil {
		return starlark.MakeInt64(i), nil
	}
	if f, err := v.Float64(); err == nil {
		return starlark.Float(f), nil
	}
	return starlark.String(v.String()), nil
}
