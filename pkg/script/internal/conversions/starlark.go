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

	"github.com/stacklok/toolhive/pkg/script/internal/sandbox"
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
// StarlarkToGo to convert it. encoding/json refuses to decode JSON nested more
// than 10000 levels deep, and a converted value is always sent inside an
// envelope: a sandbox protocol message to the parent, then a JSON-RPC request to
// the backend, each three levels deep. The limit leaves room for both, so a
// value that converts can also be decoded wherever it is sent, in the sandbox
// and in this process alike.
const MaxNestingDepth = 10000 - 16

// MaxNodes is the most values (lists, dicts, tuples, dict keys and scalars,
// counting nested ones) StarlarkToGo converts. Every value takes at least two
// bytes of JSON, so a value with more would not fit in one sandbox message
// anyway. The limit also bounds a value that shares a list many times without
// containing it, such as a = [a, a] repeated 40 times, whose conversion would
// otherwise expand to 2^40 values.
const MaxNodes = sandbox.MaxMessageBytes / 2

// ErrCyclicValue is returned by StarlarkToGo for a value that contains itself,
// such as a list appended to itself.
var ErrCyclicValue = errors.New("value contains itself")

// ErrValueTooDeep is returned by StarlarkToGo for a value nested deeper than
// MaxNestingDepth.
var ErrValueTooDeep = fmt.Errorf("value is nested more than %d levels deep", MaxNestingDepth)

// ErrValueTooLarge is returned by StarlarkToGo for a value made of more than
// MaxNodes values.
var ErrValueTooLarge = fmt.Errorf("value has more than %d elements, counting nested ones", MaxNodes)

// StarlarkToGo converts a Starlark value to a Go value. A script can build a
// list or dict that contains itself, nest values arbitrarily deep, or share one
// value so often that it expands exponentially, so the conversion fails with
// ErrCyclicValue, ErrValueTooDeep or ErrValueTooLarge instead of running
// without bound.
func StarlarkToGo(v starlark.Value) (interface{}, error) {
	var c StarlarkConverter
	return c.Convert(v)
}

// StarlarkConverter converts Starlark values to Go values as StarlarkToGo does,
// with one MaxNodes budget for every value it converts. A caller converting the
// parts of one message, such as the arguments of a tool call, uses one
// converter for all of them. The zero value is ready to use.
type StarlarkConverter struct {
	// nodes counts the values converted so far.
	nodes int
	// onPath holds the lists and dicts between the root and the value being
	// converted. A value met again while it is on the path is a cycle. Values
	// shared without a cycle, such as [x, x], are converted once per reference.
	// Tuples are immutable, so a cycle always passes through a list or dict.
	onPath map[starlark.Value]struct{}
}

// Convert converts v, as StarlarkToGo does.
func (c *StarlarkConverter) Convert(v starlark.Value) (interface{}, error) {
	return c.convert(v, 0)
}

// convert converts v, which is nested inside depth lists, dicts and tuples.
func (c *StarlarkConverter) convert(v starlark.Value, depth int) (interface{}, error) {
	if c.nodes++; c.nodes > MaxNodes {
		return nil, ErrValueTooLarge
	}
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
	case *starlark.List, *starlark.Dict, starlark.Tuple:
		if depth >= MaxNestingDepth {
			return nil, ErrValueTooDeep
		}
		return c.convertContainer(v, depth+1)
	default:
		return v.String(), nil
	}
}

// convertContainer converts the list, dict or tuple v, whose elements are at
// depth.
func (c *StarlarkConverter) convertContainer(v starlark.Value, depth int) (interface{}, error) {
	if tuple, ok := v.(starlark.Tuple); ok {
		return c.convertElems(tuple, depth)
	}
	if _, ok := c.onPath[v]; ok {
		return nil, ErrCyclicValue
	}
	if c.onPath == nil {
		c.onPath = make(map[starlark.Value]struct{})
	}
	c.onPath[v] = struct{}{}
	var result interface{}
	var err error
	if dict, ok := v.(*starlark.Dict); ok {
		result, err = c.convertItems(dict, depth)
	} else {
		result, err = c.convertElems(v.(*starlark.List), depth)
	}
	delete(c.onPath, v)
	return result, err
}

// convertElems converts the elements of a list or tuple, which are at depth.
func (c *StarlarkConverter) convertElems(seq starlark.Indexable, depth int) (interface{}, error) {
	result := make([]interface{}, seq.Len())
	for i := range result {
		var err error
		if result[i], err = c.convert(seq.Index(i), depth); err != nil {
			return nil, err
		}
	}
	return result, nil
}

// convertItems converts the keys and values of a dict, which are at depth.
func (c *StarlarkConverter) convertItems(dict *starlark.Dict, depth int) (interface{}, error) {
	result := make(map[string]interface{}, dict.Len())
	for _, item := range dict.Items() {
		key, err := c.convert(item[0], depth)
		if err != nil {
			return nil, err
		}
		keyStr, ok := key.(string)
		if !ok {
			keyStr = fmt.Sprintf("%v", key)
		}
		if result[keyStr], err = c.convert(item[1], depth); err != nil {
			return nil, err
		}
	}
	return result, nil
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
