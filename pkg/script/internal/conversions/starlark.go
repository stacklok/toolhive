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
	"unicode/utf8"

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
// counting nested ones) StarlarkToGo converts. Converting costs up to about
// 150 bytes per value (measured for dicts, the costliest shape; flat lists cost
// 16 to 28), so a value at the limit stays far below the sandbox's 128 MiB
// memory limit and fails the same way in the sandbox and in this process. The
// limit also bounds a value that shares a list many times without containing
// it, such as a = [a, a] repeated 40 times, which would otherwise expand to
// 2^40 values.
const MaxNodes = 1 << 18

// MaxBytes bounds the JSON a converted value encodes to, estimated as two bytes
// per value plus the length of each string. The estimate is a lower bound of
// the encoded size, never above it, so the limit refuses only values too large
// for one sandbox message. It does not count the bytes JSON adds to escape a
// string, which StarlarkResultToGo does.
const MaxBytes = sandbox.MaxMessageBytes

// ErrCyclicValue is returned by StarlarkToGo for a value that contains itself,
// such as a list appended to itself.
var ErrCyclicValue = errors.New("value contains itself")

// ErrValueTooDeep is returned by StarlarkToGo for a value nested deeper than
// MaxNestingDepth.
var ErrValueTooDeep = fmt.Errorf("value is nested more than %d levels deep", MaxNestingDepth)

// ErrTooManyElements is returned by StarlarkToGo for a value made of more than
// MaxNodes values.
var ErrTooManyElements = fmt.Errorf("value has more than %d elements, counting nested ones", MaxNodes)

// ErrValueTooLarge is returned by StarlarkToGo for a value whose JSON would be
// larger than MaxBytes.
var ErrValueTooLarge = fmt.Errorf("value is larger than %d MiB as JSON", MaxBytes>>20)

// ErrResultTooLarge is returned by StarlarkResultToGo for a result whose JSON,
// encoded a second time as the text of a tool result, would be larger than
// MaxBytes.
var ErrResultTooLarge = fmt.Errorf("script result is larger than %d MiB when encoded", MaxBytes>>20)

// StarlarkToGo converts a Starlark value to a Go value. A script can build a
// list or dict that contains itself, nest values arbitrarily deep, or share one
// value so often that it expands exponentially, so the conversion fails with
// ErrCyclicValue, ErrValueTooDeep, ErrTooManyElements or ErrValueTooLarge
// instead of running without bound.
func StarlarkToGo(v starlark.Value) (interface{}, error) {
	var c StarlarkConverter
	return c.Convert(v)
}

// StarlarkResultToGo converts a script result as StarlarkToGo does, and also
// fails with ErrResultTooLarge, before converting anything, if the result would
// not fit one sandbox message. A result is encoded to JSON text, and that text
// is encoded again as a string inside the message, so every character JSON
// escapes costs its escape twice over: a NUL is 6 bytes (\u0000) in the text and
// 7 in the message, and a quote is 2 and 4. The check counts those bytes for
// every string and two bytes for every other value, so it is a lower bound of
// the message size: it never refuses a result that fits.
func StarlarkResultToGo(v starlark.Value) (interface{}, error) {
	c := StarlarkConverter{countEncoded: true}
	return c.Convert(v)
}

// StarlarkConverter converts Starlark values to Go values as StarlarkToGo does,
// with one MaxNodes and MaxBytes budget for every value it converts. A caller converting the
// parts of one message, such as the arguments of a tool call, uses one
// converter for all of them. The zero value is ready to use.
type StarlarkConverter struct {
	// nodes counts the values checked so far, and bytes their estimated JSON.
	nodes, bytes int
	// countEncoded makes check also total the bytes of a value encoded twice
	// in encoded.
	countEncoded bool
	encoded      int
	// onPath holds the lists and dicts between the root and the value being
	// checked. A value met again while it is on the path is a cycle. Values
	// shared without a cycle, such as [x, x], count once per reference.
	// Tuples are immutable, so a cycle always passes through a list or dict.
	onPath map[starlark.Value]struct{}
}

// Convert converts v, as StarlarkToGo does. It first checks v without
// allocating anything per value, so a value that is cyclic, too deep or too
// large fails before any of it is converted.
func (c *StarlarkConverter) Convert(v starlark.Value) (interface{}, error) {
	if err := c.check(v, 0); err != nil {
		return nil, err
	}
	return convert(v), nil
}

// check counts v against the MaxNodes and MaxBytes budgets and fails if v is
// cyclic or nested too deep. depth is the number of lists, dicts and tuples
// around v.
func (c *StarlarkConverter) check(v starlark.Value, depth int) error {
	if c.nodes++; c.nodes > MaxNodes {
		return ErrTooManyElements
	}
	// Two bytes per value: the shortest value and a separator.
	if c.bytes += 2 + stringLen(v); c.bytes > MaxBytes {
		return ErrValueTooLarge
	}
	if c.countEncoded {
		if c.encoded += 2 + encodedTwiceLen(v); c.encoded > MaxBytes {
			return ErrResultTooLarge
		}
	}
	switch v := v.(type) {
	case starlark.Tuple:
		if depth >= MaxNestingDepth {
			return ErrValueTooDeep
		}
		return c.checkElems(v, depth+1)
	case *starlark.List, *starlark.Dict:
		if depth >= MaxNestingDepth {
			return ErrValueTooDeep
		}
		if _, ok := c.onPath[v]; ok {
			return ErrCyclicValue
		}
		if c.onPath == nil {
			c.onPath = make(map[starlark.Value]struct{})
		}
		c.onPath[v] = struct{}{}
		var err error
		if dict, ok := v.(*starlark.Dict); ok {
			err = c.checkItems(dict, depth+1)
		} else {
			err = c.checkElems(v.(*starlark.List), depth+1)
		}
		delete(c.onPath, v)
		return err
	default:
		return nil
	}
}

// stringLen returns the length of the string convert makes of v, or zero for
// a value it does not turn into a string.
func stringLen(v starlark.Value) int {
	switch v := v.(type) {
	case starlark.String:
		return len(v)
	case starlark.Int:
		if _, ok := v.Int64(); ok {
			return 0
		}
		return len(v.String())
	case starlark.NoneType, starlark.Bool, starlark.Float, starlark.Tuple, *starlark.List, *starlark.Dict:
		return 0
	default:
		return len(v.String())
	}
}

// encodedTwiceLen returns the bytes the string convert makes of v takes once
// encoded to JSON and that JSON encoded again as a string, without the quotes.
// For a value other than a string it is stringLen.
func encodedTwiceLen(v starlark.Value) int {
	sv, ok := v.(starlark.String)
	if !ok {
		return stringLen(v)
	}
	s := string(sv)
	n := 0
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		n += encodedTwiceRuneLen(r, size)
		i += size
	}
	return n
}

// encodedTwiceRuneLen returns the bytes the rune r, which took size bytes in
// the source string, takes once encoded twice as encodedTwiceLen describes.
func encodedTwiceRuneLen(r rune, size int) int {
	if r == utf8.RuneError && size == 1 {
		// Encoded as \ufffd, then the backslash is escaped.
		return 7
	}
	switch r {
	case '"', '\\':
		return 4
	case '\b', '\f', '\n', '\r', '\t':
		// \n then \\n. Go before 1.22 wrote \b and \f as \u0008 and \u000c,
		// which only makes them longer.
		return 3
	case '<', '>', '&', '\u2028', '\u2029':
		// Encoded as a \uXXXX escape, then the backslash is escaped.
		return 7
	}
	if r < 0x20 {
		// \u00XX, then the backslash is escaped.
		return 7
	}
	return size
}

func (c *StarlarkConverter) checkElems(seq starlark.Indexable, depth int) error {
	for i := range seq.Len() {
		if err := c.check(seq.Index(i), depth); err != nil {
			return err
		}
	}
	return nil
}

func (c *StarlarkConverter) checkItems(dict *starlark.Dict, depth int) error {
	for _, item := range dict.Items() {
		if err := c.check(item[0], depth); err != nil {
			return err
		}
		if err := c.check(item[1], depth); err != nil {
			return err
		}
	}
	return nil
}

// convert converts v, which check has accepted, so its recursion is bounded.
func convert(v starlark.Value) interface{} {
	switch v := v.(type) {
	case starlark.NoneType:
		return nil
	case starlark.Bool:
		return bool(v)
	case starlark.Int:
		if i, ok := v.Int64(); ok {
			return i
		}
		return v.String()
	case starlark.Float:
		return float64(v)
	case starlark.String:
		return string(v)
	case *starlark.List:
		return convertElems(v)
	case starlark.Tuple:
		return convertElems(v)
	case *starlark.Dict:
		result := make(map[string]interface{}, v.Len())
		for _, item := range v.Items() {
			key := convert(item[0])
			keyStr, ok := key.(string)
			if !ok {
				keyStr = fmt.Sprintf("%v", key)
			}
			result[keyStr] = convert(item[1])
		}
		return result
	default:
		return v.String()
	}
}

func convertElems(seq starlark.Indexable) []interface{} {
	result := make([]interface{}, seq.Len())
	for i := range result {
		result[i] = convert(seq.Index(i))
	}
	return result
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
