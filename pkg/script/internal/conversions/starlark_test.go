// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package conversions

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.starlark.net/starlark"
)

func TestGoToStarlark(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		input   interface{}
		check   func(t *testing.T, v starlark.Value)
		wantErr bool
	}{
		{
			name:  "nil",
			input: nil,
			check: func(t *testing.T, v starlark.Value) { t.Helper(); require.Equal(t, starlark.None, v) },
		},
		{
			name:  "bool true",
			input: true,
			check: func(t *testing.T, v starlark.Value) { t.Helper(); require.Equal(t, starlark.True, v) },
		},
		{
			name:  "int",
			input: 42,
			check: func(t *testing.T, v starlark.Value) {
				t.Helper()
				intVal, ok := v.(starlark.Int)
				require.True(t, ok)
				got, _ := intVal.Int64()
				require.Equal(t, int64(42), got)
			},
		},
		{
			name:  "float64 whole number becomes Int",
			input: float64(42),
			check: func(t *testing.T, v starlark.Value) {
				t.Helper()
				_, ok := v.(starlark.Int)
				require.True(t, ok, "whole float64 should become Int")
			},
		},
		{
			name:  "float64 fractional stays Float",
			input: float64(3.14),
			check: func(t *testing.T, v starlark.Value) {
				t.Helper()
				_, ok := v.(starlark.Float)
				require.True(t, ok, "fractional float64 should stay Float")
			},
		},
		{
			name:  "string",
			input: "hello",
			check: func(t *testing.T, v starlark.Value) {
				t.Helper()
				require.Equal(t, starlark.String("hello"), v)
			},
		},
		{
			name:  "slice",
			input: []interface{}{"a", "b"},
			check: func(t *testing.T, v starlark.Value) {
				t.Helper()
				list, ok := v.(*starlark.List)
				require.True(t, ok)
				require.Equal(t, 2, list.Len())
			},
		},
		{
			name:  "map",
			input: map[string]interface{}{"key": "val"},
			check: func(t *testing.T, v starlark.Value) {
				t.Helper()
				d, ok := v.(*starlark.Dict)
				require.True(t, ok)
				require.Equal(t, 1, d.Len())
			},
		},
		{
			name:  "json.Number integer",
			input: json.Number("42"),
			check: func(t *testing.T, v starlark.Value) {
				t.Helper()
				intVal, ok := v.(starlark.Int)
				require.True(t, ok)
				got, _ := intVal.Int64()
				require.Equal(t, int64(42), got)
			},
		},
		{
			name:  "json.Number float",
			input: json.Number("3.14"),
			check: func(t *testing.T, v starlark.Value) {
				t.Helper()
				_, ok := v.(starlark.Float)
				require.True(t, ok)
			},
		},
		{
			name:    "unsupported type",
			input:   struct{}{},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			v, err := GoToStarlark(tt.input)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			tt.check(t, v)
		})
	}
}

func TestStarlarkToGo(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		input   func() starlark.Value
		expect  interface{}
		wantErr error
	}{
		{name: "None", input: value(starlark.None), expect: nil},
		{name: "Bool", input: value(starlark.True), expect: true},
		{name: "Int", input: value(starlark.MakeInt(42)), expect: int64(42)},
		{name: "Float", input: value(starlark.Float(3.14)), expect: float64(3.14)},
		{name: "String", input: value(starlark.String("hello")), expect: "hello"},
		{
			name: "list, tuple and dict",
			input: func() starlark.Value {
				d := starlark.NewDict(1)
				_ = d.SetKey(starlark.String("t"), starlark.Tuple{starlark.MakeInt(1), starlark.None})
				return starlark.NewList([]starlark.Value{d, starlark.String("x")})
			},
			expect: []interface{}{map[string]interface{}{"t": []interface{}{int64(1), nil}}, "x"},
		},
		{
			name:   "integer outside int64 becomes its decimal string",
			input:  value(starlark.MakeInt64(1 << 62).Mul(starlark.MakeInt(8))),
			expect: "36893488147419103232",
		},
		{
			name: "non-string dict key is formatted",
			input: func() starlark.Value {
				d := starlark.NewDict(1)
				_ = d.SetKey(starlark.MakeInt(1), starlark.True)
				return d
			},
			expect: map[string]interface{}{"1": true},
		},
		{
			name: "other types use their Starlark string form",
			input: func() starlark.Value {
				set := starlark.NewSet(1)
				_ = set.Insert(starlark.MakeInt(1))
				return set
			},
			expect: "set([1])",
		},
		{
			// Sharing is not a cycle: the shared value converts once per reference.
			name: "value shared without a cycle",
			input: func() starlark.Value {
				x := starlark.NewList([]starlark.Value{starlark.MakeInt(1)})
				return starlark.NewList([]starlark.Value{x, starlark.Tuple{x}, x})
			},
			expect: []interface{}{[]interface{}{int64(1)}, []interface{}{[]interface{}{int64(1)}}, []interface{}{int64(1)}},
		},
		{
			name: "self-referencing list",
			input: func() starlark.Value {
				l := starlark.NewList(nil)
				_ = l.Append(l)
				return l
			},
			wantErr: ErrCyclicValue,
		},
		{
			// Two references back to the root: a walk bounded only by depth
			// would take 2^depth steps before failing.
			name: "self-referencing dict",
			input: func() starlark.Value {
				d := starlark.NewDict(2)
				_ = d.SetKey(starlark.String("a"), d)
				_ = d.SetKey(starlark.String("b"), d)
				return d
			},
			wantErr: ErrCyclicValue,
		},
		{
			name: "cycle through a tuple and a nested dict",
			input: func() starlark.Value {
				l := starlark.NewList(nil)
				d := starlark.NewDict(1)
				_ = d.SetKey(starlark.String("back"), starlark.Tuple{l})
				_ = l.Append(d)
				return starlark.Tuple{l}
			},
			wantErr: ErrCyclicValue,
		},
		{
			name:   "lists nested to the limit",
			input:  func() starlark.Value { return nestedLists(MaxNestingDepth) },
			expect: nestedGoLists(MaxNestingDepth),
		},
		{
			name:    "lists nested past the limit",
			input:   func() starlark.Value { return nestedLists(MaxNestingDepth + 1) },
			wantErr: ErrValueTooDeep,
		},
		{
			name: "tuples nested past the limit",
			input: func() starlark.Value {
				var v starlark.Value = starlark.Tuple{}
				for range MaxNestingDepth {
					v = starlark.Tuple{v}
				}
				return v
			},
			wantErr: ErrValueTooDeep,
		},
		{
			name: "dict key nested past the limit",
			input: func() starlark.Value {
				var key starlark.Value = starlark.Tuple{}
				for range MaxNestingDepth {
					key = starlark.Tuple{key}
				}
				d := starlark.NewDict(1)
				_ = d.SetKey(key, starlark.None)
				return d
			},
			wantErr: ErrValueTooDeep,
		},
		{
			// No cycle, but 2^40 values once expanded.
			name: "value shared until it expands past the element limit",
			input: func() starlark.Value {
				v := starlark.NewList([]starlark.Value{starlark.None})
				for range 40 {
					v = starlark.NewList([]starlark.Value{v, v})
				}
				return v
			},
			wantErr: ErrTooManyElements,
		},
		{
			// The list itself and its elements are MaxNodes values.
			name:   "list at the element limit",
			input:  func() starlark.Value { return noneList(MaxNodes - 1) },
			expect: make([]interface{}, MaxNodes-1),
		},
		{
			name:    "list past the element limit",
			input:   func() starlark.Value { return noneList(MaxNodes) },
			wantErr: ErrTooManyElements,
		},
		{
			// Two bytes for the string's own value bring it to MaxBytes.
			name:   "string at the byte limit",
			input:  value(starlark.String(strings.Repeat("x", MaxBytes-2))),
			expect: strings.Repeat("x", MaxBytes-2),
		},
		{
			name:    "string past the byte limit",
			input:   value(starlark.String(strings.Repeat("x", MaxBytes-1))),
			wantErr: ErrValueTooLarge,
		},
		{
			// Few elements, but each repeats one long string.
			name: "repeated long string past the byte limit",
			input: func() starlark.Value {
				s := starlark.String(strings.Repeat("x", 1<<20))
				return starlark.NewList([]starlark.Value{s, s, s, s, s, s, s, s, s})
			},
			wantErr: ErrValueTooLarge,
		},
		{
			name: "dicts nested past the limit",
			input: func() starlark.Value {
				var v starlark.Value = starlark.NewDict(0)
				for range MaxNestingDepth {
					d := starlark.NewDict(1)
					_ = d.SetKey(starlark.String("k"), v)
					v = d
				}
				return v
			},
			wantErr: ErrValueTooDeep,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := StarlarkToGo(tt.input())
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				require.Nil(t, got)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.expect, got)
		})
	}
}

// TestStarlarkConverter_SharedBudget pins that one converter's limits cover
// every value it converts, as they do for the arguments of a tool call.
func TestStarlarkConverter_SharedBudget(t *testing.T) {
	t.Parallel()

	half := noneList(MaxNodes/2 - 1)
	var c StarlarkConverter
	_, err := c.Convert(half)
	require.NoError(t, err)
	_, err = c.Convert(half)
	require.NoError(t, err)
	_, err = c.Convert(starlark.None)
	require.ErrorIs(t, err, ErrTooManyElements)

	long := starlark.String(strings.Repeat("x", MaxBytes/2-2))
	var b StarlarkConverter
	_, err = b.Convert(long)
	require.NoError(t, err)
	_, err = b.Convert(long)
	require.NoError(t, err)
	_, err = b.Convert(starlark.None)
	require.ErrorIs(t, err, ErrValueTooLarge)
}

// noneList returns a list of n Nones.
func noneList(n int) *starlark.List {
	elems := make([]starlark.Value, n)
	for i := range elems {
		elems[i] = starlark.None
	}
	return starlark.NewList(elems)
}

func value(v starlark.Value) func() starlark.Value {
	return func() starlark.Value { return v }
}

// nestedLists returns depth lists, each holding the next, the innermost empty.
func nestedLists(depth int) starlark.Value {
	v := starlark.NewList(nil)
	for range depth - 1 {
		v = starlark.NewList([]starlark.Value{v})
	}
	return v
}

// nestedGoLists is what StarlarkToGo makes of nestedLists(depth).
func nestedGoLists(depth int) interface{} {
	v := []interface{}{}
	for range depth - 1 {
		v = []interface{}{v}
	}
	return v
}

func TestRoundTrip(t *testing.T) {
	t.Parallel()

	original := map[string]interface{}{
		"name":  "test",
		"count": int64(42),
		"items": []interface{}{"a", "b"},
	}

	sv, err := GoToStarlark(original)
	require.NoError(t, err)

	roundTripped, err := StarlarkToGo(sv)
	require.NoError(t, err)
	require.Equal(t, original, roundTripped)
}

func TestStarlarkResultToGo_EncodedSize(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		input   string
		wantErr error
	}{
		// 2 MiB of NULs is 7 bytes each after both encodings: 14 MiB.
		{name: "NULs that outgrow the message", input: strings.Repeat("\x00", 2<<20), wantErr: ErrResultTooLarge},
		// 4 bytes per quote after both encodings: 8 MiB plus the value's 2.
		{name: "quotes that outgrow the message", input: strings.Repeat(`"`, MaxBytes/4), wantErr: ErrResultTooLarge},
		{name: "plain string at the limit", input: strings.Repeat("x", MaxBytes-2)},
		{name: "plain string past the limit", input: strings.Repeat("x", MaxBytes-1), wantErr: ErrValueTooLarge},
		{name: "escapes that fit", input: strings.Repeat("\x00", MaxBytes/7-1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := StarlarkResultToGo(starlark.String(tt.input))
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.input, got)
		})
	}
}
