// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package composer

import (
	"encoding/json"
	"maps"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/vmcp"
)

func TestApplyParameterDefaults(t *testing.T) {
	t.Parallel()

	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"env":   map[string]any{"type": "string", "default": "dev"},
			"limit": map[string]any{"type": "integer", "default": 10},
			"tags":  map[string]any{"type": "array", "default": []any{"a"}},
			"opts":  map[string]any{"type": "object", "default": map[string]any{"k": "v"}},
			"plain": map[string]any{"type": "string"},
		},
	}

	tests := []struct {
		name   string
		schema map[string]any
		params map[string]any
		want   map[string]any
	}{
		{
			name:   "fills every omitted default",
			schema: schema,
			params: nil,
			want: map[string]any{
				"env": "dev", "limit": 10, "tags": []any{"a"}, "opts": map[string]any{"k": "v"},
			},
		},
		{
			name:   "keeps provided values and fills null ones",
			schema: schema,
			params: map[string]any{"env": "prod", "limit": nil, "plain": nil, "extra": true},
			want: map[string]any{
				"env": "prod", "limit": 10, "plain": nil, "extra": true, "tags": []any{"a"}, "opts": map[string]any{"k": "v"},
			},
		},
		{
			name:   "no schema returns a copy of params",
			schema: nil,
			params: map[string]any{"x": 1},
			want:   map[string]any{"x": 1},
		},
		{
			name:   "schema without properties returns an empty map for nil params",
			schema: map[string]any{"type": "object"},
			params: nil,
			want:   map[string]any{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, ApplyParameterDefaults(tc.schema, tc.params))
		})
	}

	t.Run("defaults are deep copies", func(t *testing.T) {
		t.Parallel()
		got := ApplyParameterDefaults(schema, nil)
		got["tags"].([]any)[0] = "changed"
		got["opts"].(map[string]any)["k"] = "changed"

		props := schema["properties"].(map[string]any)
		assert.Equal(t, []any{"a"}, props["tags"].(map[string]any)["default"])
		assert.Equal(t, map[string]any{"k": "v"}, props["opts"].(map[string]any)["default"])
	})

	t.Run("params are not modified", func(t *testing.T) {
		t.Parallel()
		params := map[string]any{"env": "prod"}
		_ = ApplyParameterDefaults(schema, params)
		assert.Equal(t, map[string]any{"env": "prod"}, params)
	})
}

func TestDecodeStringParameters(t *testing.T) {
	t.Parallel()

	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"b":       map[string]any{"type": "boolean"},
			"i":       map[string]any{"type": "integer"},
			"n":       map[string]any{"type": "number"},
			"o":       map[string]any{"type": "object"},
			"a":       map[string]any{"type": "array"},
			"s":       map[string]any{"type": "string"},
			"sOrN":    map[string]any{"type": []any{"string", "number"}},
			"nOrNull": map[string]any{"type": []any{"number", "null"}},
			"untyped": map[string]any{"description": "any"},
		},
	}

	tests := []struct {
		name   string
		params map[string]any
		want   map[string]any
	}{
		{name: "nil params", params: nil, want: nil},
		{name: "boolean", params: map[string]any{"b": "false"}, want: map[string]any{"b": false}},
		{name: "integer", params: map[string]any{"i": "3"}, want: map[string]any{"i": float64(3)}},
		{name: "integer with zero fraction", params: map[string]any{"i": "3.0"}, want: map[string]any{"i": float64(3)}},
		{name: "number", params: map[string]any{"n": "1.5"}, want: map[string]any{"n": 1.5}},
		{name: "object", params: map[string]any{"o": `{"k":[1]}`}, want: map[string]any{"o": map[string]any{"k": []any{float64(1)}}}},
		{name: "array", params: map[string]any{"a": `["x"]`}, want: map[string]any{"a": []any{"x"}}},
		{name: "type list without string", params: map[string]any{"nOrNull": "2"}, want: map[string]any{"nOrNull": float64(2)}},
		{name: "null string for a nullable type", params: map[string]any{"nOrNull": "null"}, want: map[string]any{"nOrNull": nil}},

		{name: "fraction for integer is kept", params: map[string]any{"i": "2.5"}, want: map[string]any{"i": "2.5"}},
		{name: "wrong JSON type is kept", params: map[string]any{"b": "1"}, want: map[string]any{"b": "1"}},
		{name: "null string is kept", params: map[string]any{"b": "null"}, want: map[string]any{"b": "null"}},
		{name: "invalid JSON is kept", params: map[string]any{"o": "{"}, want: map[string]any{"o": "{"}},
		{name: "string parameter is kept", params: map[string]any{"s": "3"}, want: map[string]any{"s": "3"}},
		{name: "type list with string is kept", params: map[string]any{"sOrN": "3"}, want: map[string]any{"sOrN": "3"}},
		{name: "untyped parameter is kept", params: map[string]any{"untyped": "true"}, want: map[string]any{"untyped": "true"}},
		{name: "undeclared parameter is kept", params: map[string]any{"other": "1"}, want: map[string]any{"other": "1"}},
		{name: "non-string value is kept", params: map[string]any{"i": float64(4)}, want: map[string]any{"i": float64(4)}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			original := maps.Clone(tc.params)
			assert.Equal(t, tc.want, DecodeStringParameters(schema, tc.params))
			assert.Equal(t, original, tc.params, "params must not be modified")
		})
	}
}

func TestNumbersAsFloat64(t *testing.T) {
	t.Parallel()

	params := map[string]any{
		"int":    500,
		"int32":  int32(3),
		"uint64": uint64(1) << 63,
		"f32":    float32(1.5),
		"f64":    2.5,
		"num":    json.Number("7"),
		"str":    "5",
		"bool":   true,
		"null":   nil,
		"obj":    map[string]any{"n": 1},
	}
	original := maps.Clone(params)

	got := NumbersAsFloat64(params)

	assert.Equal(t, map[string]any{
		"int":    float64(500),
		"int32":  float64(3),
		"uint64": float64(uint64(1) << 63),
		"f32":    1.5,
		"f64":    2.5,
		"num":    float64(7),
		"str":    "5",
		"bool":   true,
		"null":   nil,
		"obj":    map[string]any{"n": 1},
	}, got)
	assert.Equal(t, original, params, "params must not be modified")
	assert.Nil(t, NumbersAsFloat64(nil))
}

func TestCheckParameterTypes(t *testing.T) {
	t.Parallel()

	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"s":        map[string]any{"type": "string"},
			"b":        map[string]any{"type": "boolean"},
			"i":        map[string]any{"type": "integer"},
			"n":        map[string]any{"type": "number"},
			"o":        map[string]any{"type": "object"},
			"a":        map[string]any{"type": "array"},
			"z":        map[string]any{"type": "null"},
			"multi":    map[string]any{"type": []any{"string", "null"}},
			"untyped":  map[string]any{"description": "any value"},
			"unknown":  map[string]any{"type": "custom"},
			"badshape": map[string]any{"type": 5},
		},
	}

	tests := []struct {
		name    string
		params  map[string]any
		wantErr bool
	}{
		{name: "nil params", params: nil},
		{name: "string", params: map[string]any{"s": "x"}},
		{name: "boolean", params: map[string]any{"b": false}},
		{name: "integer as float64", params: map[string]any{"i": float64(3)}},
		{name: "integer with zero fraction", params: map[string]any{"i": 3.0}},
		{name: "integer as Go int", params: map[string]any{"i": 3}},
		{name: "integer as json.Number", params: map[string]any{"i": json.Number("3")}},
		{name: "number", params: map[string]any{"n": 2.5}},
		{name: "number as Go int", params: map[string]any{"n": int64(2)}},
		{name: "number as json.Number", params: map[string]any{"n": json.Number("1e2")}},
		{name: "object", params: map[string]any{"o": map[string]any{"k": 1}}},
		{name: "array", params: map[string]any{"a": []any{1, "x"}}},
		{name: "null", params: map[string]any{"z": nil}},
		{name: "null for string is not checked", params: map[string]any{"s": nil}},
		{name: "null for object is not checked", params: map[string]any{"o": nil}},
		{name: "type list matches string", params: map[string]any{"multi": "x"}},
		{name: "type list matches null", params: map[string]any{"multi": nil}},
		{name: "untyped parameter takes anything", params: map[string]any{"untyped": "x"}},
		{name: "unknown type name is not checked", params: map[string]any{"unknown": 1}},
		{name: "malformed type keyword is not checked", params: map[string]any{"badshape": 1}},
		{name: "undeclared parameter is not checked", params: map[string]any{"other": 1}},

		{name: "string for boolean", params: map[string]any{"b": "true"}, wantErr: true},
		{name: "string for integer", params: map[string]any{"i": "100"}, wantErr: true},
		{name: "string for number", params: map[string]any{"n": "1.5"}, wantErr: true},
		{name: "fraction for integer", params: map[string]any{"i": 1.5}, wantErr: true},
		{name: "fractional json.Number for integer", params: map[string]any{"i": json.Number("1.5")}, wantErr: true},
		{name: "number for string", params: map[string]any{"s": float64(1)}, wantErr: true},
		{name: "boolean for integer", params: map[string]any{"i": true}, wantErr: true},
		{name: "array for string", params: map[string]any{"s": []any{"x"}}, wantErr: true},
		{name: "object for array", params: map[string]any{"a": map[string]any{}}, wantErr: true},
		{name: "array for object", params: map[string]any{"o": []any{}}, wantErr: true},
		{name: "number for type list", params: map[string]any{"multi": float64(1)}, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := CheckParameterTypes(schema, tc.params)
			if !tc.wantErr {
				assert.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, vmcp.ErrInvalidInput)
		})
	}

	t.Run("error names the parameter and type, not the value", func(t *testing.T) {
		t.Parallel()
		err := CheckParameterTypes(schema, map[string]any{"i": "secret-value"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), `"i"`)
		assert.Contains(t, err.Error(), "integer")
		assert.NotContains(t, err.Error(), "secret-value")
	})

	t.Run("nil schema checks nothing", func(t *testing.T) {
		t.Parallel()
		assert.NoError(t, CheckParameterTypes(nil, map[string]any{"i": "x"}))
	})
}
