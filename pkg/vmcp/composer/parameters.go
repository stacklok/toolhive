// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package composer

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"reflect"
	"slices"
	"strings"

	"github.com/stacklok/toolhive/pkg/vmcp"
)

// ApplyParameterDefaults returns a copy of params in which every parameter that
// inputSchema declares under "properties" with a "default", and that params
// omits or sets to null, is set to that default. A null argument counts as
// omitted, as MCP clients send null for an argument they leave unset.
//
// Each default is deep-copied (copyValue), so no two calls share a default's
// maps or slices and nothing downstream can change the schema through them.
// The copy keeps the default's Go types: an integer stays an integer, so a
// template renders 1000000 rather than 1e+06.
//
// params is not modified. The result is never nil.
//
// JSON Schema format:
//
//	{
//	  "type": "object",
//	  "properties": {
//	    "param_name": {"type": "string", "default": "default_value"}
//	  }
//	}
func ApplyParameterDefaults(inputSchema map[string]any, params map[string]any) map[string]any {
	result := make(map[string]any, len(params))
	maps.Copy(result, params)

	properties, _ := inputSchema["properties"].(map[string]any)
	for name, propSchema := range properties {
		if result[name] != nil {
			continue
		}
		propMap, ok := propSchema.(map[string]any)
		if !ok {
			continue
		}
		defaultValue, hasDefault := propMap["default"]
		if !hasDefault {
			continue
		}
		result[name] = copyValue(defaultValue)
		slog.Debug("applied default value for parameter", "parameter", name)
	}
	return result
}

// DecodeStringParameters returns a copy of params in which a string value is
// replaced by its JSON decoding when inputSchema declares a "type" for that
// parameter that does not include "string", and the decoded value has one of
// the declared types. "3" becomes 3 for an integer, "true" becomes true for a
// boolean, and "{\"a\":1}" becomes an object for an object. Every other value,
// and a string that does not decode to a declared type, is kept as it is, for
// CheckParameterTypes to refuse.
//
// Language-model clients often send numbers, booleans, objects and arrays as
// JSON strings. Decoding them before authorization means a policy decides on
// the value the workflow runs with, and the call keeps working.
//
// params is not modified.
func DecodeStringParameters(inputSchema map[string]any, params map[string]any) map[string]any {
	result := maps.Clone(params)
	properties, _ := inputSchema["properties"].(map[string]any)
	for name, value := range params {
		str, isString := value.(string)
		propMap, declared := properties[name].(map[string]any)
		if !isString || !declared {
			continue
		}
		types, ok := declaredTypes(propMap["type"])
		if !ok || slices.Contains(types, "string") {
			continue
		}
		var decoded any
		if err := json.Unmarshal([]byte(str), &decoded); err != nil {
			continue
		}
		if slices.ContainsFunc(types, func(t string) bool { return hasJSONType(decoded, t) }) {
			result[name] = decoded
		}
	}
	return result
}

// NumbersAsFloat64 returns a copy of params in which every top-level number
// (a Go integer or float, or a json.Number) is a float64, the type
// encoding/json decodes a JSON number to. Other values, and non-finite
// floats, are kept as they are. params is not modified.
//
// A default loaded from YAML is a Go int, or a uint64 above math.MaxInt64; the
// float64 gives an authorizer the same value it gets when a client sends the
// number.
func NumbersAsFloat64(params map[string]any) map[string]any {
	result := maps.Clone(params)
	for name, value := range params {
		if f, ok := numberValue(value); ok {
			result[name] = f
		}
	}
	return result
}

// CheckParameterTypes returns an error wrapping vmcp.ErrInvalidInput when a
// value in params does not have the JSON type that inputSchema declares for that
// parameter under "properties". A parameter without a declared "type", or not
// declared at all, is not checked; neither are the members of an object or the
// elements of an array.
//
// "type" may be one JSON Schema type name or an array of them. As in JSON
// Schema, "integer" accepts a number with no fractional part (1 and 1.0), and
// "number" accepts every number. A string is not read as a number or a
// boolean here: DecodeStringParameters does that first. A null value is not
// checked, since it counts as an omitted argument (ApplyParameterDefaults).
//
// The error names the parameter and the declared type, never the value.
func CheckParameterTypes(inputSchema map[string]any, params map[string]any) error {
	properties, _ := inputSchema["properties"].(map[string]any)
	for _, name := range slices.Sorted(maps.Keys(params)) {
		propMap, ok := properties[name].(map[string]any)
		if !ok {
			continue
		}
		types, ok := declaredTypes(propMap["type"])
		if !ok || params[name] == nil {
			continue
		}
		if !slices.ContainsFunc(types, func(t string) bool { return hasJSONType(params[name], t) }) {
			return fmt.Errorf("%w: parameter %q must be of type %s",
				vmcp.ErrInvalidInput, name, strings.Join(types, " or "))
		}
	}
	return nil
}

// declaredTypes reads a JSON Schema "type" keyword: a string or an array of
// strings. It reports false when the keyword is absent or has another shape, so
// the parameter is not checked.
func declaredTypes(raw any) ([]string, bool) {
	switch t := raw.(type) {
	case string:
		return []string{t}, true
	case []string:
		return t, len(t) > 0
	case []any:
		types := make([]string, 0, len(t))
		for _, v := range t {
			s, ok := v.(string)
			if !ok {
				return nil, false
			}
			types = append(types, s)
		}
		return types, len(types) > 0
	default:
		return nil, false
	}
}

// hasJSONType reports whether value, a decoded JSON value, has the JSON Schema
// type typ. An unknown type name matches every value, so a schema this function
// does not understand never refuses a call.
func hasJSONType(value any, typ string) bool {
	switch typ {
	case "string":
		_, ok := value.(string)
		return ok
	case "boolean":
		_, ok := value.(bool)
		return ok
	case "null":
		return value == nil
	case "number":
		_, ok := numberValue(value)
		return ok
	case "integer":
		f, ok := numberValue(value)
		return ok && f == math.Trunc(f)
	case "object":
		if value == nil {
			return false
		}
		v := reflect.ValueOf(value)
		return v.Kind() == reflect.Map && v.Type().Key().Kind() == reflect.String
	case "array":
		if value == nil {
			return false
		}
		k := reflect.ValueOf(value).Kind()
		return k == reflect.Slice || k == reflect.Array
	default:
		return true
	}
}

// numberValue returns value as a float64 when it is a JSON number: a float64
// (encoding/json's decoding), a json.Number, or a Go integer or float passed by
// an in-process caller. It reports false for every other type and for a
// non-finite float, which JSON cannot carry.
func numberValue(value any) (float64, bool) {
	var f float64
	switch v := value.(type) {
	case float64:
		f = v
	case float32:
		f = float64(v)
	case json.Number:
		parsed, err := v.Float64()
		if err != nil {
			return 0, false
		}
		f = parsed
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return reflect.ValueOf(v).Convert(reflect.TypeFor[float64]()).Float(), true
	default:
		return 0, false
	}
	if math.IsInf(f, 0) || math.IsNaN(f) {
		return 0, false
	}
	return f, true
}

// copyValue returns a copy of value, a JSON-shaped value from configuration,
// that shares no map[string]any or []any with it. Other values are returned as
// they are: scalars need no copy, and a schema loaded from configuration holds
// no other reference types.
func copyValue(value any) any {
	switch v := value.(type) {
	case map[string]any:
		copied := make(map[string]any, len(v))
		for k, elem := range v {
			copied[k] = copyValue(elem)
		}
		return copied
	case []any:
		copied := make([]any, len(v))
		for i, elem := range v {
			copied[i] = copyValue(elem)
		}
		return copied
	default:
		return value
	}
}
