// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package vmcp

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateElicitationSchema(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		schema  string // JSON; empty means a nil schema
		wantErr string // empty means the schema is accepted
		wantIs  error  // a further sentinel the error must wrap
	}{
		{
			name: "nil schema",
		},
		{
			name:   "empty object schema",
			schema: `{"type":"object"}`,
		},
		{
			name: "flat primitives with required",
			schema: `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object",` +
				`"title":"Deploy","description":"Confirm the deployment","additionalProperties":false,` +
				`"properties":{` +
				`"name":{"type":"string","title":"Name","minLength":1,"maxLength":50,"default":"app"},` +
				`"email":{"type":"string","format":"email"},` +
				`"replicas":{"type":"integer","minimum":1,"maximum":10,"default":3},` +
				`"ratio":{"type":"number","minimum":0,"maximum":1},` +
				`"confirmed":{"type":"boolean","default":false}},` +
				`"required":["name","confirmed"]}`,
		},
		{
			// pydantic emits these for Field(pattern=..., gt=..., lt=...,
			// multiple_of=..., examples=..., deprecated=...); the spec's own
			// string example uses pattern.
			name: "scalar constraints and annotations",
			schema: `{"type":"object","$comment":"generated","properties":{` +
				`"code":{"type":"string","pattern":"^[A-Z]{3}$","examples":["ABC"],"$comment":"iso"},` +
				`"port":{"type":"integer","exclusiveMinimum":0,"exclusiveMaximum":65536,"multipleOf":1},` +
				`"legacy":{"type":"boolean","deprecated":true}}}`,
		},
		{
			name: "single select enums",
			schema: `{"type":"object","properties":{` +
				`"env":{"type":"string","enum":["dev","prod"],"enumNames":["Development","Production"]},` +
				`"size":{"type":"string","oneOf":[{"const":"s","title":"Small"},{"const":"l","title":"Large"}]}}}`,
		},
		{
			name: "multi select enums",
			schema: `{"type":"object","properties":{` +
				`"tags":{"type":"array","minItems":1,"maxItems":2,"items":{"type":"string","enum":["a","b"]}},` +
				`"regions":{"type":"array","items":{"anyOf":[{"const":"eu","title":"Europe"}]}}}}`,
		},
		{
			name:    "self ref in allOf",
			schema:  `{"type":"object","allOf":[{"$ref":"#"}]}`,
			wantErr: `keyword "allOf" is not allowed in the root`,
		},
		{
			name:    "root that is only a self ref",
			schema:  `{"$ref":"#"}`,
			wantErr: `keyword "$ref" is not allowed in the root`,
		},
		{
			name:    "self ref in a property",
			schema:  `{"type":"object","properties":{"child":{"$ref":"#"}}}`,
			wantErr: `property "child": keyword "$ref" is not allowed in a property`,
		},
		{
			name: "$defs loop",
			schema: `{"type":"object","properties":{"a":{"$ref":"#/$defs/a"}},` +
				`"$defs":{"a":{"$ref":"#/$defs/b"},"b":{"$ref":"#/$defs/a"}}}`,
			wantErr: `keyword "$defs" is not allowed in the root`,
		},
		{
			name:    "anyOf in a property",
			schema:  `{"type":"object","properties":{"a":{"type":"string","anyOf":[{"$ref":"#"}]}}}`,
			wantErr: `property "a": keyword "anyOf" is not allowed in a property`,
		},
		{
			name:    "oneOf option that is a schema",
			schema:  `{"type":"object","properties":{"a":{"type":"string","oneOf":[{"$ref":"#"}]}}}`,
			wantErr: `property "a": oneOf: keyword "$ref" is not allowed in an enum option`,
		},
		{
			name:    "oneOf on a non-string",
			schema:  `{"type":"object","properties":{"a":{"type":"number","oneOf":[{"const":"x","title":"X"}]}}}`,
			wantErr: `property "a": oneOf is only allowed on a string enum`,
		},
		{
			name:    "ref in array items",
			schema:  `{"type":"object","properties":{"a":{"type":"array","items":{"$ref":"#"}}}}`,
			wantErr: `property "a": keyword "$ref" is not allowed in items`,
		},
		{
			name:    "array without items",
			schema:  `{"type":"object","properties":{"a":{"type":"array"}}}`,
			wantErr: `property "a": an array must have an items object`,
		},
		{
			name:    "array of objects",
			schema:  `{"type":"object","properties":{"a":{"type":"array","items":{"type":"object"}}}}`,
			wantErr: `property "a": items type must be "string"`,
		},
		{
			name:    "nested object",
			schema:  `{"type":"object","properties":{"a":{"type":"object","properties":{"b":{"type":"string"}}}}}`,
			wantErr: `property "a": keyword "properties" is not allowed in a property`,
		},
		{
			name:    "property without a type",
			schema:  `{"type":"object","properties":{"a":{"description":"untyped"}}}`,
			wantErr: `property "a": type must be one of`,
		},
		{
			name:    "not in a property",
			schema:  `{"type":"object","properties":{"a":{"type":"string","not":{"$ref":"#"}}}}`,
			wantErr: `property "a": keyword "not" is not allowed in a property`,
		},
		{
			name:    "dynamic ref in a property",
			schema:  `{"type":"object","properties":{"a":{"type":"string","$dynamicRef":"#meta"}}}`,
			wantErr: `property "a": keyword "$dynamicRef" is not allowed in a property`,
		},
		{
			name:    "additionalProperties schema",
			schema:  `{"type":"object","additionalProperties":{"$ref":"#"}}`,
			wantErr: "additionalProperties must be a boolean",
		},
		{
			name:    "non-object root type",
			schema:  `{"type":"string"}`,
			wantErr: `root type must be "object"`,
		},
		{
			name:    "schema that is not an object",
			schema:  `["type","object"]`,
			wantErr: "schema must be a JSON object",
		},
		{
			name:    "required that is not a string list",
			schema:  `{"type":"object","required":[{"$ref":"#"}]}`,
			wantErr: "required must be an array of strings",
		},
		{
			name: "oversize",
			schema: `{"type":"object","properties":{"a":{"type":"string","description":"` +
				strings.Repeat("x", maxElicitationSchemaSize) + `"}}}`,
			wantErr: "bytes (max 102400)",
			wantIs:  ErrElicitationSchemaTooLarge,
		},
		{
			name: "patterns at the total cap",
			schema: `{"type":"object","properties":{` +
				`"a":{"type":"string","pattern":"` + strings.Repeat("a", maxElicitationPatternBytes-1) + `"},` +
				`"b":{"type":"string","pattern":"b"}}}`,
		},
		{
			// Each pattern compiles to a large program when an answer is
			// checked, so their combined length is capped.
			name:    "patterns over the total cap",
			schema:  `{"type":"object","properties":{` + patternProperties(80, `(?:\\pL?){999}`) + `}}`,
			wantErr: "patterns total 1040 bytes (max 1024)",
		},
		{
			name:    "pattern that is not a string",
			schema:  `{"type":"object","properties":{"a":{"type":"string","pattern":["^a$"]}}}`,
			wantErr: `property "a": pattern must be a string`,
		},
		{
			name:    "long keyword is truncated in the error",
			schema:  `{"type":"object","` + strings.Repeat("k", 1000) + `":true}`,
			wantErr: `keyword "` + strings.Repeat("k", 64) + `..." is not allowed`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Decode the way a backend request or a parsed config arrives:
			// generic maps and slices.
			var schema any
			if tt.schema != "" {
				require.NoError(t, json.Unmarshal([]byte(tt.schema), &schema))
			}

			err := ValidateElicitationSchema(schema)

			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrInvalidElicitationSchema)
			if tt.wantIs != nil {
				require.ErrorIs(t, err, tt.wantIs)
			}
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

// patternProperties returns n comma-separated JSON string properties, p0 to
// p<n-1>, that each carry pattern, which must already be JSON-escaped.
func patternProperties(n int, pattern string) string {
	props := make([]string, n)
	for i := range props {
		props[i] = fmt.Sprintf(`"p%d":{"type":"string","pattern":"%s"}`, i, pattern)
	}
	return strings.Join(props, ",")
}
