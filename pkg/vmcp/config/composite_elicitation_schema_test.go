// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"testing"

	"github.com/stretchr/testify/require"

	thvjson "github.com/stacklok/toolhive/pkg/json"
	"github.com/stacklok/toolhive/pkg/vmcp"
)

// TestValidateCompositeToolConfigElicitationSchemaSubset checks that an
// elicitation step's schema must stay within the MCP elicitation subset when the
// configuration is loaded, that a rejection names the step's schema field, and
// that other step types are not held to the subset. vmcp.ValidateElicitationSchema's
// own tests cover the subset in full.
func TestValidateCompositeToolConfigElicitationSchemaSubset(t *testing.T) {
	t.Parallel()

	nestedObject := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"target": map[string]any{
				"type":       "object",
				"properties": map[string]any{"host": map[string]any{"type": "string"}},
			},
		},
	}
	elicitationStep := func(schema map[string]any) WorkflowStepConfig {
		return WorkflowStepConfig{
			ID:      "ask",
			Type:    WorkflowStepTypeElicitation,
			Message: "Confirm?",
			Schema:  thvjson.NewMap(schema),
		}
	}

	tests := []struct {
		name    string
		step    WorkflowStepConfig
		wantErr string // empty means the tool is accepted
	}{
		{
			name: "flat primitives",
			step: elicitationStep(map[string]any{
				"type": "object",
				"properties": map[string]any{
					"confirmed": map[string]any{"type": "boolean"},
					"env":       map[string]any{"type": "string", "enum": []any{"dev", "prod"}},
				},
				"required": []any{"confirmed"},
			}),
		},
		{
			// What pydantic emits for Field(pattern=...), Field(gt=..., lt=...)
			// and a model docstring.
			name: "pydantic constraints",
			step: elicitationStep(map[string]any{
				"type":        "object",
				"title":       "Deploy",
				"description": "Deployment details",
				"properties": map[string]any{
					"name": map[string]any{
						"type": "string", "title": "Name", "pattern": "^[a-z]+$",
					},
					"replicas": map[string]any{
						"type": "integer", "title": "Replicas", "exclusiveMinimum": 0, "exclusiveMaximum": 10,
					},
				},
				"required": []any{"name", "replicas"},
			}),
		},
		{
			name: "nested object",
			step: elicitationStep(nestedObject),
			wantErr: `spec.steps[0].schema: ` + vmcp.ErrInvalidElicitationSchema.Error() +
				`: property "target": keyword "properties" is not allowed in a property`,
		},
		{
			// Validated against a document, this schema recurses without bound,
			// so the subset check must refuse it before the JSON Schema library
			// sees it.
			name: "cyclic ref",
			step: elicitationStep(map[string]any{
				"type":  "object",
				"allOf": []any{map[string]any{"$ref": "#"}},
			}),
			wantErr: `spec.steps[0].schema: ` + vmcp.ErrInvalidElicitationSchema.Error() +
				`: keyword "allOf" is not allowed in the root`,
		},
		{
			name: "remote ref",
			step: elicitationStep(map[string]any{
				"type":       "object",
				"properties": map[string]any{"a": map[string]any{"$ref": "http://169.254.169.254/latest/meta-data/"}},
			}),
			wantErr: `spec.steps[0].schema: ` + vmcp.ErrInvalidElicitationSchema.Error() +
				`: property "a": keyword "$ref" is not allowed in a property`,
		},
		{
			// A tool step ignores the schema field at runtime, so a stray
			// schema outside the subset must not fail the configuration.
			name: "tool step with a stray schema",
			step: WorkflowStepConfig{
				ID:     "call",
				Type:   WorkflowStepTypeToolCall,
				Tool:   "backend.echo",
				Schema: thvjson.NewMap(nestedObject),
			},
		},
		{
			name: "forEach step with a stray schema",
			step: WorkflowStepConfig{
				ID:         "each",
				Type:       WorkflowStepTypeForEach,
				Collection: "{{json .params.items}}",
				InnerStep:  &ForEachInnerStepConfig{Type: WorkflowStepTypeToolCall, Tool: "backend.echo"},
				Schema:     thvjson.NewMap(nestedObject),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := ValidateCompositeToolConfig("spec", &CompositeToolConfig{
				Name:        "test-tool",
				Description: "A test tool",
				Steps:       []WorkflowStepConfig{tt.step},
			})

			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
			require.NotContains(t, err.Error(), "169.254.169.254")
		})
	}
}
