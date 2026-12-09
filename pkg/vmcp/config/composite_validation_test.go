// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	thvjson "github.com/stacklok/toolhive/pkg/json"
)

// ptrTo returns a pointer to v. Used in tests for optional pointer fields.
func ptrTo[T any](v T) *T { return &v }

func TestValidateDefaultResultsForSteps(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		steps       []WorkflowStepConfig
		output      *OutputConfig
		expectError bool
		errorMsg    string
	}{
		{
			name: "no skippable steps - no validation needed",
			steps: []WorkflowStepConfig{
				{ID: "step1"},
				{ID: "step2", Arguments: thvjson.NewMap(map[string]any{"input": "{{.steps.step1.output.data}}"})},
			},
			expectError: false,
		},
		{
			name: "conditional step with defaultResults - valid",
			steps: []WorkflowStepConfig{
				{
					ID:             "step1",
					Condition:      "{{.params.runStep1}}",
					DefaultResults: thvjson.NewMap(map[string]any{"result": nil}),
				},
				{ID: "step2", Arguments: thvjson.NewMap(map[string]any{"input": "{{.steps.step1.output.result}}"})},
			},
			expectError: false,
		},
		{
			name: "conditional step without defaultResults - referenced downstream - invalid",
			steps: []WorkflowStepConfig{
				{
					ID:        "step1",
					Condition: "{{.params.runStep1}}",
				},
				{ID: "step2", Arguments: thvjson.NewMap(map[string]any{"input": "{{.steps.step1.output.data}}"})},
			},
			expectError: true,
			errorMsg:    "defaultResults[data] is required",
		},
		{
			name: "conditional step without defaultResults - not referenced - valid",
			steps: []WorkflowStepConfig{
				{
					ID:        "step1",
					Condition: "{{.params.runStep1}}",
				},
				{ID: "step2"},
			},
			expectError: false,
		},
		{
			name: "status reference does not require defaultResults",
			steps: []WorkflowStepConfig{
				{
					ID:        "step1",
					Condition: "{{.params.runStep1}}",
				},
				{ID: "step2", Condition: `{{eq .steps.step1.status "completed"}}`},
			},
			expectError: false,
		},
		{
			name: "continue-on-error step with defaultResults - valid",
			steps: []WorkflowStepConfig{
				{
					ID:             "step1",
					OnError:        &StepErrorHandling{Action: ErrorActionContinue},
					DefaultResults: thvjson.NewMap(map[string]any{"result": nil}),
				},
				{ID: "step2", Arguments: thvjson.NewMap(map[string]any{"input": "{{.steps.step1.output.result}}"})},
			},
			expectError: false,
		},
		{
			name: "continue-on-error step without defaultResults - referenced - invalid",
			steps: []WorkflowStepConfig{
				{
					ID:      "step1",
					OnError: &StepErrorHandling{Action: ErrorActionContinue},
				},
				{ID: "step2", Arguments: thvjson.NewMap(map[string]any{"input": "{{.steps.step1.output.data}}"})},
			},
			expectError: true,
			errorMsg:    "defaultResults[data] is required",
		},
		{
			name: "retry step without defaultResults - referenced - valid (retry is not skippable)",
			steps: []WorkflowStepConfig{
				{
					ID:      "step1",
					OnError: &StepErrorHandling{Action: ErrorActionRetry, RetryCount: 3},
				},
				{ID: "step2", Arguments: thvjson.NewMap(map[string]any{"input": "{{.steps.step1.output.data}}"})},
			},
			expectError: false,
		},
		{
			name: "conditional step referenced in output - valid with defaults",
			steps: []WorkflowStepConfig{
				{
					ID:             "step1",
					Condition:      "{{.params.runStep1}}",
					DefaultResults: thvjson.NewMap(map[string]any{"data": nil}),
				},
			},
			output: &OutputConfig{
				Properties: map[string]OutputProperty{
					"result": {Value: "{{.steps.step1.output.data}}"},
				},
			},
			expectError: false,
		},
		{
			name: "conditional step referenced in output - invalid without defaults",
			steps: []WorkflowStepConfig{
				{
					ID:        "step1",
					Condition: "{{.params.runStep1}}",
				},
			},
			output: &OutputConfig{
				Properties: map[string]OutputProperty{
					"result": {Value: "{{.steps.step1.output.data}}"},
				},
			},
			expectError: true,
			errorMsg:    "defaultResults[data] is required",
		},
		{
			name: "reference in condition - valid with defaults",
			steps: []WorkflowStepConfig{
				{
					ID:             "step1",
					Condition:      "{{.params.runStep1}}",
					DefaultResults: thvjson.NewMap(map[string]any{"success": nil}),
				},
				{
					ID:        "step2",
					Condition: "{{.steps.step1.output.success}}",
				},
			},
			expectError: false,
		},
		{
			name: "reference in message (elicitation) - valid with defaults",
			steps: []WorkflowStepConfig{
				{
					ID:             "step1",
					Condition:      "{{.params.runStep1}}",
					DefaultResults: thvjson.NewMap(map[string]any{"summary": nil}),
				},
				{
					ID:      "step2",
					Type:    WorkflowStepTypeElicitation,
					Message: "Result: {{.steps.step1.output.summary}}",
				},
			},
			expectError: false,
		},
		{
			name: "multiple skippable steps - all need defaults if referenced",
			steps: []WorkflowStepConfig{
				{
					ID:        "step1",
					Condition: "{{.params.a}}",
				},
				{
					ID:        "step2",
					Condition: "{{.params.b}}",
				},
				{
					ID:        "step3",
					Arguments: thvjson.NewMap(map[string]any{"a": "{{.steps.step1.output.data}}", "b": "{{.steps.step2.output.data}}"}),
				},
			},
			expectError: true,
			errorMsg:    "defaultResults[data] is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := ValidateDefaultResultsForSteps("spec.steps", tt.steps, tt.output)

			if tt.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestStepMayBeSkipped(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		step     WorkflowStepConfig
		expected bool
	}{
		{
			name:     "step without condition or error handling",
			step:     WorkflowStepConfig{ID: "step1"},
			expected: false,
		},
		{
			name:     "step with condition",
			step:     WorkflowStepConfig{ID: "step1", Condition: "{{.params.run}}"},
			expected: true,
		},
		{
			name:     "step with continue-on-error",
			step:     WorkflowStepConfig{ID: "step1", OnError: &StepErrorHandling{Action: ErrorActionContinue}},
			expected: true,
		},
		{
			name:     "step with abort error handling",
			step:     WorkflowStepConfig{ID: "step1", OnError: &StepErrorHandling{Action: ErrorActionAbort}},
			expected: false,
		},
		{
			name:     "step with retry error handling",
			step:     WorkflowStepConfig{ID: "step1", OnError: &StepErrorHandling{Action: ErrorActionRetry, RetryCount: 3}},
			expected: false,
		},
		{
			name:     "step with both condition and continue-on-error",
			step:     WorkflowStepConfig{ID: "step1", Condition: "{{.params.run}}", OnError: &StepErrorHandling{Action: ErrorActionContinue}},
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			result := stepMayBeSkipped(tt.step)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestExtractStepFieldRefsFromTemplate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		template string
		expected []stepFieldRef
	}{
		{
			name:     "output field reference",
			template: "{{.steps.step1.output.data}}",
			expected: []stepFieldRef{{stepID: "step1", field: "data"}},
		},
		{
			name:     "multiple output field references",
			template: "{{.steps.step1.output.a}} and {{.steps.step2.output.b}}",
			expected: []stepFieldRef{{stepID: "step1", field: "a"}, {stepID: "step2", field: "b"}},
		},
		{
			name:     "duplicate output field references",
			template: "{{.steps.step1.output.a}} and {{.steps.step1.output.a}}",
			expected: []stepFieldRef{{stepID: "step1", field: "a"}},
		},
		{
			name:     "same step different output fields",
			template: "{{.steps.step1.output.a}} and {{.steps.step1.output.b}}",
			expected: []stepFieldRef{{stepID: "step1", field: "a"}, {stepID: "step1", field: "b"}},
		},
		{
			name:     "no step references",
			template: "{{.params.value}}",
			expected: []stepFieldRef{},
		},
		{
			name:     "status reference ignored",
			template: `{{eq .steps.step1.status "completed"}}`,
			expected: []stepFieldRef{},
		},
		{
			name:     "error reference ignored",
			template: "{{.steps.step1.error}}",
			expected: []stepFieldRef{},
		},
		{
			name:     "bare output reference ignored (no field)",
			template: "{{.steps.step1.output}}",
			expected: []stepFieldRef{},
		},
		{
			name:     "nested output field extracts first level only",
			template: "{{.steps.step1.output.data.nested.field}}",
			expected: []stepFieldRef{{stepID: "step1", field: "data"}},
		},
		{
			name:     "function with output field reference",
			template: `{{eq .steps.step1.output.count 5}}`,
			expected: []stepFieldRef{{stepID: "step1", field: "count"}},
		},
		{
			name:     "plain text",
			template: "just some text",
			expected: []stepFieldRef{},
		},
		{
			name:     "mixed output and status references",
			template: `{{if eq .steps.step1.status "completed"}}{{.steps.step1.output.result}}{{end}}`,
			expected: []stepFieldRef{{stepID: "step1", field: "result"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			result, err := extractStepFieldRefsFromTemplate(tt.template)
			require.NoError(t, err)
			assert.ElementsMatch(t, tt.expected, result)
		})
	}
}

func TestValidateCompositeToolConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		tool        *CompositeToolConfig
		expectError bool
		errorMsg    string
	}{
		{
			name: "valid tool",
			tool: &CompositeToolConfig{
				Name:        "test-tool",
				Description: "A test tool",
				Steps: []WorkflowStepConfig{
					{ID: "step1", Type: "tool", Tool: "backend.echo"},
				},
			},
			expectError: false,
		},
		{
			name: "missing name",
			tool: &CompositeToolConfig{
				Description: "A test tool",
				Steps: []WorkflowStepConfig{
					{ID: "step1", Type: "tool", Tool: "backend.echo"},
				},
			},
			expectError: true,
			errorMsg:    "name is required",
		},
		{
			name: "annotations accepted without structural error",
			tool: &CompositeToolConfig{
				Name:        "test-tool",
				Description: "A test tool",
				Steps: []WorkflowStepConfig{
					{ID: "step1", Type: "tool", Tool: "backend.echo"},
				},
				Annotations: &ToolAnnotationsOverride{
					Title:           ptrTo("Test Tool"),
					ReadOnlyHint:    ptrTo(true),
					DestructiveHint: ptrTo(false),
					IdempotentHint:  ptrTo(true),
					OpenWorldHint:   ptrTo(false),
				},
			},
			expectError: false,
		},
		{
			name: "missing description",
			tool: &CompositeToolConfig{
				Name: "test-tool",
				Steps: []WorkflowStepConfig{
					{ID: "step1", Type: "tool", Tool: "backend.echo"},
				},
			},
			expectError: true,
			errorMsg:    "description is required",
		},
		{
			name: "no steps",
			tool: &CompositeToolConfig{
				Name:        "test-tool",
				Description: "A test tool",
				Steps:       []WorkflowStepConfig{},
			},
			expectError: true,
			errorMsg:    "steps must have at least one step",
		},
		{
			name: "invalid tool reference with special characters",
			tool: &CompositeToolConfig{
				Name:        "test-tool",
				Description: "A test tool",
				Steps: []WorkflowStepConfig{
					{ID: "step1", Type: "tool", Tool: "invalid@tool!"},
				},
			},
			expectError: true,
			errorMsg:    "must be a valid tool name",
		},
		{
			name: "duplicate step IDs",
			tool: &CompositeToolConfig{
				Name:        "test-tool",
				Description: "A test tool",
				Steps: []WorkflowStepConfig{
					{ID: "step1", Type: "tool", Tool: "backend.echo"},
					{ID: "step1", Type: "tool", Tool: "backend.other"},
				},
			},
			expectError: true,
			errorMsg:    "duplicated",
		},
		{
			name: "dependency on unknown step",
			tool: &CompositeToolConfig{
				Name:        "test-tool",
				Description: "A test tool",
				Steps: []WorkflowStepConfig{
					{ID: "step1", Type: "tool", Tool: "backend.echo", DependsOn: []string{"unknown"}},
				},
			},
			expectError: true,
			errorMsg:    "references unknown step",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := ValidateCompositeToolConfig("spec", tt.tool)

			if tt.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestValidateWorkflowStepTypes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		step        WorkflowStepConfig
		expectError bool
		errorMsg    string
	}{
		{
			name:        "valid tool step",
			step:        WorkflowStepConfig{ID: "step1", Type: "tool", Tool: "backend.echo"},
			expectError: false,
		},
		{
			name:        "valid elicitation step",
			step:        WorkflowStepConfig{ID: "step1", Type: "elicitation", Message: "Please confirm"},
			expectError: false,
		},
		{
			name:        "tool step missing tool field",
			step:        WorkflowStepConfig{ID: "step1", Type: "tool"},
			expectError: true,
			errorMsg:    "tool is required",
		},
		{
			name:        "elicitation step missing message",
			step:        WorkflowStepConfig{ID: "step1", Type: "elicitation"},
			expectError: true,
			errorMsg:    "message is required",
		},
		{
			name:        "invalid step type",
			step:        WorkflowStepConfig{ID: "step1", Type: "invalid"},
			expectError: true,
			errorMsg:    "must be one of: tool, elicitation",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := ValidateStepType("spec.steps", 0, &tt.step)

			if tt.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestValidateStepErrorHandling(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		onError     *StepErrorHandling
		expectError bool
		errorMsg    string
	}{
		{
			name:        "valid abort action",
			onError:     &StepErrorHandling{Action: "abort"},
			expectError: false,
		},
		{
			name:        "valid continue action",
			onError:     &StepErrorHandling{Action: "continue"},
			expectError: false,
		},
		{
			name:        "valid retry action with count",
			onError:     &StepErrorHandling{Action: "retry", RetryCount: 3},
			expectError: false,
		},
		{
			name:        "retry without count",
			onError:     &StepErrorHandling{Action: "retry"},
			expectError: true,
			errorMsg:    "retryCount must be at least 1",
		},
		{
			name:        "invalid action",
			onError:     &StepErrorHandling{Action: "invalid"},
			expectError: true,
			errorMsg:    "must be one of: abort, continue, retry",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := ValidateStepErrorHandling("spec.steps", 0, tt.onError)

			if tt.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestValidateDependencyCycles(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		steps       []WorkflowStepConfig
		expectError bool
		errorMsg    string
	}{
		{
			name: "no cycles - linear",
			steps: []WorkflowStepConfig{
				{ID: "step1"},
				{ID: "step2", DependsOn: []string{"step1"}},
				{ID: "step3", DependsOn: []string{"step2"}},
			},
			expectError: false,
		},
		{
			name: "no cycles - diamond",
			steps: []WorkflowStepConfig{
				{ID: "step1"},
				{ID: "step2", DependsOn: []string{"step1"}},
				{ID: "step3", DependsOn: []string{"step1"}},
				{ID: "step4", DependsOn: []string{"step2", "step3"}},
			},
			expectError: false,
		},
		{
			name: "self-cycle",
			steps: []WorkflowStepConfig{
				{ID: "step1", DependsOn: []string{"step1"}},
			},
			expectError: true,
			errorMsg:    "dependency cycle detected",
		},
		{
			name: "two-step cycle",
			steps: []WorkflowStepConfig{
				{ID: "step1", DependsOn: []string{"step2"}},
				{ID: "step2", DependsOn: []string{"step1"}},
			},
			expectError: true,
			errorMsg:    "dependency cycle detected",
		},
		{
			name: "three-step cycle",
			steps: []WorkflowStepConfig{
				{ID: "step1", DependsOn: []string{"step3"}},
				{ID: "step2", DependsOn: []string{"step1"}},
				{ID: "step3", DependsOn: []string{"step2"}},
			},
			expectError: true,
			errorMsg:    "dependency cycle detected",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := ValidateDependencyCycles("spec.steps", tt.steps)

			if tt.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// TestNestedOutputPropertiesDecode checks that nested output properties the
// CRD schema cannot validate decode without error, and that
// ValidateCompositeToolConfig reports the ones that are malformed.
func TestNestedOutputPropertiesDecode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		nested  string
		wantErr string
	}{
		{
			name:   "valid nested property",
			nested: `{"b": {"type": "string", "description": "b", "value": "x"}}`,
		},
		{
			name:    "properties is not an object",
			nested:  `"banana"`,
			wantErr: "spec.output.properties.a.properties is invalid: must be a JSON object, not a string",
		},
		{
			name:    "nested property is not an object",
			nested:  `{"b": "banana"}`,
			wantErr: `spec.output.properties.a.properties is invalid: property "b" must be a JSON object, not a string`,
		},
		{
			name:    "first malformed property in name order is reported",
			nested:  `{"z": 1, "b": true}`,
			wantErr: `spec.output.properties.a.properties is invalid: property "b" must be a JSON object, not a bool`,
		},
		{
			name:    "nested field has the wrong type",
			nested:  `{"b": {"type": 5}}`,
			wantErr: `spec.output.properties.a.properties is invalid: property "b" field "type" must be a string, not a number`,
		},
		{
			name:    "malformed two levels down",
			nested:  `{"b": {"type": "object", "description": "b", "properties": {"c": []}}}`,
			wantErr: `spec.output.properties.a.properties.b.properties is invalid: property "c" must be a JSON object, not an array`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			raw := `{"name": "t", "description": "d", "steps": [{"id": "s", "tool": "backend.echo"}],
				"output": {"properties": {"a": {"type": "object", "description": "a", "properties": ` + tt.nested + `}}}}`
			var tool CompositeToolConfig
			require.NoError(t, json.Unmarshal([]byte(raw), &tool))

			err := ValidateCompositeToolConfig("spec", &tool)
			if tt.wantErr == "" {
				require.NoError(t, err)
				assert.Equal(t, "x", tool.Output.Properties["a"].Properties["b"].Value)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

// TestOutputPropertyDecodeDepth checks that nested output properties decode
// down to MaxOutputPropertyDepth and no further, so a deeply nested object
// costs a bounded number of passes over its data instead of one per level.
func TestOutputPropertyDecodeDepth(t *testing.T) {
	t.Parallel()

	tooDeep := fmt.Sprintf("properties are nested more than %d levels deep", MaxOutputPropertyDepth)
	tests := []struct {
		name     string
		levels   int
		leafSize int
		wantErr  string
	}{
		{name: "at the limit", levels: MaxOutputPropertyDepth},
		{name: "one level past the limit", levels: MaxOutputPropertyDepth + 1, wantErr: tooDeep},
		{name: "thousands of levels with a large leaf", levels: 4000, leafSize: 1 << 20, wantErr: tooDeep},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			leaf := strings.Repeat("x", tt.leafSize)
			var b strings.Builder
			for range tt.levels {
				b.WriteString(`{"type": "object", "description": "d", "properties": {"n": `)
			}
			b.WriteString(`{"type": "string", "description": "d", "value": "` + leaf + `"}`)
			b.WriteString(strings.Repeat("}}", tt.levels))

			// Decoding every level of the largest case takes seconds and
			// allocates gigabytes, one copy of the rest of the document per
			// level; the bounded decode takes milliseconds and tens of
			// megabytes. The allocation bound catches a regression on any
			// machine; the time bound is generous so slow CI does not flake.
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			var prop OutputProperty
			require.NoError(t, json.Unmarshal([]byte(b.String()), &prop))
			assert.Less(t, time.Since(start), 5*time.Second)
			runtime.ReadMemStats(&after)
			assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(256<<20))

			err := ValidateOutputDecoded("spec", &OutputConfig{Properties: map[string]OutputProperty{"p": prop}})
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			for range tt.levels {
				prop = prop.Properties["n"]
			}
			assert.Equal(t, leaf, prop.Value)
		})
	}
}

// schemaFetchTargets stands up the places a schema $ref could make the
// validator read from, and counts every request that reaches the servers.
type schemaFetchTargets struct {
	httpURL  string
	httpsURL string
	filePath string
	hits     *atomic.Int32
}

// secretSchemaContent is what every fetch target serves, so a test can tell
// whether fetched content reached an error message.
const secretSchemaContent = `{"type":"string","description":"fetched-secret-content"}`

func newSchemaFetchTargets(t *testing.T) schemaFetchTargets {
	t.Helper()

	hits := &atomic.Int32{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(secretSchemaContent))
	})
	httpSrv := httptest.NewServer(handler)
	t.Cleanup(httpSrv.Close)
	httpsSrv := httptest.NewTLSServer(handler)
	t.Cleanup(httpsSrv.Close)

	filePath := filepath.Join(t.TempDir(), "secret.json")
	require.NoError(t, os.WriteFile(filePath, []byte(secretSchemaContent), 0o600))

	return schemaFetchTargets{
		httpURL:  httpSrv.URL,
		httpsURL: httpsSrv.URL,
		filePath: filepath.ToSlash(filePath),
		hits:     hits,
	}
}

// expand fills the fetch target placeholders in schema.
func (f schemaFetchTargets) expand(schema string) string {
	return strings.NewReplacer(
		"{{HTTP}}", f.httpURL,
		"{{HTTPS}}", f.httpsURL,
		"{{NETPATH}}", strings.TrimPrefix(f.httpURL, "http:"),
		"{{PATH}}", f.filePath,
	).Replace(schema)
}

func TestValidateJSONSchemaRefusesNonLocalRefs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		schema  string
		wantErr string // empty means the schema is accepted
	}{
		{
			name:    "http ref",
			schema:  `{"type":"object","properties":{"a":{"$ref":"{{HTTP}}/schema.json"}}}`,
			wantErr: errNonLocalSchemaRef.Error(),
		},
		{
			name:    "https ref",
			schema:  `{"type":"object","properties":{"a":{"$ref":"{{HTTPS}}/schema.json"}}}`,
			wantErr: errNonLocalSchemaRef.Error(),
		},
		{
			name:    "file ref",
			schema:  `{"type":"object","properties":{"a":{"$ref":"file://{{PATH}}"}}}`,
			wantErr: errNonLocalSchemaRef.Error(),
		},
		{
			name:    "absolute path ref",
			schema:  `{"type":"object","properties":{"a":{"$ref":"{{PATH}}"}}}`,
			wantErr: errNonLocalSchemaRef.Error(),
		},
		{
			name:    "relative ref",
			schema:  `{"type":"object","properties":{"a":{"$ref":"secret.json#/definitions/x"}}}`,
			wantErr: errNonLocalSchemaRef.Error(),
		},
		{
			name:    "network-path ref",
			schema:  `{"type":"object","properties":{"a":{"$ref":"{{NETPATH}}/schema.json"}}}`,
			wantErr: errNonLocalSchemaRef.Error(),
		},
		{
			name:    "root ref",
			schema:  `{"$ref":"{{HTTP}}/schema.json"}`,
			wantErr: errNonLocalSchemaRef.Error(),
		},
		{
			name:    "ref nested in items",
			schema:  `{"type":"object","properties":{"a":{"type":"array","items":{"$ref":"{{HTTP}}/schema.json"}}}}`,
			wantErr: errNonLocalSchemaRef.Error(),
		},
		{
			name:    "ref nested in allOf",
			schema:  `{"type":"object","allOf":[{"type":"object"},{"$ref":"{{HTTP}}/schema.json"}]}`,
			wantErr: errNonLocalSchemaRef.Error(),
		},
		{
			name:    "ref nested in definitions",
			schema:  `{"type":"object","definitions":{"d":{"properties":{"x":{"$ref":"{{HTTP}}/schema.json"}}}}}`,
			wantErr: errNonLocalSchemaRef.Error(),
		},
		{
			name: "ref nested in additionalProperties, patternProperties and not",
			schema: `{"type":"object","additionalProperties":` +
				`{"patternProperties":{"^a":{"not":{"$ref":"{{HTTP}}/schema.json"}}}}}`,
			wantErr: errNonLocalSchemaRef.Error(),
		},
		{
			// The $id is pooled with its fragment, so a local ref under it
			// resolves to a base the pool does not hold, which the default
			// loader would fetch.
			name: "local ref under an http $id with a fragment",
			schema: `{"type":"object","properties":{"a":{"$id":"{{HTTP}}/x.json#anchor",` +
				`"properties":{"b":{"$ref":"#/definitions/d"}}}}}`,
			wantErr: errNonLocalSchemaRef.Error(),
		},
		{
			name: "local ref under a file $id with a fragment",
			schema: `{"type":"object","properties":{"a":{"$id":"file://{{PATH}}#anchor",` +
				`"properties":{"b":{"$ref":"#/definitions/d"}}}}}`,
			wantErr: errNonLocalSchemaRef.Error(),
		},
		{
			name: "local ref under an http root $id",
			schema: `{"$id":"{{HTTP}}/root.json","type":"object","properties":{"a":{"$ref":"#/definitions/d"}},` +
				`"definitions":{"d":{"type":"string"}}}`,
		},
		{
			name:   "http $schema",
			schema: `{"$schema":"{{HTTP}}/meta.json","type":"object"}`,
		},
		{
			// enum values are data, never resolved as references.
			name:   "ref-shaped object in enum data",
			schema: `{"type":"object","enum":[{"$ref":"{{HTTP}}/schema.json"}]}`,
		},
		{
			name: "local definitions ref",
			schema: `{"type":"object","properties":{"a":{"$ref":"#/definitions/d"},` +
				`"b":{"type":"array","items":{"$ref":"#/definitions/d"}}},"definitions":{"d":{"type":"string"}}}`,
		},
		{
			name:   "recursive root ref",
			schema: `{"type":"object","properties":{"child":{"$ref":"#"}}}`,
		},
		// The self-referencing cases below never bottom out when a document
		// is validated against them, so validation must only compile.
		{
			name:   "root that is only a self ref",
			schema: `{"$ref":"#"}`,
		},
		{
			name:   "self ref in allOf",
			schema: `{"type":"object","allOf":[{"$ref":"#"}]}`,
		},
		{
			name:   "self ref in anyOf",
			schema: `{"type":"object","anyOf":[{"$ref":"#"}]}`,
		},
		{
			name:   "self ref in not",
			schema: `{"type":"object","not":{"$ref":"#"}}`,
		},
		{
			name: "mutually referencing definitions",
			schema: `{"type":"object","allOf":[{"$ref":"#/definitions/a"}],` +
				`"definitions":{"a":{"allOf":[{"$ref":"#/definitions/b"}]},"b":{"allOf":[{"$ref":"#/definitions/a"}]}}}`,
		},
		{
			name:   "property named $ref",
			schema: `{"type":"object","properties":{"$ref":{"type":"string"}}}`,
		},
		{
			name:    "oversize",
			schema:  `{"type":"object","description":"` + strings.Repeat("x", maxJSONSchemaSize) + `"}`,
			wantErr: "schema is too large",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			targets := newSchemaFetchTargets(t)

			err := ValidateJSONSchema([]byte(targets.expand(tt.schema)))

			assert.Zero(t, targets.hits.Load(), "validation must not fetch anything")
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
			assert.NotContains(t, err.Error(), "fetched-secret-content")
			assert.NotContains(t, err.Error(), targets.filePath)
		})
	}
}

// TestValidateJSONSchemaRedactsReferences checks that an invalid $ref, $id or
// $schema, or a $ref that names nothing, is reported without its text.
func TestValidateJSONSchemaRedactsReferences(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		schema  string
		wantErr error
	}{
		{name: "malformed root $ref", schema: `{"$ref":"http://[secret-host"}`, wantErr: errMalformedSchemaRef},
		{
			name:    "malformed nested $ref",
			schema:  `{"properties":{"a":{"$ref":"http://[secret-host"}}}`,
			wantErr: errMalformedSchemaRef,
		},
		{
			name:    "malformed $id",
			schema:  `{"properties":{"a":{"$id":"http://[secret-host"}}}`,
			wantErr: errMalformedSchemaRef,
		},
		{name: "malformed $schema", schema: `{"$schema":"http://[secret-host"}`, wantErr: errMalformedSchemaRef},
		{
			name:    "missing key",
			schema:  `{"properties":{"a":{"$ref":"#/definitions/secret"}}}`,
			wantErr: errUnresolvedSchemaRef,
		},
		{
			name:    "invalid index",
			schema:  `{"allOf":[{}],"properties":{"a":{"$ref":"#/allOf/secret"}}}`,
			wantErr: errUnresolvedSchemaRef,
		},
		{
			name:    "index out of range",
			schema:  `{"allOf":[{}],"properties":{"a":{"$ref":"#/allOf/7"}}}`,
			wantErr: errUnresolvedSchemaRef,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := ValidateJSONSchema([]byte(tt.schema))

			require.ErrorIs(t, err, tt.wantErr)
			assert.NotContains(t, err.Error(), "secret")
		})
	}
}

// TestValidateCompositeToolConfigSchemaRefs checks that parameter and
// elicitation schemas are both validated without fetching, and that a rejected
// $ref is reported against the composite tool field it was found in.
func TestValidateCompositeToolConfigSchemaRefs(t *testing.T) {
	t.Parallel()

	targets := newSchemaFetchTargets(t)
	// Runs after the parallel subtests and before the servers close.
	t.Cleanup(func() { assert.Zero(t, targets.hits.Load(), "validation must not fetch anything") })
	remoteURL := targets.httpURL + "/schema.json"
	remoteRef := map[string]any{
		"type":       "object",
		"properties": map[string]any{"a": map[string]any{"$ref": remoteURL}},
	}
	selfRef := map[string]any{
		"type":  "object",
		"allOf": []any{map[string]any{"$ref": "#"}},
	}
	toolWithParameters := func(schema map[string]any) *CompositeToolConfig {
		return &CompositeToolConfig{
			Name:        "test-tool",
			Description: "A test tool",
			Parameters:  thvjson.NewMap(schema),
			Steps:       []WorkflowStepConfig{{ID: "step1", Type: "tool", Tool: "backend.echo"}},
		}
	}

	tests := []struct {
		name    string
		tool    *CompositeToolConfig
		wantErr string // empty means the tool is accepted
	}{
		{
			name:    "remote ref in parameters",
			tool:    toolWithParameters(remoteRef),
			wantErr: `spec.parameters: invalid JSON Schema: ` + errNonLocalSchemaRef.Error(),
		},
		{
			name: "remote ref in elicitation schema",
			tool: &CompositeToolConfig{
				Name:        "test-tool",
				Description: "A test tool",
				Steps: []WorkflowStepConfig{{
					ID:      "ask",
					Type:    WorkflowStepTypeElicitation,
					Message: "Confirm?",
					Schema:  thvjson.NewMap(remoteRef),
				}},
			},
			// Only the field: the elicitation subset check may refuse the $ref
			// before ValidateJSONSchema sees it.
			wantErr: `spec.steps[0].schema: `,
		},
		{
			name: "self ref in parameters",
			tool: toolWithParameters(selfRef),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := ValidateCompositeToolConfig("spec", tt.tool)

			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
			assert.NotContains(t, err.Error(), remoteURL)
			assert.NotContains(t, err.Error(), "invalid JSON Schema: invalid JSON Schema")
		})
	}
}
