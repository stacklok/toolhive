// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package vmcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
)

// maxElicitationSchemaSize is the largest elicitation requestedSchema, in
// bytes, that ValidateElicitationSchema accepts.
const maxElicitationSchemaSize = 100 * 1024

// maxElicitationPatternBytes caps the combined length of the pattern keywords
// in one elicitation schema. The go-sdk compiles every pattern when it checks
// an accepted answer, twice for a forwarded elicitation, and a counted
// repetition compiles to a large program. 1900 ref-free properties with the
// pattern (?:\pL?){999} fit in 100 KiB and took vMCP from 70 MB to 440 MB RSS
// for a single request. Elicitation forms are flat and human-facing, so 1 KiB
// leaves room for several real patterns.
const maxElicitationPatternBytes = 1024

var (
	// ErrInvalidElicitationSchema is returned by ValidateElicitationSchema for
	// a schema outside the subset MCP allows for elicitation/create.
	ErrInvalidElicitationSchema = errors.New("elicitation requestedSchema is outside the MCP elicitation subset")

	// ErrElicitationSchemaTooLarge is wrapped, alongside
	// ErrInvalidElicitationSchema, when a schema is larger than 100 KiB.
	ErrElicitationSchemaTooLarge = errors.New("schema too large")
)

// Keywords allowed in each part of an elicitation schema. Every other keyword
// is refused, so a schema can never carry $ref, $defs, allOf/anyOf/oneOf
// compositions, or nested objects. Beyond the keywords the MCP specification
// lists, the property set takes the scalar constraints and annotations that
// conforming backends emit (pydantic's Field(pattern=..., gt=..., lt=...,
// multiple_of=..., examples=..., deprecated=...)); none of them holds a
// schema or a reference, so none can make a validator recurse.
var (
	elicitationRootKeywords = keywordSet("$schema", "$comment", "type", "title", "description",
		"properties", "required", "additionalProperties")
	elicitationPropertyKeywords = keywordSet("type", "title", "description", "$comment",
		"default", "examples", "deprecated", "format", "pattern", "minLength", "maxLength",
		"minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf",
		"enum", "enumNames", "oneOf", "items", "minItems", "maxItems")
	elicitationItemsKeywords      = keywordSet("type", "enum", "anyOf")
	elicitationEnumOptionKeywords = keywordSet("const", "title")
	elicitationPropertyTypes      = keywordSet("string", "number", "integer", "boolean", "array")
)

// ValidateElicitationSchema checks that schema, an elicitation requestedSchema,
// stays within the subset the MCP specification allows: an object whose
// properties are primitive schemas (string, number, integer, boolean), single
// select enums (enum, or oneOf of const/title options) and multi-select enums
// (an array whose items are an enum, or anyOf of const/title options). It also
// caps the encoded size at 100 KiB and the combined length of its pattern
// keywords at 1 KiB. A nil schema is accepted.
//
// Every elicitation vMCP sends downstream must pass this check first. The
// go-sdk validates an accepted answer against the requestedSchema with
// google/jsonschema-go, which recurses without bound on a schema that refers to
// itself (for example {"allOf":[{"$ref":"#"}]}) and overflows the stack, a
// fatal error that kills the process. Refusing everything outside the subset
// keeps $ref and schema composition out of that validator.
//
// The returned error wraps ErrInvalidElicitationSchema, and also
// ErrElicitationSchemaTooLarge for an oversized schema. It names the offending
// keyword or property, but never includes the schema itself.
func ValidateElicitationSchema(schema any) error {
	if schema == nil {
		return nil
	}
	data, err := json.Marshal(schema)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidElicitationSchema, err)
	}
	if len(data) > maxElicitationSchemaSize {
		return fmt.Errorf("%w: %w: %d bytes (max %d)",
			ErrInvalidElicitationSchema, ErrElicitationSchemaTooLarge, len(data), maxElicitationSchemaSize)
	}
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		return fmt.Errorf("%w: schema must be a JSON object", ErrInvalidElicitationSchema)
	}
	if err := validateElicitationRoot(root); err != nil {
		return fmt.Errorf("%w: %s", ErrInvalidElicitationSchema, err)
	}
	return nil
}

func validateElicitationRoot(root map[string]any) error {
	if err := checkKeywords(root, elicitationRootKeywords, "the root"); err != nil {
		return err
	}
	if t, ok := root["type"]; ok && t != "object" {
		return errors.New(`root type must be "object"`)
	}
	if ap, ok := root["additionalProperties"]; ok {
		if _, isBool := ap.(bool); !isBool {
			return errors.New("additionalProperties must be a boolean")
		}
	}
	if req, ok := root["required"]; ok {
		list, isList := req.([]any)
		if !isList {
			return errors.New("required must be an array of strings")
		}
		for _, name := range list {
			if _, isString := name.(string); !isString {
				return errors.New("required must be an array of strings")
			}
		}
	}
	props, ok := root["properties"]
	if !ok {
		return nil
	}
	return validateElicitationProperties(props)
}

// validateElicitationProperties checks each property and the combined length
// of their patterns.
func validateElicitationProperties(props any) error {
	propMap, isMap := props.(map[string]any)
	if !isMap {
		return errors.New("properties must be an object")
	}
	patternBytes := 0
	for _, name := range slices.Sorted(maps.Keys(propMap)) {
		if err := validateElicitationProperty(propMap[name]); err != nil {
			return fmt.Errorf("property %q: %s", truncateName(name), err)
		}
		if raw, has := propMap[name].(map[string]any)["pattern"]; has {
			pattern, isString := raw.(string)
			if !isString {
				return fmt.Errorf("property %q: pattern must be a string", truncateName(name))
			}
			patternBytes += len(pattern)
		}
	}
	if patternBytes > maxElicitationPatternBytes {
		return fmt.Errorf("patterns total %d bytes (max %d)", patternBytes, maxElicitationPatternBytes)
	}
	return nil
}

func validateElicitationProperty(raw any) error {
	prop, ok := raw.(map[string]any)
	if !ok {
		return errors.New("must be an object")
	}
	if err := checkKeywords(prop, elicitationPropertyKeywords, "a property"); err != nil {
		return err
	}
	typ, _ := prop["type"].(string)
	if !elicitationPropertyTypes[typ] {
		return errors.New("type must be one of string, number, integer, boolean or array")
	}
	if options, ok := prop["oneOf"]; ok {
		if typ != "string" {
			return errors.New("oneOf is only allowed on a string enum")
		}
		if err := validateEnumOptions(options); err != nil {
			return fmt.Errorf("oneOf: %s", err)
		}
	}
	items, hasItems := prop["items"]
	if typ != "array" {
		if hasItems {
			return errors.New("items is only allowed on an array")
		}
		return nil
	}
	itemsMap, ok := items.(map[string]any)
	if !ok {
		return errors.New("an array must have an items object")
	}
	if err := checkKeywords(itemsMap, elicitationItemsKeywords, "items"); err != nil {
		return err
	}
	if t, ok := itemsMap["type"]; ok && t != "string" {
		return errors.New(`items type must be "string"`)
	}
	if options, ok := itemsMap["anyOf"]; ok {
		if err := validateEnumOptions(options); err != nil {
			return fmt.Errorf("items anyOf: %s", err)
		}
	}
	return nil
}

// validateEnumOptions checks the options of a titled enum: a list of
// {"const": "<value>", "title": "<label>"} objects.
func validateEnumOptions(raw any) error {
	options, ok := raw.([]any)
	if !ok {
		return errors.New("must be an array")
	}
	for _, o := range options {
		option, ok := o.(map[string]any)
		if !ok {
			return errors.New("each option must be an object")
		}
		if err := checkKeywords(option, elicitationEnumOptionKeywords, "an enum option"); err != nil {
			return err
		}
		if _, ok := option["const"].(string); !ok {
			return errors.New("each option must have a string const")
		}
	}
	return nil
}

// checkKeywords returns an error naming the first keyword of schema, in sorted
// order, that is not in allowed.
func checkKeywords(schema map[string]any, allowed map[string]bool, where string) error {
	for _, k := range slices.Sorted(maps.Keys(schema)) {
		if !allowed[k] {
			return fmt.Errorf("keyword %q is not allowed in %s", truncateName(k), where)
		}
	}
	return nil
}

// truncateName shortens a schema-supplied name before it goes into an error,
// so a rejection message cannot carry an arbitrarily long part of the schema.
func truncateName(name string) string {
	const maxNameLen = 64
	if len(name) <= maxNameLen {
		return name
	}
	return name[:maxNameLen] + "..."
}

func keywordSet(keywords ...string) map[string]bool {
	set := make(map[string]bool, len(keywords))
	for _, k := range keywords {
		set[k] = true
	}
	return set
}
