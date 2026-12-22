// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"net/url"
	"strings"

	"github.com/xeipuuv/gojsonreference"
	"github.com/xeipuuv/gojsonschema"
)

// maxJSONSchemaSize is the largest composite tool parameter or elicitation
// schema, in bytes, that ValidateJSONSchema accepts: the same 100 KiB limit
// vMCP applies to elicitation schemas.
const maxJSONSchemaSize = 100 * 1024

// errNonLocalSchemaRef reports a $ref that would load a document other than
// the schema itself. It names no URL, path or fetched content, because the
// operator copies validation errors into the resource status.
var errNonLocalSchemaRef = errors.New(
	"$ref must resolve within the schema; external documents are never loaded")

// These replace gojsonschema errors that would echo the reference text.
var (
	errMalformedSchemaRef  = errors.New("a $ref, $id or $schema value is not a valid URI reference")
	errUnresolvedSchemaRef = errors.New("a $ref points to nothing in the schema")
)

// schemaPointerErrPrefixes start the gojsonpointer errors for a $ref fragment
// that names nothing; each quotes part of the fragment.
var schemaPointerErrPrefixes = []string{
	"Object has no key '", "Invalid array index '", "Out of bound array[", "Invalid token reference '",
}

// compileLocalSchema compiles schemaBytes without loading any other document.
// The schema comes from a resource a namespace user controls, and the operator
// validates it on every reconcile.
//
//   - The root loader's factory refuses every load, so a $ref that resolves
//     outside the schema fails, whatever its text or $id base. Validate stays
//     false, or Compile would fetch the meta-schema named by "$schema".
//   - It only compiles: validating against a schema with a $ref cycle such as
//     {"allOf":[{"$ref":"#"}]} overflows the stack, while Compile caches each
//     $ref target before parsing it.
//   - checkCompileWork runs first, because a schema under the size cap can
//     still make Compile take gigabytes.
//   - Errors that would echo a $ref, $id or $schema value are replaced.
func compileLocalSchema(schemaBytes []byte) error {
	if err := checkCompileWork(schemaBytes); err != nil {
		return err
	}

	sl := gojsonschema.NewSchemaLoader()
	sl.Validate = false

	_, err := sl.Compile(localOnlySchemaLoader{JSONLoader: gojsonschema.NewBytesLoader(schemaBytes)})
	if err == nil {
		return nil
	}
	// gojsonschema refuses a relative, absolute-path or network-path $ref
	// before the loader with "Reference <ref> must be canonical". The text
	// matches rely on gojsonschema's English default locale and on
	// gojsonpointer's messages: v1.2.0 is pinned and archived.
	var urlErr *url.Error
	switch {
	case errors.Is(err, errNonLocalSchemaRef) || strings.HasSuffix(err.Error(), " must be canonical"):
		return errNonLocalSchemaRef
	case errors.As(err, &urlErr):
		return errMalformedSchemaRef
	}
	for _, prefix := range schemaPointerErrPrefixes {
		if strings.HasPrefix(err.Error(), prefix) {
			return errUnresolvedSchemaRef
		}
	}
	return err
}

// localOnlySchemaLoader serves the root schema from memory. gojsonschema loads
// every document a $ref names, other than the root, through the root loader's
// LoaderFactory, and its default factory does an http.Get with no timeout or
// opens a file. Returning refusingLoaderFactory instead makes a reference that
// resolves outside the root document fail rather than be fetched.
type localOnlySchemaLoader struct {
	gojsonschema.JSONLoader
}

// LoaderFactory returns a factory whose loaders load nothing.
func (localOnlySchemaLoader) LoaderFactory() gojsonschema.JSONLoaderFactory {
	return refusingLoaderFactory{}
}

// refusingLoaderFactory creates loaders that refuse to load their source.
type refusingLoaderFactory struct{}

// New returns a loader that refuses to load source.
func (refusingLoaderFactory) New(_ string) gojsonschema.JSONLoader {
	return refusingLoader{}
}

// refusingLoader fails every load with errNonLocalSchemaRef.
type refusingLoader struct{}

// JsonSource returns nothing; there is no source to load.
func (refusingLoader) JsonSource() interface{} {
	return nil
}

// LoadJSON refuses to load anything.
func (refusingLoader) LoadJSON() (interface{}, error) {
	return nil, errNonLocalSchemaRef
}

// JsonReference returns the empty same-document reference.
func (refusingLoader) JsonReference() (gojsonreference.JsonReference, error) {
	return gojsonreference.NewJsonReference("#")
}

// LoaderFactory returns a factory whose loaders load nothing.
func (refusingLoader) LoaderFactory() gojsonschema.JSONLoaderFactory {
	return refusingLoaderFactory{}
}
