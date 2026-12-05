// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package oci provides unified OCI reference parsing, validation, and
// local-build tagging helpers shared by the skills and plugins services.
package oci

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	nameref "github.com/google/go-containerregistry/pkg/name"

	"github.com/stacklok/toolhive-core/httperr"
)

// DefaultTag is the tag appended to tag-less repository references and used
// when a build does not specify --tag.
const DefaultTag = "latest"

// dummyRegistry is an RFC 2606 reserved domain used solely to satisfy
// go-containerregistry's strict parser when validating bare tags and
// registry-less local references. It never appears in normalized output.
const dummyRegistry = "dummy.invalid"

// RefKind classifies the syntactic form of an OCI tag or reference.
type RefKind int

const (
	// RefKindBareTag is a single-token tag with no '/', ':', or '@'
	// (e.g. "v1.0.0", "latest", "my-skill").
	RefKindBareTag RefKind = iota
	// RefKindLocal is a registry-less OCI reference whose first segment is a
	// repository or namespace rather than a registry host
	// (e.g. "my-skill:v1.0.0", "org/my-skill:v1.0.0", "org/my-skill").
	RefKindLocal
	// RefKindRegistry is an OCI reference with an explicit registry host
	// (e.g. "ghcr.io/org/my-skill:v1.0.0", "localhost:5000/my-skill:v1").
	RefKindRegistry
)

// Reference is the parsed, validated representation of an OCI tag or reference.
type Reference struct {
	// Raw is the original input string passed to ParseRef.
	Raw string
	// Kind classifies whether the input is a bare tag, a registry-less local
	// reference, or a registry-qualified reference.
	Kind RefKind
	// Registry is the explicit registry host for RefKindRegistry references,
	// preserving the host spelling from Raw (e.g. "ghcr.io", "localhost:5000",
	// "docker.io"). Empty for RefKindBareTag and RefKindLocal.
	Registry string
	// Repository is the repository path without the registry host or tag/digest
	// (e.g. "my-skill", "org/my-skill"). Empty for RefKindBareTag.
	Repository string
	// Tag is the OCI tag portion (defaulted to DefaultTag for tag-less
	// non-digest references). Empty for digest-only references.
	Tag string
	// Digest is the digest identifier (e.g. "sha256:...") when the input is a
	// digest reference. Empty otherwise.
	Digest string
	// HasExplicitTag reports whether the input explicitly specified a tag
	// (always true for RefKindBareTag, false for tag-less "org/name" or
	// "ghcr.io/org/name", and false for digest references).
	HasExplicitTag bool

	// normalized is the canonical string form returned by String().
	normalized string
	// nameRef holds the parsed go-containerregistry reference for
	// RefKindRegistry values. Nil for RefKindBareTag and RefKindLocal.
	nameRef nameref.Reference
}

// String returns the normalized reference string. For RefKindBareTag it is the
// bare tag; for RefKindLocal and RefKindRegistry it preserves the user's host
// and repository verbatim and includes the explicit or defaulted ":latest" tag
// (or "@digest" for digest references).
func (r Reference) String() string {
	return r.normalized
}

// HasRegistry reports whether the reference carries an explicit registry host.
func (r Reference) HasRegistry() bool {
	return r.Kind == RefKindRegistry
}

// IsLocal reports whether the reference is a registry-less structured
// reference (name:tag, org/name, org/name:tag, etc.).
func (r Reference) IsLocal() bool {
	return r.Kind == RefKindLocal
}

// IsBareTag reports whether the reference is a single-token bare tag with no
// '/', ':', or '@'.
func (r Reference) IsBareTag() bool {
	return r.Kind == RefKindBareTag
}

// IsDigest reports whether the reference is pinned by content digest.
func (r Reference) IsDigest() bool {
	return r.Digest != ""
}

// NameRef returns the underlying go-containerregistry Reference for
// RefKindRegistry values, or nil for bare tags and local references.
func (r Reference) NameRef() nameref.Reference {
	return r.nameRef
}

// RepoBasename returns the final path segment of Repository (e.g. "my-skill"
// for "org/my-skill" or "my-skill"), or empty string for RefKindBareTag.
func (r Reference) RepoBasename() string {
	if r.Repository == "" {
		return ""
	}
	if idx := strings.LastIndexByte(r.Repository, '/'); idx >= 0 {
		return r.Repository[idx+1:]
	}
	return r.Repository
}

// ParseRef parses and validates raw as a bare tag, a registry-less local OCI
// reference, or a registry-qualified OCI reference.
//
// Classification rules:
//   - No '/', ':', or '@' -> RefKindBareTag (validated as an OCI tag).
//   - Contains '/', ':', or '@' and the first '/'-segment is "localhost" or
//     contains '.' or ':' -> RefKindRegistry.
//   - Contains '/', ':', or '@' otherwise -> RefKindLocal.
//
// Tag-less non-digest references with '/' (e.g. "org/my-skill",
// "ghcr.io/org/my-skill", "localhost:5000/my-skill") are normalized by
// appending ":latest" while keeping HasExplicitTag == false. Registry-less
// references are never implicitly expanded to Docker Hub.
func ParseRef(raw string) (Reference, error) {
	if raw == "" {
		return Reference{}, errors.New("empty OCI reference or tag")
	}
	if strings.TrimSpace(raw) != raw {
		return Reference{}, fmt.Errorf("invalid OCI reference or tag %q: leading or trailing whitespace", raw)
	}

	if !strings.ContainsAny(raw, "/:@") {
		if err := validateOCITagLeadingChar(raw); err != nil {
			return Reference{}, fmt.Errorf("invalid OCI reference or tag %q: %w", raw, err)
		}
		if _, err := nameref.NewTag(dummyRegistry+"/repo:"+raw, nameref.StrictValidation); err != nil {
			return Reference{}, fmt.Errorf("invalid OCI reference or tag %q: %w", raw, err)
		}
		return Reference{
			Raw:            raw,
			Kind:           RefKindBareTag,
			Tag:            raw,
			HasExplicitTag: true,
			normalized:     raw,
		}, nil
	}

	if strings.Contains(raw, "://") {
		return Reference{}, fmt.Errorf("invalid OCI reference or tag %q: URL schemes are not allowed", raw)
	}
	if strings.Contains(raw, "//") {
		return Reference{}, fmt.Errorf("invalid OCI reference or tag %q: empty path segment", raw)
	}
	if strings.HasSuffix(raw, "/") {
		return Reference{}, fmt.Errorf("invalid OCI reference or tag %q: missing repository name", raw)
	}

	if hasExplicitRegistry(raw) {
		return parseRegistryRef(raw)
	}
	return parseLocalRef(raw)
}

// ValidateBuildTagInput validates the raw --tag flag before packaging runs so
// invalid syntax or digest references fail fast without writing orphaned blobs
// to the local OCI store. An empty raw string is valid (the build will default
// to <artifactName>:latest).
func ValidateBuildTagInput(raw string) error {
	if raw == "" {
		return nil
	}
	ref, err := ParseRef(raw)
	if err != nil {
		return httperr.WithCode(err, http.StatusBadRequest)
	}
	if ref.IsDigest() {
		return httperr.WithCode(
			fmt.Errorf("invalid build tag %q: digest references cannot be used as build tags", raw),
			http.StatusBadRequest,
		)
	}
	return nil
}

// ResolveBuildTag resolves the final local OCI store tag for a build given the
// caller's raw --tag flag and the artifact's declared name (from SKILL.md or
// plugin.json).
//
// Rules:
//   - Empty raw tag + empty artifactName -> "" (untagged; caller returns digest).
//   - Empty raw tag + non-empty artifactName -> "<artifactName>:latest".
//   - Bare tag (e.g. "v1.0.0") -> "<artifactName>:<tag>" (400 if artifactName is empty).
//   - Local or registry-qualified tag ref -> normalized "<repo>:<tag>" or
//     "<registry>/<repo>:<tag>" (defaulting tag-less refs with '/' to ":latest").
//   - Digest references are rejected with HTTP 400.
func ResolveBuildTag(raw, artifactName string) (string, error) {
	if raw == "" {
		if artifactName == "" {
			return "", nil
		}
		return scopeBareTag(DefaultTag, artifactName)
	}

	ref, err := ParseRef(raw)
	if err != nil {
		return "", httperr.WithCode(err, http.StatusBadRequest)
	}
	if ref.IsDigest() {
		return "", httperr.WithCode(
			fmt.Errorf("invalid build tag %q: digest references cannot be used as build tags", raw),
			http.StatusBadRequest,
		)
	}
	if ref.Kind == RefKindBareTag {
		return scopeBareTag(ref.Tag, artifactName)
	}
	return ref.String(), nil
}

// ValidatePushReference validates that raw is a registry-qualified OCI
// reference suitable for pushing to a remote registry. Registry-less local
// references and bare tags are rejected with HTTP 400 so push never implicitly
// targets Docker Hub.
func ValidatePushReference(raw string) (Reference, error) {
	ref, err := ParseRef(raw)
	if err != nil {
		return Reference{}, httperr.WithCode(err, http.StatusBadRequest)
	}
	if !ref.HasRegistry() {
		return Reference{}, httperr.WithCode(
			fmt.Errorf(
				"cannot push %q without an explicit registry host; build with a registry-qualified reference (e.g. ghcr.io/org/<name>:<tag>)",
				raw,
			),
			http.StatusBadRequest,
		)
	}
	return ref, nil
}

// IsRegistryReference reports whether raw parses as a valid registry-qualified
// OCI reference. Used by lockfile recording to distinguish remotely restorable
// references from local-store-only tags.
func IsRegistryReference(raw string) bool {
	ref, err := ParseRef(raw)
	return err == nil && ref.HasRegistry()
}

// scopeBareTag builds "<artifactName>:<tag>" and validates the resulting local
// reference so invalid artifact names (e.g. uppercase or whitespace) fail with
// HTTP 400.
func scopeBareTag(tag, artifactName string) (string, error) {
	if artifactName == "" {
		return "", httperr.WithCode(
			fmt.Errorf("invalid build tag %q: bare tag requires an artifact name to scope it", tag),
			http.StatusBadRequest,
		)
	}
	scoped, err := ParseRef(artifactName + ":" + tag)
	if err != nil {
		return "", httperr.WithCode(err, http.StatusBadRequest)
	}
	if scoped.Kind != RefKindLocal {
		return "", httperr.WithCode(
			fmt.Errorf("invalid artifact name %q for build tag %q", artifactName, tag),
			http.StatusBadRequest,
		)
	}
	return scoped.String(), nil
}

// hasExplicitRegistry reports whether raw starts with a registry host segment
// according to the standard OCI/Docker distribution rule: the segment before
// the first '/' is "localhost" or contains '.' or ':'.
func hasExplicitRegistry(raw string) bool {
	slash := strings.IndexByte(raw, '/')
	if slash < 0 {
		return false
	}
	first := raw[:slash]
	return first == "localhost" || strings.ContainsAny(first, ".:")
}

// hasExplicitTagSegment reports whether a non-digest reference already carries
// an explicit ":<tag>" after the last '/' (avoiding confusion with a registry
// port colon such as "localhost:5000/repo").
func hasExplicitTagSegment(raw string) bool {
	afterSlash := raw
	if idx := strings.LastIndexByte(raw, '/'); idx >= 0 {
		afterSlash = raw[idx+1:]
	}
	return strings.ContainsRune(afterSlash, ':')
}

func parseRegistryRef(raw string) (Reference, error) {
	isDigest := strings.ContainsRune(raw, '@')
	hasTag := !isDigest && hasExplicitTagSegment(raw)

	candidate := raw
	if !isDigest && !hasTag {
		candidate = raw + ":" + DefaultTag
	}

	parsed, err := nameref.ParseReference(candidate, nameref.StrictValidation)
	if err != nil {
		return Reference{}, fmt.Errorf("invalid OCI reference or tag %q: %w", raw, err)
	}

	// Preserve the user's explicit host spelling from raw (e.g. "docker.io"
	// rather than go-containerregistry's internal "index.docker.io").
	slash := strings.IndexByte(raw, '/')
	registry := raw[:slash]

	out := Reference{
		Raw:            raw,
		Kind:           RefKindRegistry,
		Registry:       registry,
		Repository:     parsed.Context().RepositoryStr(),
		HasExplicitTag: hasTag,
		normalized:     candidate,
		nameRef:        parsed,
	}
	if d, ok := parsed.(nameref.Digest); ok {
		out.Digest = d.DigestStr()
	} else {
		tag := parsed.Identifier()
		if err := validateOCITagLeadingChar(tag); err != nil {
			return Reference{}, fmt.Errorf("invalid OCI reference or tag %q: %w", raw, err)
		}
		out.Tag = tag
	}
	return out, nil
}

func parseLocalRef(raw string) (Reference, error) {
	isDigest := strings.ContainsRune(raw, '@')
	hasTag := !isDigest && hasExplicitTagSegment(raw)

	candidate := raw
	if !isDigest && !hasTag {
		candidate = raw + ":" + DefaultTag
	}

	parsed, err := nameref.ParseReference(dummyRegistry+"/"+candidate, nameref.StrictValidation)
	if err != nil {
		return Reference{}, fmt.Errorf("invalid OCI reference or tag %q: %w", raw, err)
	}

	out := Reference{
		Raw:            raw,
		Kind:           RefKindLocal,
		Repository:     parsed.Context().RepositoryStr(),
		HasExplicitTag: hasTag,
		normalized:     candidate,
	}
	if d, ok := parsed.(nameref.Digest); ok {
		out.Digest = d.DigestStr()
	} else {
		tag := parsed.Identifier()
		if err := validateOCITagLeadingChar(tag); err != nil {
			return Reference{}, fmt.Errorf("invalid OCI reference or tag %q: %w", raw, err)
		}
		out.Tag = tag
	}
	return out, nil
}

// validateOCITagLeadingChar enforces the OCI Distribution Spec rule that a tag
// must start with an ASCII word character [a-zA-Z0-9_], rejecting leading '.'
// or '-' which go-containerregistry's tag parser otherwise accepts.
func validateOCITagLeadingChar(tag string) error {
	if tag == "" {
		return errors.New("tag must not be empty")
	}
	if tag[0] == '.' || tag[0] == '-' {
		return fmt.Errorf("tag %q must not start with %q", tag, tag[0])
	}
	return nil
}
