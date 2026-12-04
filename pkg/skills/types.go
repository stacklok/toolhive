// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package skills provides types and interfaces for managing ToolHive skills.
package skills

import (
	"fmt"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Scope represents the scope at which a skill is installed.
type Scope string

const (
	// ScopeUser indicates a skill installed for the current user (user-wide, ~/).
	ScopeUser Scope = "user"
	// ScopeProject indicates a skill installed for a specific project (project-local).
	ScopeProject Scope = "project"
)

// ValidateScope checks that a scope value is valid. An empty scope is accepted
// (meaning "unscoped" / "all"). Otherwise only "user" and "project" are allowed.
func ValidateScope(s Scope) error {
	switch s {
	case "", ScopeUser, ScopeProject:
		return nil
	default:
		return fmt.Errorf("invalid scope %q: must be empty, %q, or %q", s, ScopeUser, ScopeProject)
	}
}

// InstallStatus represents the current status of a skill installation.
type InstallStatus string

const (
	// InstallStatusInstalled indicates a skill is fully installed and ready.
	InstallStatusInstalled InstallStatus = "installed"
	// InstallStatusPending indicates a skill installation is in progress.
	InstallStatusPending InstallStatus = "pending"
	// InstallStatusFailed indicates a skill installation has failed.
	InstallStatusFailed InstallStatus = "failed"
)

// StringOrSlice is a custom type that can unmarshal from either a YAML string
// (space-delimited per spec, or comma-delimited for compatibility) or a YAML array.
type StringOrSlice []string

// UnmarshalYAML implements yaml.Unmarshaler for StringOrSlice.
// Per the Agent Skills spec, allowed-tools is space-delimited, but we also
// support comma-delimited for compatibility with existing skills.
func (s *StringOrSlice) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		str := value.Value
		if str == "" {
			*s = nil
			return nil
		}

		// Delimiter precedence: if any comma is present, split on commas;
		// otherwise split on whitespace (space-delimited is the canonical
		// format per the Agent Skills spec). This means a mixed-delimiter
		// string like "Read,Glob Grep" splits on comma, yielding
		// ["Read", "Glob Grep"] — comma takes priority.
		var parts []string
		if strings.Contains(str, ",") {
			parts = strings.Split(str, ",")
		} else {
			parts = strings.Fields(str)
		}

		result := make([]string, 0, len(parts))
		for _, part := range parts {
			trimmed := strings.TrimSpace(part)
			if trimmed != "" {
				result = append(result, trimmed)
			}
		}
		*s = result
		return nil
	case yaml.SequenceNode:
		var arr []string
		if err := value.Decode(&arr); err != nil {
			return fmt.Errorf("decoding allowed-tools array: %w", err)
		}
		*s = arr
		return nil
	case yaml.DocumentNode, yaml.MappingNode, yaml.AliasNode:
		return fmt.Errorf("allowed-tools: expected string or array, got unsupported YAML node type")
	}
	return fmt.Errorf("allowed-tools: unexpected YAML node kind %d", value.Kind)
}

// SkillFrontmatter represents the raw YAML frontmatter from a SKILL.md file.
type SkillFrontmatter struct {
	Name          string            `yaml:"name"`
	Description   string            `yaml:"description"`
	Version       string            `yaml:"version,omitempty"`
	AllowedTools  StringOrSlice     `yaml:"allowed-tools,omitempty"`
	Requires      StringOrSlice     `yaml:"toolhive.requires,omitempty"`
	RequiresMode  string            `yaml:"toolhive.requires-mode,omitempty"`
	License       string            `yaml:"license,omitempty"`
	Compatibility string            `yaml:"compatibility,omitempty"`
	Metadata      map[string]string `yaml:"metadata,omitempty"`
}

// RequiresMode is the value of the toolhive.requires-mode frontmatter key.
type RequiresMode string

const (
	// RequiresModeSibling installs each toolhive.requires dependency as a
	// separate skill next to the one that requires it. It is the default.
	RequiresModeSibling RequiresMode = "sibling"
	// RequiresModeEmbedded installs each toolhive.requires dependency inside
	// the requiring skill's directory, so clients discover only the
	// requiring skill. Its SKILL.md is renamed to EmbeddedSkillMDFileName.
	RequiresModeEmbedded RequiresMode = "embedded"
)

// EmbeddedSkillMDFileName is the name an embedded dependency's SKILL.md is
// written under. Some clients discover a SKILL.md at any depth below their
// skills directory; a different name keeps the dependency a resource of the
// requiring skill rather than a second skill.
const EmbeddedSkillMDFileName = "SKILL.embedded.md"

// EmbeddedTrust is the trust state recorded for one embedded dependency.
type EmbeddedTrust struct {
	Name       string
	Provenance *ProvenanceInfo
	Unsigned   bool
}

// Dependency represents an external skill dependency (OCI reference).
type Dependency struct {
	// Name is the dependency name.
	Name string `json:"name,omitempty"`
	// Reference is the OCI reference for the dependency.
	Reference string `json:"reference"`
	// Digest is the OCI digest for upgrade detection.
	Digest string `json:"digest,omitempty"`
}

// ParseResult contains the parsed contents of a SKILL.md file.
type ParseResult struct {
	Name          string
	Description   string
	Version       string
	AllowedTools  []string
	License       string
	Compatibility string
	Metadata      map[string]string
	Requires      []Dependency
	// RequiresMode says how Requires are installed: as separate skills
	// (sibling, the default) or inside this skill's directory (embedded).
	RequiresMode RequiresMode
	Body         []byte
	// bodyLine is the 1-based line of the original content on which Body
	// starts, used to report file-absolute line numbers.
	bodyLine int
}

// SkillMetadata contains metadata about a skill.
type SkillMetadata struct {
	// Name is the unique name of the skill.
	Name string `json:"name"`
	// Version is the semantic version of the skill.
	Version string `json:"version"`
	// Description is a human-readable description of the skill.
	Description string `json:"description"`
	// Author is the skill author or maintainer.
	Author string `json:"author"`
	// Tags is a list of tags for categorization.
	Tags []string `json:"tags,omitempty"`
}

// InstalledSkill represents a skill that has been installed locally.
type InstalledSkill struct {
	// Metadata contains the skill's metadata.
	Metadata SkillMetadata `json:"metadata"`
	// Scope is the installation scope (user or project).
	Scope Scope `json:"scope"`
	// ProjectRoot is the project root path for project-scoped skills. Empty for user-scoped.
	ProjectRoot string `json:"project_root,omitempty"`
	// Reference is the full OCI reference (e.g. ghcr.io/org/skill:v1).
	Reference string `json:"reference,omitempty"`
	// Tag is the OCI tag (e.g. v1.0.0).
	Tag string `json:"tag,omitempty"`
	// Digest is the OCI digest (sha256:...) for upgrade detection.
	Digest string `json:"digest,omitempty"`
	// Status is the current installation status.
	Status InstallStatus `json:"status"`
	// InstalledAt is the timestamp when the skill was installed.
	InstalledAt time.Time `json:"installed_at"`
	// Clients is the list of client identifiers the skill is installed for.
	// TODO: Refactor client.ClientApp to a shared package so it can be used here instead of []string.
	Clients []string `json:"clients,omitempty"`
	// Dependencies is the list of external skill dependencies.
	Dependencies []Dependency `json:"dependencies,omitempty"`
	// Managed indicates this install is tracked in the project's
	// toolhive.lock.yaml. Only ever true for project-scoped installs. No
	// omitempty: false is an observable state (unmanaged), not an absence.
	Managed bool `json:"managed"`
	// SigstoreBundle is the signature material captured at install time,
	// used for offline re-verification during sync. It is core's durable
	// form (see verifier.Result.Bundle), not necessarily bare Sigstore
	// bundle JSON, and is re-verified against the ARTIFACT digest. Nil for
	// unsigned installs. Never serialized to API responses.
	SigstoreBundle []byte `json:"-"`
}

// SkillIndexEntry represents a single skill entry in a remote skill index.
type SkillIndexEntry struct {
	// Metadata contains the skill's metadata.
	Metadata SkillMetadata `json:"metadata"`
	// Repository is the OCI repository reference for the skill.
	Repository string `json:"repository"`
	// Group is the optional group this skill belongs to.
	Group string `json:"group,omitempty"`
}

// SkillIndex represents a collection of available skills from a remote index.
type SkillIndex struct {
	// Skills is the list of available skills.
	Skills []SkillIndexEntry `json:"skills"`
}

//go:generate mockgen -destination=mocks/mock_path_resolver.go -package=mocks -source=types.go PathResolver Installer

// PathResolver resolves filesystem paths for skill installations.
// It uses string (not client.ClientApp) to avoid importing pkg/client from pkg/skills.
type PathResolver interface {
	// GetSkillPath returns the filesystem path where a skill should be installed.
	GetSkillPath(clientType, skillName string, scope Scope, projectRoot string) (string, error)
	// ListSkillSupportingClients returns all client identifiers that support skills.
	ListSkillSupportingClients() []string
}

// Installer handles filesystem operations for skill installation and removal.
type Installer interface {
	// Extract decompresses a tar.gz OCI layer and writes files to targetDir.
	Extract(layerData []byte, targetDir string, force bool) (*ExtractResult, error)
	// ExtractPlugin is like Extract but preserves the executable bit (cap 0755)
	// so plugin hook scripts keep +x. Used by plugin adapters.
	ExtractPlugin(layerData []byte, targetDir string, force bool) (*ExtractResult, error)
	// Remove safely removes a skill directory.
	Remove(skillDir string) error
}
