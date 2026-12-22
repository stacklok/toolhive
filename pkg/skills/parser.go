// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package skills

import (
	"bytes"
	"errors"
	"fmt"
	"unicode"

	"github.com/stacklok/toolhive/pkg/yamlutil"
)

// frontmatterDelimiter is the YAML frontmatter delimiter.
var frontmatterDelimiter = []byte("---")

// MaxFrontmatterSize is the maximum size of frontmatter content in bytes.
// This prevents YAML parsing attacks (e.g., billion laughs).
const MaxFrontmatterSize = 64 * 1024 // 64KB

// maxFrontmatterExpandedSize bounds the weight (see yamlutil.CheckExpandedSize)
// of the frontmatter with its YAML aliases expanded. Frontmatter without
// aliases weighs about its own size, so this leaves room for anchors while
// stopping a 64KB document of aliases to one large anchored value from
// decoding into hundreds of megabytes.
const maxFrontmatterExpandedSize = 4 * MaxFrontmatterSize

// MaxDependencies is the maximum number of dependencies allowed per skill.
// This prevents resource exhaustion from malicious or misconfigured skills.
const MaxDependencies = 100

// ErrInvalidFrontmatter indicates that the SKILL.md frontmatter is malformed.
var ErrInvalidFrontmatter = errors.New("invalid frontmatter")

// ParseSkillMD parses a SKILL.md file and extracts frontmatter and body.
func ParseSkillMD(content []byte) (*ParseResult, error) {
	fm, body, bodyLine, err := extractFrontmatter(content)
	if err != nil {
		return nil, err
	}

	requires, err := toDependencies(fm.Requires)
	if err != nil {
		return nil, fmt.Errorf("parsing requires: %w", err)
	}
	requiresMode := toRequiresMode(fm.RequiresMode)

	return &ParseResult{
		Name:          fm.Name,
		Description:   fm.Description,
		Version:       fm.Version,
		AllowedTools:  fm.AllowedTools,
		License:       fm.License,
		Compatibility: fm.Compatibility,
		Metadata:      fm.Metadata,
		Requires:      requires,
		RequiresMode:  requiresMode,
		Body:          body,
		bodyLine:      bodyLine,
	}, nil
}

// extractFrontmatter extracts YAML frontmatter from content.
// Returns the parsed frontmatter, the remaining body content, and the 1-based
// line of content on which the body starts.
func extractFrontmatter(content []byte) (*SkillFrontmatter, []byte, int, error) {
	// Some Windows editors save files with a UTF-8 byte order mark, which
	// TrimSpace does not remove.
	original := bytes.TrimPrefix(content, []byte("\ufeff"))
	content = bytes.TrimSpace(original)

	if !bytes.HasPrefix(content, frontmatterDelimiter) {
		return nil, nil, 0, ErrInvalidFrontmatter
	}

	// Skip opening delimiter and optional newline
	rest := content[len(frontmatterDelimiter):]
	rest = bytes.TrimPrefix(rest, []byte("\n"))

	// Limit the search scope for the closing delimiter to avoid scanning
	// arbitrarily large inputs. Search within MaxFrontmatterSize + delimiter
	// bytes for the closing "---"; if not found, the frontmatter is too large.
	searchLimit := rest
	maxSearch := MaxFrontmatterSize + len(frontmatterDelimiter)
	if len(searchLimit) > maxSearch {
		searchLimit = searchLimit[:maxSearch]
	}

	endIdx := bytes.Index(searchLimit, frontmatterDelimiter)
	if endIdx == -1 {
		if len(rest) > MaxFrontmatterSize {
			return nil, nil, 0, fmt.Errorf("%w: frontmatter exceeds maximum size of %d bytes",
				ErrInvalidFrontmatter, MaxFrontmatterSize)
		}
		return nil, nil, 0, ErrInvalidFrontmatter
	}

	frontmatterBytes := rest[:endIdx]
	body := rest[endIdx+len(frontmatterDelimiter):]
	body = bytes.TrimPrefix(body, []byte("\n"))

	// yaml's alias checks count nodes, not bytes, so bound the expanded size
	// before decoding into Go values.
	if err := yamlutil.CheckExpandedSize(frontmatterBytes, maxFrontmatterExpandedSize); err != nil {
		return nil, nil, 0, fmt.Errorf("%w: %v", ErrInvalidFrontmatter, err)
	}

	// yamlutil.Unmarshal rejects duplicate keys in linear time before
	// decoding; yaml.Unmarshal's own check is quadratic on repeated keys.
	var fm SkillFrontmatter
	if err := yamlutil.Unmarshal(frontmatterBytes, &fm); err != nil {
		return nil, nil, 0, fmt.Errorf("%w: %v", ErrInvalidFrontmatter, err)
	}

	// body is a suffix of the trimmed content, which starts after the leading
	// whitespace that TrimSpace removed from original.
	leading := len(original) - len(bytes.TrimLeftFunc(original, unicode.IsSpace))
	bodyStart := leading + len(content) - len(body)
	bodyLine := bytes.Count(original[:bodyStart], []byte("\n")) + 1

	return &fm, body, bodyLine, nil
}

// toRequiresMode maps the toolhive.requires-mode value. An absent or
// unrecognized value means sibling, so a skill that names a mode this release
// does not know still installs, with its dependencies as separate skills.
func toRequiresMode(value string) RequiresMode {
	if RequiresMode(value) == RequiresModeEmbedded {
		return RequiresModeEmbedded
	}
	return RequiresModeSibling
}

func toDependencies(refs []string) ([]Dependency, error) {
	if len(refs) == 0 {
		return nil, nil
	}

	if len(refs) > MaxDependencies {
		return nil, fmt.Errorf("too many dependencies: %d (max %d)", len(refs), MaxDependencies)
	}

	deps := make([]Dependency, 0, len(refs))
	for _, ref := range refs {
		if ref != "" {
			deps = append(deps, Dependency{Reference: ref})
		}
	}

	return deps, nil
}
