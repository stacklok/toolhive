// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package skills

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/stacklok/toolhive/pkg/yamlutil"
)

func TestParseSkillMD(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		content    string
		wantResult *ParseResult
		wantErr    string
	}{
		{
			name: "minimal frontmatter",
			content: `---
name: my-skill
description: A test skill
---
# My Skill

Some body content.
`,
			wantResult: &ParseResult{
				Name:        "my-skill",
				Description: "A test skill",
				Body:        []byte("# My Skill\n\nSome body content."),
			},
		},
		{
			name: "full frontmatter",
			content: `---
name: my-skill
description: A comprehensive test skill
version: 1.2.3
allowed-tools: Read Glob Grep
license: Apache-2.0
compatibility: claude
metadata:
  author: test-author
  category: testing
---
# My Skill
`,
			wantResult: &ParseResult{
				Name:          "my-skill",
				Description:   "A comprehensive test skill",
				Version:       "1.2.3",
				AllowedTools:  []string{"Read", "Glob", "Grep"},
				License:       "Apache-2.0",
				Compatibility: "claude",
				Metadata: map[string]string{
					"author":   "test-author",
					"category": "testing",
				},
				Body: []byte("# My Skill"),
			},
		},
		{
			name: "allowed-tools space-delimited",
			content: `---
name: space-tools
description: test
allowed-tools: Read Glob Grep Bash
---
`,
			wantResult: &ParseResult{
				Name:         "space-tools",
				Description:  "test",
				AllowedTools: []string{"Read", "Glob", "Grep", "Bash"},
				Body:         []byte(""),
			},
		},
		{
			name: "allowed-tools comma-delimited",
			content: `---
name: comma-tools
description: test
allowed-tools: Read, Glob, Grep
---
`,
			wantResult: &ParseResult{
				Name:         "comma-tools",
				Description:  "test",
				AllowedTools: []string{"Read", "Glob", "Grep"},
				Body:         []byte(""),
			},
		},
		{
			name: "allowed-tools yaml array",
			content: `---
name: array-tools
description: test
allowed-tools:
  - Read
  - Glob
  - Grep
---
`,
			wantResult: &ParseResult{
				Name:         "array-tools",
				Description:  "test",
				AllowedTools: []string{"Read", "Glob", "Grep"},
				Body:         []byte(""),
			},
		},
		{
			name: "allowed-tools empty string",
			content: `---
name: no-tools
description: test
allowed-tools: ""
---
`,
			wantResult: &ParseResult{
				Name:        "no-tools",
				Description: "test",
				Body:        []byte(""),
			},
		},
		{
			name: "dependencies as yaml array",
			content: `---
name: with-deps
description: test
toolhive.requires:
  - ghcr.io/org/skill-a:v1.0.0
  - ghcr.io/org/skill-b:latest
---
`,
			wantResult: &ParseResult{
				Name:        "with-deps",
				Description: "test",
				Requires: []Dependency{
					{Reference: "ghcr.io/org/skill-a:v1.0.0"},
					{Reference: "ghcr.io/org/skill-b:latest"},
				},
				Body: []byte(""),
			},
		},
		{
			name: "dependencies as newline-delimited string",
			content: `---
name: deps-string
description: test
toolhive.requires: |
  ghcr.io/org/skill-a:v1.0.0
  ghcr.io/org/skill-b:latest
---
`,
			wantResult: &ParseResult{
				Name:        "deps-string",
				Description: "test",
				Requires: []Dependency{
					{Reference: "ghcr.io/org/skill-a:v1.0.0"},
					{Reference: "ghcr.io/org/skill-b:latest"},
				},
				Body: []byte(""),
			},
		},
		{
			name:    "missing opening delimiter",
			content: "name: my-skill\n---\n",
			wantErr: "invalid frontmatter",
		},
		{
			name:    "missing closing delimiter",
			content: "---\nname: my-skill\n",
			wantErr: "invalid frontmatter",
		},
		{
			name:    "empty content",
			content: "",
			wantErr: "invalid frontmatter",
		},
		{
			name:    "invalid yaml",
			content: "---\n: : invalid\n---\n",
			wantErr: "invalid frontmatter",
		},
		{
			// OSS-Fuzz 4870994700075008: a merge key next to a mapping-valued
			// key panicked gopkg.in/yaml.v3 with "hash of unhashable type".
			name:    "merge key beside unhashable mapping key",
			content: "---\n? {a: b}\n: c\n<<: {name: x}\n---\n",
			wantErr: "invalid frontmatter",
		},
		{
			name: "no body",
			content: `---
name: no-body
description: test
---`,
			wantResult: &ParseResult{
				Name:        "no-body",
				Description: "test",
				Body:        []byte(""),
			},
		},
		{
			name: "no metadata means no requires",
			content: `---
name: simple
description: test
---
`,
			wantResult: &ParseResult{
				Name:        "simple",
				Description: "test",
				Body:        []byte(""),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			result, err := ParseSkillMD([]byte(tt.content))

			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				return
			}

			require.NoError(t, err)
			require.NotNil(t, result)
			assert.Equal(t, tt.wantResult.Name, result.Name)
			assert.Equal(t, tt.wantResult.Description, result.Description)
			assert.Equal(t, tt.wantResult.Version, result.Version)
			assert.Equal(t, tt.wantResult.AllowedTools, result.AllowedTools)
			assert.Equal(t, tt.wantResult.License, result.License)
			assert.Equal(t, tt.wantResult.Compatibility, result.Compatibility)
			assert.Equal(t, tt.wantResult.Body, result.Body)

			if tt.wantResult.Metadata != nil {
				assert.Equal(t, tt.wantResult.Metadata, result.Metadata)
			}
			if tt.wantResult.Requires != nil {
				assert.Equal(t, tt.wantResult.Requires, result.Requires)
			} else {
				assert.Nil(t, result.Requires)
			}
		})
	}
}

func TestParseSkillMD_FrontmatterSizeLimit(t *testing.T) {
	t.Parallel()

	t.Run("exceeds maximum size", func(t *testing.T) {
		t.Parallel()

		// Create frontmatter larger than MaxFrontmatterSize (64KB)
		largeValue := make([]byte, MaxFrontmatterSize+1)
		for i := range largeValue {
			largeValue[i] = 'a'
		}
		content := fmt.Sprintf("---\nname: %s\n---\n", string(largeValue))

		_, err := ParseSkillMD([]byte(content))
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrInvalidFrontmatter)
		assert.Contains(t, err.Error(), "exceeds maximum size")
	})

	t.Run("at maximum size boundary", func(t *testing.T) {
		t.Parallel()

		// Create frontmatter exactly at MaxFrontmatterSize
		prefix := "name: boundary-test\ndescription: test\nmetadata:\n  padding: "
		padSize := MaxFrontmatterSize - len(prefix) - 1 // -1 for trailing newline
		padding := make([]byte, padSize)
		for i := range padding {
			padding[i] = 'x'
		}
		content := fmt.Sprintf("---\n%s%s\n---\nbody\n", prefix, string(padding))

		result, err := ParseSkillMD([]byte(content))
		require.NoError(t, err)
		assert.Equal(t, "boundary-test", result.Name)
	})
}

func TestParseSkillMD_AliasExpansionLimit(t *testing.T) {
	t.Parallel()

	big := strings.Repeat("a", 30000)
	refs := "[" + strings.TrimSuffix(strings.Repeat("*a, ", 600), ", ") + "]"

	tests := []struct {
		name        string
		frontmatter string
		wantTools   []string
		wantErr     bool
	}{
		{
			// The merge key makes the decoder build every top-level key as a
			// Go value. The nested key is a sequence of aliases, which it
			// reports in an "invalid map key" error. Unbounded, this input
			// made an 18MB error string.
			name: "aliases to a large anchor in a nested key",
			frontmatter: "name: x\ndescription: d\nx: &a " + big +
				"\n<<: {}\n? {? {? " + refs + " : v} : v}\n: v",
			wantErr: true,
		},
		{
			name:        "aliases within the limit",
			frontmatter: "name: x\ndescription: d\nx: &t Read\nallowed-tools: [*t, *t, Glob]",
			wantTools:   []string{"Read", "Read", "Glob"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			result, err := ParseSkillMD([]byte("---\n" + tt.frontmatter + "\n---\nbody\n"))
			if tt.wantErr {
				require.ErrorIs(t, err, ErrInvalidFrontmatter)
				assert.Contains(t, err.Error(), "aliases expanded")
				assert.Less(t, len(err.Error()), 1024)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantTools, []string(result.AllowedTools))
		})
	}
}

func TestParseSkillMD_DependencyLimit(t *testing.T) {
	t.Parallel()

	t.Run("exceeds maximum dependencies", func(t *testing.T) {
		t.Parallel()

		var refs []string
		for i := range MaxDependencies + 1 {
			refs = append(refs, fmt.Sprintf("  - ghcr.io/org/skill-%d:v1.0.0", i))
		}

		content := fmt.Sprintf("---\nname: too-many-deps\ndescription: test\ntoolhive.requires:\n%s\n---\n",
			strings.Join(refs, "\n"))

		_, err := ParseSkillMD([]byte(content))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "too many dependencies")
	})

	t.Run("at maximum dependencies", func(t *testing.T) {
		t.Parallel()

		var refs []string
		for i := range MaxDependencies {
			refs = append(refs, fmt.Sprintf("  - ghcr.io/org/skill-%d:v1.0.0", i))
		}

		content := fmt.Sprintf("---\nname: max-deps\ndescription: test\ntoolhive.requires:\n%s\n---\n",
			strings.Join(refs, "\n"))

		result, err := ParseSkillMD([]byte(content))
		require.NoError(t, err)
		assert.Len(t, result.Requires, MaxDependencies)
	})
}

func TestStringOrSlice_UnmarshalYAML(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		yaml    string
		want    []string
		wantErr bool
	}{
		{
			name: "space-delimited string",
			yaml: "tools: Read Glob Grep",
			want: []string{"Read", "Glob", "Grep"},
		},
		{
			name: "comma-delimited string",
			yaml: "tools: Read, Glob, Grep",
			want: []string{"Read", "Glob", "Grep"},
		},
		{
			name: "yaml array",
			yaml: "tools:\n  - Read\n  - Glob",
			want: []string{"Read", "Glob"},
		},
		{
			name: "single tool",
			yaml: "tools: Read",
			want: []string{"Read"},
		},
		{
			name: "empty string",
			yaml: `tools: ""`,
			want: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var target struct {
				Tools StringOrSlice `yaml:"tools"`
			}
			err := yaml.Unmarshal([]byte(tt.yaml), &target)

			if tt.wantErr {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, StringOrSlice(tt.want), target.Tools)
		})
	}
}

func TestParseSkillMD_DuplicateKeys(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		fm      string
		wantErr string
	}{
		{
			name:    "duplicate top-level key",
			fm:      "name: a\ndescription: d\nname: b\n",
			wantErr: `line 3: mapping key "name" already defined at line 1`,
		},
		{
			name:    "duplicate key in nested mapping",
			fm:      "name: a\nmetadata:\n  k: v\n  k: w\n",
			wantErr: `line 4: mapping key "k" already defined at line 3`,
		},
		{
			name:    "duplicate key in unknown field",
			fm:      "name: a\nextra: {x: 1, x: 2}\n",
			wantErr: `mapping key "x" already defined`,
		},
		{
			name:    "duplicate key in anchored mapping",
			fm:      "base: &b {x: 1, x: 2}\nmetadata: *b\n",
			wantErr: `mapping key "x" already defined`,
		},
		{
			// A frontmatter of nothing but repeated keys used to take tens of
			// seconds (quadratic duplicate-key reporting in the yaml decoder).
			name:    "many repeated top-level keys under key cap",
			fm:      strings.Repeat("a: \n", yamlutil.MaxMappingKeys),
			wantErr: `mapping key "a" already defined`,
		},
		{
			name:    "many repeated top-level keys at size limit",
			fm:      strings.Repeat("a: \n", (MaxFrontmatterSize-8)/4),
			wantErr: fmt.Sprintf("mapping has more than %d keys", yamlutil.MaxMappingKeys),
		},
		{
			name:    "many repeated flow keys at size limit",
			fm:      "metadata: {" + strings.Repeat("a: ,", (MaxFrontmatterSize-16)/4) + "}\n",
			wantErr: fmt.Sprintf("mapping has more than %d keys", yamlutil.MaxMappingKeys),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := ParseSkillMD([]byte("---\n" + tt.fm + "---\n"))
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrInvalidFrontmatter)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestParseSkillMD_MergeKeysStillWork(t *testing.T) {
	t.Parallel()

	content := "---\nbase: &b {author: x, team: y}\nname: s\ndescription: d\nmetadata:\n  <<: *b\n  team: z\n---\n"
	result, err := ParseSkillMD([]byte(content))
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"author": "x", "team": "z"}, result.Metadata)
}

func TestParseSkillMD_RequiresMode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		line string
		want RequiresMode
	}{
		{name: "absent defaults to sibling", line: "", want: RequiresModeSibling},
		{name: "explicit sibling", line: "toolhive.requires-mode: sibling\n", want: RequiresModeSibling},
		{name: "embedded", line: "toolhive.requires-mode: embedded\n", want: RequiresModeEmbedded},
		// A mode this release does not know installs as separate skills.
		{name: "unknown value", line: "toolhive.requires-mode: nested\n", want: RequiresModeSibling},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			content := "---\nname: my-skill\ndescription: A test skill\n" + tt.line + "---\n# My Skill\n"
			result, err := ParseSkillMD([]byte(content))
			require.NoError(t, err)
			assert.Equal(t, tt.want, result.RequiresMode)
		})
	}
}

func TestParseSkillMD_UTF8BOM(t *testing.T) {
	t.Parallel()

	content := "\ufeff---\nname: my-skill\ndescription: A skill\n---\n# Body\n"

	result, err := ParseSkillMD([]byte(content))
	require.NoError(t, err)
	assert.Equal(t, "my-skill", result.Name)
	assert.Equal(t, "# Body", string(result.Body))
	assert.Equal(t, 5, result.bodyLine)
}
