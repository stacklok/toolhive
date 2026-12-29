// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package skills

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckHiddenUnicode_Clean(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"empty":                    "",
		"ASCII":                    "# Skill\n\nPlain text.\n",
		"other scripts":            "Türkçe ığüşöç İI, Ελληνικά, 日本語, עברית, العربية\n",
		"emoji with ZWJ":           "\U0001F468\u200d\U0001F469\u200d\U0001F467 \u2764\ufe0f\n",
		"Persian with ZWNJ":        "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645\n",
		"leading byte order mark":  "\ufeff# Skill\n",
		"invalid UTF-8":            "a\xff\xfe\xe2\x80b\n",
		"neighbours of the ranges": "\u061b\u061d\u200a\u2010\u2029\u202f\u205f\u2065\u206a\ufefe\U000DFFFF\U000E0080\n",
	}
	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, checkHiddenUnicode([]byte(content)))
		})
	}
}

func TestCheckHiddenUnicode_EveryCodePoint(t *testing.T) {
	t.Parallel()

	ranges := []struct {
		class    string
		from, to rune
	}{
		{"Unicode tag characters", 0xE0000, 0xE007F},
		{"bidirectional control characters", 0x061C, 0x061C},
		{"bidirectional control characters", 0x200E, 0x200F},
		{"bidirectional control characters", 0x202A, 0x202E},
		{"bidirectional control characters", 0x2066, 0x2069},
		{"zero-width characters", 0x200B, 0x200B},
		{"zero-width characters", 0x2060, 0x2060},
		{"zero-width characters", 0xFEFF, 0xFEFF},
		{"invisible math operators", 0x2061, 0x2064},
	}
	for _, rg := range ranges {
		for r := rg.from; r <= rg.to; r++ {
			findings := checkHiddenUnicode([]byte("a" + string(r)))
			require.Len(t, findings, 1, "%U", r)
			assert.Contains(t, findings[0].Message, rg.class, "%U", r)
		}
	}
}

func TestCheckHiddenUnicode_Finding(t *testing.T) {
	t.Parallel()

	// "é" takes two bytes, so the byte offset differs from the rune index.
	findings := checkHiddenUnicode([]byte("é\nab\u202ec\u202c\n"))
	assert.Equal(t, []Finding{{
		Severity: SeverityWarning,
		Rule:     RuleHiddenUnicode,
		File:     SkillMDFile,
		Line:     2,
		Message: "SKILL.md contains bidirectional control characters (count: 2, first: U+202E at line 2, byte offset 5), " +
			"which can hide instructions from a reviewer",
	}}, findings)
}

func TestCheckHiddenUnicode_OneFindingPerClass(t *testing.T) {
	t.Parallel()

	content := "\ufeff" + strings.Repeat("a\u200b\ufeff\u2063\u202e\U000E0041\n", 1000)
	findings := checkHiddenUnicode([]byte(content))
	require.Len(t, findings, 4)
	for i, want := range []string{
		"Unicode tag characters (count: 1000, first: U+E0041 at line 1,",
		"bidirectional control characters (count: 1000, first: U+202E at line 1,",
		"zero-width characters (count: 2000, first: U+200B at line 1, byte offset 4)",
		"invisible math operators (count: 1000, first: U+2063 at line 1,",
	} {
		assert.Contains(t, findings[i].Message, want)
	}
}

func TestValidateSkillDir_HiddenUnicode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		skillMD   string
		wantLines []int
	}{
		{"body", "---\nname: my-skill\ndescription: test\n---\n# Skill\n\nText\U000E0068\n", []int{7}},
		{"frontmatter", "---\nname: my-skill\ndescription: te\u200bst\n---\n# Skill\n", []int{3}},
		{"byte order mark only", "\ufeff---\nname: my-skill\ndescription: test\n---\n# Skill\n", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			result, err := ValidateSkillDir(makeSkillDir(t, "my-skill", tt.skillMD))
			require.NoError(t, err)
			assert.True(t, result.Valid)
			assert.Empty(t, result.Errors)

			var lines []int
			for _, f := range result.Findings {
				assert.Equal(t, RuleHiddenUnicode, f.Rule)
				lines = append(lines, f.Line)
			}
			assert.Equal(t, tt.wantLines, lines)
			assertLegacyMatchesFindings(t, result, "")
		})
	}
}
