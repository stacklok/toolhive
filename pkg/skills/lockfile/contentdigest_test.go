// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package lockfile

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Golden vectors freeze the contentDigest algorithm. If these ever need to
// change, every lock file in the wild reports drift — treat a change here as
// a breaking change to the lock file format, not a routine test update.
func TestContentDigestGoldenVectors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		files []ContentFile
		want  string
	}{
		{
			name: "single file",
			files: []ContentFile{
				{Path: "a.txt", Content: []byte("hello world")},
			},
			want: "sha256:79d1b89c9733bc5a3c51bd715612a85ab13add6933cb9aa7cc1ae44fd5d181a3",
		},
		{
			name: "multiple files sorted by path",
			files: []ContentFile{
				{Path: "SKILL.md", Content: []byte("# Skill")},
				{Path: "refs/guide.md", Content: []byte("guide")},
			},
			want: "sha256:9b46342aaebede490f12bf67a5ecb4be507c7684ee5e11a0511b54c701f464bd",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ContentDigest(tt.files)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestContentDigestDeterministicAndOrderIndependent(t *testing.T) {
	t.Parallel()

	a := []ContentFile{
		{Path: "SKILL.md", Content: []byte("# Skill")},
		{Path: "refs/guide.md", Content: []byte("guide")},
	}
	// Same files, different input order: the digest must not depend on
	// caller-supplied ordering.
	b := []ContentFile{
		{Path: "refs/guide.md", Content: []byte("guide")},
		{Path: "SKILL.md", Content: []byte("# Skill")},
	}

	d1, err := ContentDigest(a)
	require.NoError(t, err)
	d2, err := ContentDigest(b)
	require.NoError(t, err)
	assert.Equal(t, d1, d2)
}

func TestContentDigestDiffersOnContentChange(t *testing.T) {
	t.Parallel()

	d1, err := ContentDigest([]ContentFile{{Path: "a.txt", Content: []byte("v1")}})
	require.NoError(t, err)
	d2, err := ContentDigest([]ContentFile{{Path: "a.txt", Content: []byte("v2")}})
	require.NoError(t, err)
	assert.NotEqual(t, d1, d2)
}

func TestContentDigestRejectsEmptyFileSet(t *testing.T) {
	t.Parallel()
	_, err := ContentDigest(nil)
	require.Error(t, err)
}

func TestContentDigestRejectsTraversalPaths(t *testing.T) {
	t.Parallel()

	tests := []string{"..", "../escape.txt", "a/../../escape.txt", "/abs/path.txt"}
	for _, p := range tests {
		t.Run(p, func(t *testing.T) {
			t.Parallel()
			_, err := ContentDigest([]ContentFile{{Path: p, Content: []byte("x")}})
			require.Error(t, err)
		})
	}
}

func TestContentDigestNormalizesDotSlashPrefix(t *testing.T) {
	t.Parallel()

	withPrefix, err := ContentDigest([]ContentFile{{Path: "./a.txt", Content: []byte("hello")}})
	require.NoError(t, err)
	withoutPrefix, err := ContentDigest([]ContentFile{{Path: "a.txt", Content: []byte("hello")}})
	require.NoError(t, err)
	assert.Equal(t, withoutPrefix, withPrefix)
}

func TestContentDigestRejectsControlCharsInPath(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		path string
	}{
		{"embedded NUL", "a\x00b.txt"},
		{"embedded newline", "a\nb.txt"},
		{"embedded DEL", "a\x7fb.txt"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := ContentDigest([]ContentFile{{Path: tt.path, Content: []byte("x")}})
			require.Error(t, err)
		})
	}
}

// TestContentDigestRejectsForgedPathCollision demonstrates the attack the
// control-char rejection closes: the serialization format delimits fields
// with NUL and newline bytes, so without rejecting those bytes in Path, a
// single crafted entry could reproduce the exact byte stream of two
// legitimate, unrelated entries and collide with their digest.
func TestContentDigestRejectsForgedPathCollision(t *testing.T) {
	t.Parallel()

	legit := []ContentFile{
		{Path: "x", Content: []byte("hello world")},
		{Path: "y", Content: []byte("second file content")},
	}
	_, err := ContentDigest(legit)
	require.NoError(t, err)

	xHash := sha256.Sum256([]byte("hello world"))
	forgedPath := "x\x00" + string(xHash[:]) + "\ny"
	_, err = ContentDigest([]ContentFile{{Path: forgedPath, Content: []byte("second file content")}})
	require.Error(t, err, "a path forging another entry's serialized bytes must be rejected, not hashed to a collision")
}

func TestContentDigestNormalizesRepeatedDotSlashPrefix(t *testing.T) {
	t.Parallel()

	repeated, err := ContentDigest([]ContentFile{{Path: "././a.txt", Content: []byte("hello")}})
	require.NoError(t, err)
	single, err := ContentDigest([]ContentFile{{Path: "a.txt", Content: []byte("hello")}})
	require.NoError(t, err)
	assert.Equal(t, single, repeated)
}

func TestContentDigestFromDir(t *testing.T) {
	t.Parallel()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte("# Skill"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "plugin.json"), []byte("{}"), 0o644))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "refs"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "refs", "guide.md"), []byte("guide"), 0o644))

	skill := ContentFile{Path: "SKILL.md", Content: []byte("# Skill")}
	manifest := ContentFile{Path: "plugin.json", Content: []byte("{}")}
	guide := ContentFile{Path: "refs/guide.md", Content: []byte("guide")}

	tests := []struct {
		name    string
		exclude []string
		want    []ContentFile
	}{
		{name: "no exclusions", want: []ContentFile{skill, manifest, guide}},
		{name: "root file excluded", exclude: []string{"plugin.json"}, want: []ContentFile{skill, guide}},
		{name: "nested file excluded", exclude: []string{filepath.Join("refs", "guide.md")}, want: []ContentFile{skill, manifest}},
		{name: "unmatched exclusion ignored", exclude: []string{"mcp_config.json"}, want: []ContentFile{skill, manifest, guide}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ContentDigestFromDir(dir, tt.exclude...)
			require.NoError(t, err)
			want, err := ContentDigest(tt.want)
			require.NoError(t, err)
			assert.Equal(t, want, got)
		})
	}
}

func TestContentDigestFromDirRejectsMissingDir(t *testing.T) {
	t.Parallel()
	_, err := ContentDigestFromDir(filepath.Join(t.TempDir(), "does-not-exist"))
	require.Error(t, err)
}
