// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package lockfile

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// ContentFile is a single file used for contentDigest computation.
type ContentFile struct {
	// Path is the relative path within the skill directory, using either
	// native or slash separators.
	Path string
	// Content is the raw file bytes.
	Content []byte
}

// ContentDigest computes a deterministic SHA-256 dirhash over files.
//
// Algorithm (content-only; file modes and timestamps are ignored):
//  1. Normalize each path to slash-separated form and sort files by path.
//  2. For each file, feed path + "\x00" + sha256(content) + "\n" into a
//     running SHA-256.
//  3. Return "sha256:" + hex(aggregate).
//
// The algorithm is frozen: lock files in the wild pin its output, so any
// change would report every installed skill as drifted. Golden vectors in
// the package tests guard against accidental changes.
//
// Known limitations (accepted, like go.sum's): the digest covers file
// content only — file modes (e.g. an exec-bit flip) are invisible to it,
// and [ContentDigestFromDir] skips symlinks and other non-regular files
// entirely. Trust in the file set's provenance is the Sigstore
// verification layer's job, not this integrity pin's.
func ContentDigest(files []ContentFile) (string, error) {
	if len(files) == 0 {
		return "", fmt.Errorf("content digest requires at least one file")
	}

	normalized := make([]ContentFile, 0, len(files))
	for _, f := range files {
		path := filepath.ToSlash(f.Path)
		for strings.HasPrefix(path, "./") {
			path = strings.TrimPrefix(path, "./")
		}
		if path == "" || path == ".." || strings.HasPrefix(path, "../") || strings.Contains(path, "/../") ||
			strings.HasSuffix(path, "/..") || strings.HasPrefix(path, "/") || hasControlChar(path) {
			return "", fmt.Errorf("invalid content file path %q", f.Path)
		}
		normalized = append(normalized, ContentFile{Path: path, Content: f.Content})
	}
	slices.SortFunc(normalized, func(a, b ContentFile) int { return strings.Compare(a.Path, b.Path) })

	h := sha256.New()
	for _, f := range normalized {
		fileHash := sha256.Sum256(f.Content)
		// Writes to a hash.Hash never fail.
		_, _ = io.WriteString(h, f.Path)
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(fileHash[:])
		_, _ = h.Write([]byte{'\n'})
	}
	return ContentDigestPrefix + hex.EncodeToString(h.Sum(nil)), nil
}

// hasControlChar reports whether s contains a NUL, newline, or other C0/DEL
// control byte. The serialization format used by [ContentDigest] delimits
// fields with NUL and newline bytes; without this check, a Path containing
// those bytes could reproduce the exact byte stream of a different,
// unrelated multi-file tree and collide with its digest.
func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// ContentDigestFromDir walks skillDir and computes the content digest from
// the on-disk file set. The walk is confined to skillDir via [os.Root], so
// symlinks cannot escape it.
//
// exclude lists file paths, relative to skillDir, that are left out of the
// digest (for example files a client adapter generates on top of the
// extracted tree). Paths may use native or slash separators; entries that
// match no file are ignored.
func ContentDigestFromDir(skillDir string, exclude ...string) (string, error) {
	root, err := os.OpenRoot(skillDir)
	if err != nil {
		return "", fmt.Errorf("opening skill directory: %w", err)
	}
	defer func() { _ = root.Close() }()

	skip := make(map[string]struct{}, len(exclude))
	for _, p := range exclude {
		skip[filepath.ToSlash(filepath.Clean(p))] = struct{}{}
	}

	var files []ContentFile
	err = fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		if _, excluded := skip[path]; excluded {
			return nil
		}
		data, err := fs.ReadFile(root.FS(), path)
		if err != nil {
			return fmt.Errorf("reading %q: %w", path, err)
		}
		files = append(files, ContentFile{Path: path, Content: data})
		return nil
	})
	if err != nil {
		return "", err
	}
	return ContentDigest(files)
}
