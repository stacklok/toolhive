// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package ignore provides functionality for processing .thvignore files
// to filter bind mount contents using tmpfs overlays.
package ignore

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/adrg/xdg"

	"github.com/stacklok/toolhive/pkg/fileutils"
)

// Processor handles loading and processing ignore patterns
type Processor struct {
	GlobalPatterns  []string
	LocalPatterns   []string
	Config          *Config
	sharedEmptyFile string     // Cached path to a single shared empty file
	artifactsMu     sync.Mutex // Guards sharedEmptyFile and artifactDir
	artifactRoot    string     // Directory under which artifactDir is created
	artifactDir     string     // This processor's private artifact directory, created on first use
}

// Config holds configuration for ignore processing
type Config struct {
	LoadGlobal    bool // Whether to load global ignore patterns
	PrintOverlays bool // Whether to print resolved overlay paths for debugging
}

const ignoreFileName = ".thvignore"

// artifactDirPrefix names each processor's artifact directory, so a leftover
// one can be traced back to the process that created it.
var artifactDirPrefix = fmt.Sprintf("thvignore-%d-", os.Getpid())

// NewProcessor creates a new Processor instance with the given configuration
func NewProcessor(config *Config) *Processor {
	if config == nil {
		config = &Config{
			LoadGlobal:    true,
			PrintOverlays: false,
		}
	}

	return &Processor{
		GlobalPatterns: make([]string, 0),
		LocalPatterns:  make([]string, 0),
		Config:         config,
		artifactRoot:   filepath.Join(xdg.StateHome, "toolhive", "overlays"),
	}
}

// LoadGlobal loads global ignore patterns from ~/.config/toolhive/thvignore
func (p *Processor) LoadGlobal() error {
	// Skip loading global patterns if disabled in config
	if !p.Config.LoadGlobal {
		slog.Debug("Global ignore patterns disabled by configuration")
		return nil
	}

	globalIgnoreFile, err := xdg.ConfigFile("toolhive/thvignore")
	if err != nil {
		slog.Debug("Failed to get XDG config file path", "error", err)
		return nil // Not a fatal error, continue without global patterns
	}

	patterns, err := p.loadIgnoreFile(globalIgnoreFile)
	if err != nil {
		if os.IsNotExist(err) {
			slog.Debug("Global ignore file not found", "path", globalIgnoreFile)
			return nil // Not a fatal error
		}
		return fmt.Errorf("failed to load global ignore file: %w", err)
	}

	p.GlobalPatterns = patterns
	slog.Debug("Loaded global ignore patterns", "count", len(patterns), "path", globalIgnoreFile)
	return nil
}

// LoadLocal loads local ignore patterns from the configured ignore file in the specified directory
func (p *Processor) LoadLocal(sourceDir string) error {
	localIgnoreFile := filepath.Join(sourceDir, ignoreFileName)
	patterns, err := p.loadIgnoreFile(localIgnoreFile)
	if err != nil {
		// ENOTDIR: the mount source is a single file, so it has no ignore file.
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			slog.Debug("Local ignore file not found", "path", localIgnoreFile)
			return nil // Not a fatal error
		}
		if errors.Is(err, fs.ErrPermission) {
			// Fail only when the ignore file is known to exist but cannot be
			// read. When the source directory cannot be searched, whether the
			// file exists is unknown: the container runtime (often root) can
			// still mount the directory, and failing here would break runs
			// that never had an ignore file.
			if _, statErr := os.Lstat(localIgnoreFile); statErr != nil {
				slog.Warn("Cannot look for an ignore file in the mounted directory, skipping it",
					"path", localIgnoreFile, "error", err)
				return nil
			}
		}
		return fmt.Errorf("failed to load local ignore file: %w", err)
	}

	p.LocalPatterns = append(p.LocalPatterns, patterns...)
	slog.Debug("Loaded local ignore patterns", "count", len(patterns), "path", localIgnoreFile)
	return nil
}

// loadIgnoreFile loads patterns from a .gitignore-style file. A malformed
// pattern is an error that names the file and line, so it points at the file
// to fix rather than at the mount being processed.
func (*Processor) loadIgnoreFile(filePath string) ([]string, error) {
	// #nosec G304 - This is intentional as we're reading user-specified ignore files
	file, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := file.Close(); err != nil {
			slog.Warn("Failed to close ignore file", "error", err)
		}
	}()

	var patterns []string
	scanner := bufio.NewScanner(file)

	for lineNo := 1; scanner.Scan(); lineNo++ {
		line := strings.TrimSpace(scanner.Text())

		// Skip empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if err := validatePattern(line); err != nil {
			return nil, fmt.Errorf("%s line %d: invalid ignore pattern %q: %w", filePath, lineNo, line, err)
		}

		patterns = append(patterns, line)
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error reading ignore file: %w", err)
	}

	return patterns, nil
}

// OverlayMount represents a mount that should overlay an ignored path
type OverlayMount struct {
	ContainerPath string // Path in the container to overlay
	HostPath      string // Host path (for bind mounts) or empty (for tmpfs)
	Type          string // "tmpfs" for directories, "bind" for files
}

// GetOverlayMounts returns mounts that should overlay ignored paths
// based on the loaded ignore patterns.
//
// It returns an error when a path an ignore pattern matches cannot be hidden:
// the pattern is malformed, the match cannot be inspected, or the empty file
// or directory that replaces it cannot be created. Mounting the directory
// without that overlay would expose the path the pattern names, so the caller
// must not start the container. Patterns that reach outside the mount, or
// match the mount itself, are still skipped with a warning, and a mount or
// match that does not exist has nothing to hide.
//
// Matching runs as the current user. A path below a subdirectory that user
// cannot read or search is not found, so it gets no overlay and no error.
func (p *Processor) GetOverlayMounts(bindMount, containerPath string) ([]OverlayMount, error) {
	// Combine global and local patterns
	allPatterns := append(slices.Clone(p.GlobalPatterns), p.LocalPatterns...)
	if len(allPatterns) == 0 {
		return nil, nil
	}

	// Matches are confined to the resolved mount root, so resolve it once.
	realRoot, err := filepath.EvalSymlinks(bindMount)
	if errors.Is(err, fs.ErrNotExist) {
		slog.Debug("Mount root does not exist, no ignore overlays needed", "bindMount", bindMount)
		return nil, nil
	}
	if errors.Is(err, fs.ErrPermission) {
		// The mount cannot be searched by this user, so no pattern can be
		// matched; the container runtime may still be able to mount it.
		slog.Warn("Cannot search the mounted directory, skipping ignore patterns",
			"bindMount", bindMount, "error", err)
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to resolve mount %s for ignore patterns: %w", bindMount, err)
	}

	var overlayMounts []OverlayMount
	overlaySet := make(map[string]bool) // To avoid duplicates

	for _, pattern := range allPatterns {
		mounts, err := p.processPattern(bindMount, realRoot, containerPath, pattern, overlaySet)
		if err != nil {
			return nil, err
		}
		overlayMounts = append(overlayMounts, mounts...)
	}

	p.printOverlays(overlayMounts, bindMount, containerPath)
	return overlayMounts, nil
}

// processPattern processes a single ignore pattern and returns overlay mounts
func (p *Processor) processPattern(
	bindMount, realRoot, containerPath, pattern string, overlaySet map[string]bool,
) ([]OverlayMount, error) {
	// A pattern that leaves the mount lexically is rejected before matching, so
	// a line such as "../../*/*" never globs the host filesystem.
	if _, ok := relWithin(bindMount, filepath.Join(bindMount, pattern)); !ok {
		slog.Warn("Skipping ignore pattern that reaches outside the mounted directory",
			"pattern", pattern, "bindMount", bindMount)
		return nil, nil
	}

	matchingPaths, err := p.getMatchingPaths(bindMount, pattern)
	if err != nil {
		return nil, fmt.Errorf("invalid ignore pattern %q: %w", pattern, err)
	}

	var overlayMounts []OverlayMount
	for _, matchPath := range matchingPaths {
		overlay, err := p.createOverlayMount(matchPath, realRoot, containerPath, pattern, overlaySet)
		if err != nil {
			return nil, fmt.Errorf("failed to create overlay for ignore pattern %q: %w", pattern, err)
		}
		if overlay != nil {
			overlayMounts = append(overlayMounts, *overlay)
		}
	}

	return overlayMounts, nil
}

// createOverlayMount creates an overlay mount for a matched path. It returns
// nil and no error for a match that needs no overlay, and an error when the
// match should be hidden but the overlay cannot be set up.
func (p *Processor) createOverlayMount(
	matchPath, realRoot, containerPath, pattern string, overlaySet map[string]bool,
) (*OverlayMount, error) {
	realMatch, relPath, err := resolveWithin(realRoot, matchPath)
	if errors.Is(err, errOutsideMount) {
		slog.Warn("Skipping ignore pattern match outside the mounted directory",
			"pattern", pattern, "matchPath", matchPath)
		return nil, nil
	}
	if err != nil && (errors.Is(err, fs.ErrNotExist) || leadsNowhere(matchPath)) {
		// A dangling symlink, a symlink loop, a link through a regular file, or
		// a path removed since it was matched: there is nothing on the host to
		// hide.
		slog.Debug("Ignore pattern match leads nowhere", "pattern", pattern, "matchPath", matchPath, "error", err)
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to resolve %s: %w", matchPath, err)
	}
	if relPath == "." {
		slog.Warn("Skipping ignore pattern that matches the mounted directory itself", "pattern", pattern)
		return nil, nil
	}

	// relPath is resolved and stays inside the mounted directory. Another mount
	// nested below containerPath can still redirect the result in the container.
	containerOverlayPath := filepath.Join(containerPath, relPath)

	// Skip if we already have this overlay
	if overlaySet[containerOverlayPath] {
		return nil, nil
	}

	// Check if the matched path is a directory or file
	info, err := os.Stat(realMatch)
	if errors.Is(err, fs.ErrNotExist) {
		slog.Debug("Ignore pattern match no longer exists", "pattern", pattern, "path", realMatch)
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to stat %s: %w", realMatch, err)
	}

	// For directories, bind an empty directory over the match; for files, an
	// empty file.
	hostPath, err := func() (string, error) {
		if info.IsDir() {
			return p.createEmptyDirectory()
		}
		return p.createEmptyFile()
	}()
	if err != nil {
		return nil, err
	}
	overlaySet[containerOverlayPath] = true

	slog.Debug("Adding bind overlay for ignored path",
		"pattern", pattern, "containerPath", containerOverlayPath, "hostPath", hostPath, "dir", info.IsDir())
	return &OverlayMount{
		ContainerPath: containerOverlayPath,
		HostPath:      hostPath,
		Type:          "bind",
	}, nil
}

// leadsNowhere reports whether path cannot be followed to anything on the
// host: it does not exist, is a symlink loop, or goes through a regular file.
// Any other failure, such as a permission error, leaves the path unverified.
func leadsNowhere(path string) bool {
	_, err := os.Stat(path)
	return errors.Is(err, fs.ErrNotExist) ||
		errors.Is(err, syscall.ELOOP) ||
		errors.Is(err, syscall.ENOTDIR)
}

// validatePattern returns filepath.ErrBadPattern when filepath.Glob cannot use
// the pattern. filepath.Match(pattern, "") is not enough on its own: it stops
// parsing at the first '*'-delimited chunk that does not match, so a later
// malformed chunk such as the "[/" in "secrets-*[/" goes unreported. Each
// chunk is therefore checked separately; Match always parses a single chunk to
// the end.
func validatePattern(pattern string) error {
	for len(pattern) > 0 {
		var chunk string
		chunk, pattern = nextChunk(pattern)
		if _, err := filepath.Match(chunk, ""); err != nil {
			return err
		}
	}
	return nil
}

// nextChunk skips leading '*' characters, then splits off the text up to the
// next '*' that is neither escaped nor inside a [...] character class. On
// Windows the backslash is the path separator, not an escape.
func nextChunk(pattern string) (chunk, rest string) {
	pattern = strings.TrimLeft(pattern, "*")
	inClass := false
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '\\':
			if filepath.Separator != '\\' && i+1 < len(pattern) {
				i++ // skip the escaped character
			}
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '*':
			if !inClass {
				return pattern[:i], pattern[i:]
			}
		}
	}
	return pattern, ""
}

// escapeGlob escapes the glob metacharacters in a path so filepath.Glob
// matches it literally. On Windows the backslash is the path separator and
// cannot be an escape, so the path is returned unchanged.
func escapeGlob(path string) string {
	if filepath.Separator == '\\' {
		return path
	}
	return strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`).Replace(path)
}

// errOutsideMount reports an ignore pattern match that resolves outside the
// mounted directory.
var errOutsideMount = errors.New("path resolves outside the mounted directory")

// resolveWithin resolves symlinks in matchPath and returns the resolved path
// and its path relative to realRoot, the already resolved mount root. It
// returns errOutsideMount when the match lies outside realRoot. Patterns come
// from a .thvignore inside the mounted directory, so its author must not reach
// beyond it with ".." segments or a symlink. The resolved path is used because
// the container runtime follows symlinks in a mount destination, so a lexical
// path through a symlink could land outside the mount target in the container.
func resolveWithin(realRoot, matchPath string) (string, string, error) {
	realMatch, err := filepath.EvalSymlinks(matchPath)
	if err != nil {
		return "", "", err
	}
	relPath, ok := relWithin(realRoot, realMatch)
	if !ok {
		return "", "", errOutsideMount
	}
	return realMatch, relPath, nil
}

// relWithin returns target relative to dir, and whether target is dir or a
// path below it. The check is lexical.
func relWithin(dir, target string) (string, bool) {
	rel, err := filepath.Rel(dir, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return rel, true
}

// printOverlays prints resolved overlays if requested
func (p *Processor) printOverlays(overlayMounts []OverlayMount, bindMount, containerPath string) {
	if p.Config.PrintOverlays && len(overlayMounts) > 0 {
		slog.Info("Resolved overlays for mount", "bindMount", bindMount, "containerPath", containerPath)
		for _, overlay := range overlayMounts {
			slog.Info("Overlay mount", "containerPath", overlay.ContainerPath, "hostPath", overlay.HostPath)
		}
	}
}

// createEmptyFile returns a path to a shared empty file for bind mounting
func (p *Processor) createEmptyFile() (string, error) {
	p.artifactsMu.Lock()
	defer p.artifactsMu.Unlock()

	// Return cached shared empty file if it exists
	if p.sharedEmptyFile != "" {
		// Verify the file still exists
		if _, err := os.Lstat(p.sharedEmptyFile); err == nil {
			return p.sharedEmptyFile, nil
		}
		// File was deleted, clear the cache
		p.sharedEmptyFile = ""
	}

	artifactDir, err := p.ensureArtifactDir()
	if err != nil {
		return "", err
	}

	// Create a new shared empty file
	tmpFile, err := os.CreateTemp(artifactDir, "file-*")
	if err != nil {
		return "", fmt.Errorf("failed to create shared empty file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return "", fmt.Errorf("failed to close shared empty file: %w", err)
	}

	// Cache the path for reuse
	p.sharedEmptyFile = tmpFile.Name()
	slog.Debug("Created shared empty file for bind mounting", "path", p.sharedEmptyFile)

	return p.sharedEmptyFile, nil
}

// createEmptyDirectory creates an empty directory for bind mounting
func (p *Processor) createEmptyDirectory() (string, error) {
	p.artifactsMu.Lock()
	defer p.artifactsMu.Unlock()

	artifactDir, err := p.ensureArtifactDir()
	if err != nil {
		return "", err
	}

	// Create a unique empty directory
	emptyDir, err := os.MkdirTemp(artifactDir, "dir-*")
	if err != nil {
		return "", fmt.Errorf("failed to create empty directory: %w", err)
	}

	slog.Debug("Created empty directory for bind mounting", "path", emptyDir)
	return emptyDir, nil
}

// Cleanup removes all overlay artifacts (shared empty file and directories)
func (p *Processor) Cleanup() error {
	p.artifactsMu.Lock()
	defer p.artifactsMu.Unlock()

	p.sharedEmptyFile = ""
	if p.artifactDir == "" {
		return nil
	}

	artifactDir := p.artifactDir
	p.artifactDir = ""
	if err := os.RemoveAll(artifactDir); err != nil {
		return fmt.Errorf("failed to remove overlay artifacts: %w", err)
	}
	slog.Debug("Cleaned up overlay artifacts", "path", artifactDir)
	return nil
}

// ensureArtifactDir returns this processor's artifact directory, creating it
// on first use. The caller must hold artifactsMu.
//
// The container runtime resolves symlinks in a bind mount source each time the
// container starts, including restarts it does on its own, so the placeholders
// live in a directory that only the current user can modify, below the user's
// state directory rather than the shared temp directory (see
// fileutils.MkdirPrivateTemp).
func (p *Processor) ensureArtifactDir() (string, error) {
	if p.artifactDir != "" {
		return p.artifactDir, nil
	}

	dir, err := fileutils.MkdirPrivateTemp(p.artifactRoot, artifactDirPrefix)
	if err != nil {
		return "", fmt.Errorf("failed to create overlay artifact directory: %w", err)
	}
	p.artifactDir = dir
	return dir, nil
}

// getMatchingPaths returns all paths that match the given pattern in the
// directory. It returns an error only for a malformed pattern.
func (*Processor) getMatchingPaths(dir, pattern string) ([]string, error) {
	var matchingPaths []string

	// Handle directory patterns (ending with /)
	if strings.HasSuffix(pattern, "/") {
		dirPattern := strings.TrimSuffix(pattern, "/")
		targetPath := filepath.Join(dir, dirPattern)
		if info, err := os.Stat(targetPath); err == nil && info.IsDir() {
			return []string{targetPath}, nil
		}
		// Literal directory did not match; glob the trimmed pattern but keep
		// only directories, since a trailing slash marks a directory-only
		// pattern. This lets wildcard directory patterns such as "secrets-*/"
		// or "*.egg-info/" match their directories.
		matches, err := filepath.Glob(filepath.Join(escapeGlob(dir), dirPattern))
		if err != nil {
			return nil, err
		}
		for _, match := range matches {
			if info, err := os.Stat(match); err == nil && info.IsDir() {
				matchingPaths = append(matchingPaths, match)
			}
		}
		return matchingPaths, nil
	}

	// Handle direct file/directory matches
	targetPath := filepath.Join(dir, pattern)
	if _, err := os.Stat(targetPath); err == nil {
		matchingPaths = append(matchingPaths, targetPath)
		return matchingPaths, nil
	}

	// Handle glob patterns
	return filepath.Glob(filepath.Join(escapeGlob(dir), pattern))
}
