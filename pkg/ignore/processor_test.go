// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package ignore

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/adrg/xdg"
	"github.com/stretchr/testify/require"
)

// newTestProcessor returns a processor that keeps its overlay artifacts below
// a temporary directory instead of the user's state directory.
func newTestProcessor(t *testing.T, config *Config) *Processor {
	t.Helper()
	processor := NewProcessor(config)
	processor.artifactRoot = filepath.Join(t.TempDir(), "toolhive", "overlays")
	return processor
}

func TestNewProcessor(t *testing.T) {
	t.Parallel()
	processor := NewProcessor(&Config{
		LoadGlobal:    true,
		PrintOverlays: false,
	})
	if processor == nil {
		t.Error("NewProcessor should return a non-nil processor")
		return
	}
	if len(processor.GlobalPatterns) != 0 {
		t.Error("GlobalPatterns should be empty initially")
	}
	if len(processor.LocalPatterns) != 0 {
		t.Error("LocalPatterns should be empty initially")
	}
	require.Equal(t, filepath.Join(xdg.StateHome, "toolhive", "overlays"), processor.artifactRoot,
		"overlay artifacts must live in the user's state directory, not the shared temp directory")
}

func TestLoadIgnoreFile(t *testing.T) {
	t.Parallel()
	testCases := []struct {
		name          string
		fileContent   string
		expectedCount int
		expectError   bool
	}{
		{
			name: "valid ignore file",
			fileContent: `# This is a comment
.ssh/
*.bak
.env

# Another comment
node_modules/`,
			expectedCount: 4,
			expectError:   false,
		},
		{
			name:          "empty file",
			fileContent:   "",
			expectedCount: 0,
			expectError:   false,
		},
		{
			name: "only comments and empty lines",
			fileContent: `# Comment 1

# Comment 2

`,
			expectedCount: 0,
			expectError:   false,
		},
		{
			name: "mixed content",
			fileContent: `.git/
# Ignore logs
*.log

temp/
# End`,
			expectedCount: 3,
			expectError:   false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// Create temporary file
			tmpDir := t.TempDir()
			ignoreFile := filepath.Join(tmpDir, ".thvignore")

			err := os.WriteFile(ignoreFile, []byte(tc.fileContent), 0644)
			if err != nil {
				t.Fatalf("Failed to create test file: %v", err)
			}

			processor := NewProcessor(&Config{
				LoadGlobal:    true,
				PrintOverlays: false,
			})
			patterns, err := processor.loadIgnoreFile(ignoreFile)

			if tc.expectError {
				if err == nil {
					t.Error("Expected error but got nil")
				}
			} else {
				if err != nil {
					t.Errorf("Expected no error but got: %v", err)
				}
				if len(patterns) != tc.expectedCount {
					t.Errorf("Expected %d patterns, but got %d", tc.expectedCount, len(patterns))
				}
			}
		})
	}
}

func TestLoadLocal(t *testing.T) {
	t.Parallel()
	testCases := []struct {
		name          string
		createFile    bool
		fileContent   string
		expectedCount int
		expectError   bool
	}{
		{
			name:          "file exists",
			createFile:    true,
			fileContent:   ".ssh/\n*.env\nnode_modules/",
			expectedCount: 3,
			expectError:   false,
		},
		{
			name:          "file does not exist",
			createFile:    false,
			expectedCount: 0,
			expectError:   false, // Should not error, just no patterns
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()

			if tc.createFile {
				ignoreFile := filepath.Join(tmpDir, ".thvignore")
				err := os.WriteFile(ignoreFile, []byte(tc.fileContent), 0644)
				if err != nil {
					t.Fatalf("Failed to create test file: %v", err)
				}
			}

			processor := NewProcessor(&Config{
				LoadGlobal:    true,
				PrintOverlays: false,
			})
			err := processor.LoadLocal(tmpDir)

			if tc.expectError {
				if err == nil {
					t.Error("Expected error but got nil")
				}
			} else {
				if err != nil {
					t.Errorf("Expected no error but got: %v", err)
				}
				if len(processor.LocalPatterns) != tc.expectedCount {
					t.Errorf("Expected %d patterns, but got %d", tc.expectedCount, len(processor.LocalPatterns))
				}
			}
		})
	}
}

func TestGetMatchingPaths(t *testing.T) {
	t.Parallel()
	// Create test directory structure
	tmpDir := t.TempDir()

	// Create test files and directories
	sshDir := filepath.Join(tmpDir, ".ssh")
	err := os.Mkdir(sshDir, 0755)
	if err != nil {
		t.Fatalf("Failed to create .ssh directory: %v", err)
	}

	envFile := filepath.Join(tmpDir, ".env")
	err = os.WriteFile(envFile, []byte("TEST=value"), 0644)
	if err != nil {
		t.Fatalf("Failed to create .env file: %v", err)
	}

	backupFile := filepath.Join(tmpDir, "data.bak")
	err = os.WriteFile(backupFile, []byte("backup"), 0644)
	if err != nil {
		t.Fatalf("Failed to create backup file: %v", err)
	}

	processor := NewProcessor(&Config{
		LoadGlobal:    true,
		PrintOverlays: false,
	})

	testCases := []struct {
		name     string
		pattern  string
		expected bool
	}{
		{
			name:     "directory pattern matches",
			pattern:  ".ssh/",
			expected: true,
		},
		{
			name:     "file pattern matches",
			pattern:  ".env",
			expected: true,
		},
		{
			name:     "glob pattern matches",
			pattern:  "*.bak",
			expected: true,
		},
		{
			name:     "pattern does not match",
			pattern:  "nonexistent",
			expected: false,
		},
		{
			name:     "directory without slash",
			pattern:  ".ssh",
			expected: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			paths, err := processor.getMatchingPaths(tmpDir, tc.pattern)
			require.NoError(t, err)
			result := len(paths) > 0
			if result != tc.expected {
				t.Errorf("Expected pattern '%s' to match: %v, but got: %v", tc.pattern, tc.expected, result)
			}
		})
	}
}

func TestGetOverlayMounts(t *testing.T) {
	t.Parallel()
	// Create test directory structure
	tmpDir := t.TempDir()

	// Create test files and directories
	sshDir := filepath.Join(tmpDir, ".ssh")
	err := os.Mkdir(sshDir, 0755)
	if err != nil {
		t.Fatalf("Failed to create .ssh directory: %v", err)
	}

	envFile := filepath.Join(tmpDir, ".env")
	err = os.WriteFile(envFile, []byte("TEST=value"), 0644)
	if err != nil {
		t.Fatalf("Failed to create .env file: %v", err)
	}

	processor := newTestProcessor(t, &Config{
		LoadGlobal:    true,
		PrintOverlays: false,
	})
	processor.GlobalPatterns = []string{"node_modules/", ".DS_Store"}
	processor.LocalPatterns = []string{".ssh/", ".env"}

	overlayMounts, err := processor.GetOverlayMounts(tmpDir, "/app")
	require.NoError(t, err)

	// Should get overlays for patterns that match existing files/dirs
	if len(overlayMounts) != 2 {
		t.Errorf("Expected 2 overlay mounts, but got %d", len(overlayMounts))
	}

	// Check that all mounts are bind mounts (no more tmpfs)
	for _, mount := range overlayMounts {
		if mount.Type != "bind" {
			t.Errorf("Expected all mounts to be 'bind' type, but got '%s' for %s", mount.Type, mount.ContainerPath)
		}
		if mount.HostPath == "" {
			t.Errorf("Expected non-empty HostPath for bind mount at %s", mount.ContainerPath)
		}

		// Verify that host paths exist
		if _, err := os.Stat(mount.HostPath); err != nil {
			t.Errorf("Host path %s does not exist: %v", mount.HostPath, err)
		}
	}

	// Check specific mounts
	foundSSH := false
	foundEnv := false
	for _, mount := range overlayMounts {
		if mount.ContainerPath == "/app/.ssh" {
			foundSSH = true
			// Verify it's an empty directory
			info, err := os.Stat(mount.HostPath)
			if err != nil {
				t.Errorf("Failed to stat SSH overlay directory: %v", err)
			} else if !info.IsDir() {
				t.Errorf("Expected SSH overlay to be a directory")
			}
		}
		if mount.ContainerPath == "/app/.env" {
			foundEnv = true
			// Verify it's an empty file
			info, err := os.Stat(mount.HostPath)
			if err != nil {
				t.Errorf("Failed to stat env overlay file: %v", err)
			} else if info.IsDir() {
				t.Errorf("Expected env overlay to be a file, not a directory")
			} else if info.Size() != 0 {
				t.Errorf("Expected env overlay file to be empty, but size is %d", info.Size())
			}
		}
	}

	if !foundSSH {
		t.Error("Expected to find overlay mount for /app/.ssh")
	}
	if !foundEnv {
		t.Error("Expected to find overlay mount for /app/.env")
	}

	// Clean up processor artifacts
	if err := processor.Cleanup(); err != nil {
		t.Errorf("Failed to cleanup processor: %v", err)
	}
}

func TestGetOverlayMountsConfinedToMount(t *testing.T) {
	t.Parallel()

	// Layout:
	//   root/ws/sub/secret        inside the mount
	//   root/ws/alias -> sub      symlink that stays inside the mount
	//   root/ws/link  -> outside  symlink that leaves the mount
	//   root/outside/secret       outside the mount
	root := t.TempDir()
	ws := filepath.Join(root, "ws")
	outside := filepath.Join(root, "outside")
	require.NoError(t, os.MkdirAll(filepath.Join(ws, "sub"), 0o750))
	require.NoError(t, os.MkdirAll(outside, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(ws, "sub", "secret"), nil, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(outside, "secret"), nil, 0o600))
	// A regular file whose name also matches s*; wildcard directory patterns must skip it.
	require.NoError(t, os.WriteFile(filepath.Join(ws, "subfile"), nil, 0o600))
	require.NoError(t, os.Symlink("sub", filepath.Join(ws, "alias")))
	require.NoError(t, os.Symlink(outside, filepath.Join(ws, "link")))
	require.NoError(t, os.Symlink("missing", filepath.Join(ws, "dangling")))

	testCases := []struct {
		name     string
		pattern  string
		expected []string
	}{
		{name: "path inside the mount", pattern: "sub/secret", expected: []string{"/app/sub/secret"}},
		{name: "symlink inside the mount maps to its target", pattern: "alias/secret", expected: []string{"/app/sub/secret"}},
		{name: "parent directory", pattern: "..", expected: nil},
		{name: "mount root", pattern: ".", expected: nil},
		{name: "mount root through a subdirectory", pattern: "sub/..", expected: nil},
		{name: "dangling symlink inside the mount", pattern: "dangling", expected: nil},
		{name: "sibling directory", pattern: "../outside", expected: nil},
		{name: "file beyond the mount", pattern: "../outside/secret", expected: nil},
		{name: "directory pattern beyond the mount", pattern: "../outside/", expected: nil},
		{name: "glob beyond the mount", pattern: "../out*", expected: nil},
		{name: "wildcard directory pattern skips files", pattern: "s*/", expected: []string{"/app/sub"}},
		{name: "wildcard directory pattern through a symlink inside the mount", pattern: "ali*/", expected: []string{"/app/sub"}},
		{name: "wildcard directory pattern through a symlink leaving the mount", pattern: "lin*/", expected: nil},
		{name: "wildcard directory pattern beyond the mount", pattern: "../out*/", expected: nil},
		{name: "deep traversal clamped at root", pattern: "../../../../../../../../../../../../" + outside, expected: nil},
		{name: "symlink leaving the mount", pattern: "link", expected: nil},
		{name: "path through a symlink leaving the mount", pattern: "link/secret", expected: nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			processor := newTestProcessor(t, &Config{})
			t.Cleanup(func() { _ = processor.Cleanup() })
			processor.LocalPatterns = []string{tc.pattern}

			mounts, err := processor.GetOverlayMounts(ws, "/app")
			require.NoError(t, err)
			var got []string
			for _, m := range mounts {
				got = append(got, m.ContainerPath)
			}
			require.Equal(t, tc.expected, got)
		})
	}
}

func TestResolveWithin(t *testing.T) {
	t.Parallel()

	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	inside := filepath.Join(root, "ws")
	require.NoError(t, os.Mkdir(inside, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(inside, "file"), nil, 0o600))
	require.NoError(t, os.Symlink("missing", filepath.Join(inside, "dangling")))
	require.NoError(t, os.Symlink(root, filepath.Join(inside, "up")))

	testCases := []struct {
		name      string
		matchPath string
		wantReal  string
		wantRel   string
		wantErr   error
	}{
		{name: "match inside the mount", matchPath: filepath.Join(inside, "file"),
			wantReal: filepath.Join(inside, "file"), wantRel: "file"},
		{name: "mount root itself", matchPath: inside, wantReal: inside, wantRel: "."},
		{name: "symlink out of the mount", matchPath: filepath.Join(inside, "up"), wantErr: errOutsideMount},
		{name: "dangling symlink", matchPath: filepath.Join(inside, "dangling"), wantErr: os.ErrNotExist},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			realMatch, rel, err := resolveWithin(inside, tc.matchPath)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.wantReal, realMatch)
			require.Equal(t, tc.wantRel, rel)
		})
	}
}

func TestGetOverlayMountsMissingMount(t *testing.T) {
	t.Parallel()
	processor := NewProcessor(&Config{})
	processor.LocalPatterns = []string{"file"}
	mounts, err := processor.GetOverlayMounts(filepath.Join(t.TempDir(), "missing"), "/app")
	require.NoError(t, err)
	require.Empty(t, mounts)
}

func TestRelWithin(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name    string
		dir     string
		target  string
		wantRel string
		wantOK  bool
	}{
		{name: "child", dir: "/app", target: "/app/a/b", wantRel: "a/b", wantOK: true},
		{name: "same directory", dir: "/app", target: "/app", wantRel: ".", wantOK: true},
		{name: "name starting with dots", dir: "/app", target: "/app/..hidden", wantRel: "..hidden", wantOK: true},
		{name: "parent", dir: "/app", target: "/"},
		{name: "sibling", dir: "/app", target: "/apple"},
		{name: "relative target against absolute dir", dir: "/app", target: "app/x"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rel, ok := relWithin(tc.dir, tc.target)
			require.Equal(t, tc.wantOK, ok)
			require.Equal(t, tc.wantRel, rel)
		})
	}
}

func TestProcessorCleanup(t *testing.T) {
	t.Parallel()
	// Create test directory structure
	tmpDir := t.TempDir()

	// Create test files and directories
	sshDir := filepath.Join(tmpDir, ".ssh")
	err := os.Mkdir(sshDir, 0755)
	if err != nil {
		t.Fatalf("Failed to create .ssh directory: %v", err)
	}

	envFile := filepath.Join(tmpDir, ".env")
	err = os.WriteFile(envFile, []byte("TEST=value"), 0644)
	if err != nil {
		t.Fatalf("Failed to create .env file: %v", err)
	}

	processor := newTestProcessor(t, &Config{
		LoadGlobal:    true,
		PrintOverlays: false,
	})
	processor.LocalPatterns = []string{".ssh/", ".env"}

	// Generate overlay mounts (which creates artifacts)
	overlayMounts, err := processor.GetOverlayMounts(tmpDir, "/app")
	require.NoError(t, err)

	// Collect artifact paths for verification
	var artifactPaths []string
	for _, mount := range overlayMounts {
		if mount.HostPath != "" {
			artifactPaths = append(artifactPaths, mount.HostPath)
		}
	}

	// Verify artifacts exist before cleanup
	for _, path := range artifactPaths {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("Expected artifact %s to exist before cleanup: %v", path, err)
		}
	}

	// Perform cleanup
	if err := processor.Cleanup(); err != nil {
		t.Errorf("Cleanup failed: %v", err)
	}

	// Verify artifacts are removed after cleanup
	for _, path := range artifactPaths {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("Expected artifact %s to be removed after cleanup", path)
		}
	}
}

// TestGetOverlayMountsConcurrentCleanup guards against one processor's Cleanup
// removing artifact storage that another live processor is about to use.
func TestGetOverlayMountsConcurrentCleanup(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(tmpDir, ".ssh"), 0755); err != nil {
		t.Fatalf("Failed to create .ssh directory: %v", err)
	}

	const workers = 16
	const iterations = 50

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range iterations {
				processor := newTestProcessor(t, &Config{LoadGlobal: false})
				processor.LocalPatterns = []string{".ssh/"}

				mounts, err := processor.GetOverlayMounts(tmpDir, "/app")
				if err != nil {
					t.Errorf("GetOverlayMounts failed: %v", err)
				}
				if len(mounts) != 1 {
					t.Errorf("Expected 1 overlay mount, but got %d", len(mounts))
				}
				if err := processor.Cleanup(); err != nil {
					t.Errorf("Failed to cleanup processor: %v", err)
				}
			}
		}()
	}
	wg.Wait()
}

func TestGetMatchingPathsWildcardDirectoryPattern(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	for _, name := range []string{"secrets-prod", "secrets-dev"} {
		if err := os.Mkdir(filepath.Join(tmpDir, name), 0o755); err != nil {
			t.Fatalf("Failed to create directory %s: %v", name, err)
		}
	}
	// A same-prefix file must NOT match a directory-only pattern (trailing
	// slash), so this also pins the directory-only filtering.
	if err := os.WriteFile(filepath.Join(tmpDir, "secrets.txt"), []byte("x"), 0o644); err != nil {
		t.Fatalf("Failed to create secrets.txt: %v", err)
	}

	processor := NewProcessor(&Config{LoadGlobal: false})

	got, err := processor.getMatchingPaths(tmpDir, "secrets-*/")
	require.NoError(t, err)
	want := []string{
		filepath.Join(tmpDir, "secrets-prod"),
		filepath.Join(tmpDir, "secrets-dev"),
	}

	if len(got) != len(want) {
		t.Fatalf("getMatchingPaths(%q) returned %d paths, want %d: %v", "secrets-*/", len(got), len(want), got)
	}
	for _, w := range want {
		found := false
		for _, g := range got {
			if g == w {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("getMatchingPaths(%q) missing %q; got %v", "secrets-*/", w, got)
		}
	}
}

// TestGetOverlayMountsFailsWhenPathCannotBeHidden verifies that a path an
// ignore pattern matches is never left visible silently: when its overlay
// cannot be set up, GetOverlayMounts returns an error instead of dropping it.
func TestGetOverlayMountsFailsWhenPathCannotBeHidden(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		pattern string
	}{
		{name: "directory", pattern: "secrets/"},
		{name: "file", pattern: ".env"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ws := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(ws, "secrets"), 0o750))
			require.NoError(t, os.WriteFile(filepath.Join(ws, ".env"), []byte("TOKEN=x"), 0o600))

			// A regular file where the artifact root should be, so the
			// placeholder directory cannot be created.
			root := filepath.Join(t.TempDir(), "overlays")
			require.NoError(t, os.WriteFile(root, nil, 0o600))

			processor := NewProcessor(&Config{})
			processor.artifactRoot = root
			t.Cleanup(func() { _ = processor.Cleanup() })
			processor.LocalPatterns = []string{tc.pattern}

			mounts, err := processor.GetOverlayMounts(ws, "/app")
			require.Error(t, err)
			require.ErrorContains(t, err, tc.pattern)
			require.Nil(t, mounts)
		})
	}
}

func TestGetOverlayMountsRejectsMalformedPattern(t *testing.T) {
	t.Parallel()

	ws := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(ws, "keep"), nil, 0o600))

	for _, pattern := range []string{"[", "secrets-[/"} {
		t.Run(pattern, func(t *testing.T) {
			t.Parallel()
			processor := newTestProcessor(t, &Config{})
			t.Cleanup(func() { _ = processor.Cleanup() })
			processor.LocalPatterns = []string{"keep", pattern}

			mounts, err := processor.GetOverlayMounts(ws, "/app")
			require.ErrorIs(t, err, filepath.ErrBadPattern)
			require.ErrorContains(t, err, pattern)
			require.Nil(t, mounts)
		})
	}
}

func TestGetOverlayMountsWithoutPatterns(t *testing.T) {
	t.Parallel()

	processor := newTestProcessor(t, &Config{})
	mounts, err := processor.GetOverlayMounts(t.TempDir(), "/app")
	require.NoError(t, err)
	require.Empty(t, mounts)
}

// TestOverlayArtifactsArePrivate checks that the placeholders for one
// processor are created together in one new directory below the artifact
// root, which fileutils.MkdirPrivateTemp keeps private.
func TestOverlayArtifactsArePrivate(t *testing.T) {
	t.Parallel()

	ws := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(ws, "secrets"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(ws, ".env"), []byte("KEY=value"), 0o600))

	processor := newTestProcessor(t, &Config{})
	t.Cleanup(func() { _ = processor.Cleanup() })
	processor.LocalPatterns = []string{"secrets/", ".env"}

	mounts, err := processor.GetOverlayMounts(ws, "/app")
	require.NoError(t, err)
	require.Len(t, mounts, 2)

	resolvedRoot, err := filepath.EvalSymlinks(processor.artifactRoot)
	require.NoError(t, err)
	require.Equal(t, resolvedRoot, filepath.Dir(processor.artifactDir))
	for _, m := range mounts {
		require.Equal(t, processor.artifactDir, filepath.Dir(m.HostPath), "placeholder %s", m.ContainerPath)
	}
}

// TestGetOverlayMountsSkipsLinksThatLeadNowhere covers links that no overlay
// can hide because nothing on the host sits behind them. Like dangling links,
// they must not fail the run.
func TestGetOverlayMountsSkipsLinksThatLeadNowhere(t *testing.T) {
	t.Parallel()

	ws := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(ws, "notes.txt"), nil, 0o600))
	require.NoError(t, os.Symlink("b.log", filepath.Join(ws, "a.log")))
	require.NoError(t, os.Symlink("a.log", filepath.Join(ws, "b.log")))
	require.NoError(t, os.Symlink("notes.txt/x", filepath.Join(ws, "c.log")))

	processor := newTestProcessor(t, &Config{})
	t.Cleanup(func() { _ = processor.Cleanup() })
	processor.LocalPatterns = []string{"*.log"}

	mounts, err := processor.GetOverlayMounts(ws, "/app")
	require.NoError(t, err)
	require.Empty(t, mounts)
}

// TestLoadIgnoreFileAcceptsValidGlobs checks that the chunk-by-chunk pattern
// check does not reject patterns that Glob can use, including a '*' inside a
// character class.
func TestLoadIgnoreFileAcceptsValidGlobs(t *testing.T) {
	t.Parallel()

	patterns := []string{"*", ".env*", "*.log", "**/secret", "[*]x", "foo*[!a]", "a*[a-z]*b", "dir/"}
	path := filepath.Join(t.TempDir(), "thvignore")
	require.NoError(t, os.WriteFile(path, []byte(strings.Join(patterns, "\n")+"\n"), 0o600))

	got, err := NewProcessor(&Config{}).loadIgnoreFile(path)
	require.NoError(t, err)
	require.Equal(t, patterns, got)
}

// skipUnlessUnprivilegedUnix skips tests that rely on file permissions being
// enforced: Windows does not enforce mode bits and root ignores them.
func skipUnlessUnprivilegedUnix(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("file permissions are not enforced for this user or platform")
	}
}

// chmodWithRestore sets the mode of path and restores 0o750 on cleanup, before
// the temporary directory is removed.
func chmodWithRestore(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	require.NoError(t, os.Chmod(path, mode))
	t.Cleanup(func() { _ = os.Chmod(path, 0o750) })
}

// TestLoadLocalPermissionDenied checks the two permission boundaries: an
// ignore file that exists but cannot be read fails the run, while a mount
// directory that cannot be searched is skipped because the file may not exist.
func TestLoadLocalPermissionDenied(t *testing.T) {
	t.Parallel()
	skipUnlessUnprivilegedUnix(t)

	t.Run("unreadable ignore file fails", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		file := filepath.Join(dir, ignoreFileName)
		require.NoError(t, os.WriteFile(file, []byte(".env\n"), 0o600))
		chmodWithRestore(t, file, 0o000)

		processor := NewProcessor(&Config{})
		err := processor.LoadLocal(dir)
		require.ErrorIs(t, err, fs.ErrPermission)
		require.Empty(t, processor.LocalPatterns)
	})

	t.Run("unsearchable mount directory is skipped", func(t *testing.T) {
		t.Parallel()
		dir := filepath.Join(t.TempDir(), "mount")
		require.NoError(t, os.Mkdir(dir, 0o750))
		chmodWithRestore(t, dir, 0o000)

		processor := NewProcessor(&Config{})
		require.NoError(t, processor.LoadLocal(dir))
		require.Empty(t, processor.LocalPatterns)
	})
}

// TestGetOverlayMountsUnsearchableMount checks that a mount the current user
// cannot search is skipped with no overlays and no error, since the container
// runtime may still be able to mount it.
func TestGetOverlayMountsUnsearchableMount(t *testing.T) {
	t.Parallel()
	skipUnlessUnprivilegedUnix(t)

	parent := t.TempDir()
	mount := filepath.Join(parent, "mount")
	require.NoError(t, os.Mkdir(mount, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(mount, ".env"), []byte("SECRET=1\n"), 0o600))
	chmodWithRestore(t, parent, 0o000)

	processor := newTestProcessor(t, &Config{})
	processor.LocalPatterns = []string{".env"}

	got, err := processor.GetOverlayMounts(mount, "/app")
	require.NoError(t, err)
	require.Empty(t, got)
}

// TestLoadLocalSourceIsFile checks that a mount whose source is a single file
// has no ignore file and is not an error.
func TestLoadLocalSourceIsFile(t *testing.T) {
	t.Parallel()

	file := filepath.Join(t.TempDir(), "config.json")
	require.NoError(t, os.WriteFile(file, []byte("{}"), 0o600))

	processor := NewProcessor(&Config{})
	require.NoError(t, processor.LoadLocal(file))
	require.Empty(t, processor.LocalPatterns)
}

// TestGetMatchingPathsGlobMetacharactersInMountPath checks that glob
// metacharacters in the mount path are matched literally, so such a path
// neither fails as a malformed pattern nor hides a match.
func TestGetMatchingPathsGlobMetacharactersInMountPath(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("glob metacharacters are not valid in Windows file names")
	}

	for _, name := range []string{"proj[1", "proj [old]", "what?", "star*"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := filepath.Join(t.TempDir(), name)
			require.NoError(t, os.Mkdir(dir, 0o750))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "app.log"), nil, 0o600))
			require.NoError(t, os.Mkdir(filepath.Join(dir, "cache-1"), 0o750))

			processor := NewProcessor(&Config{})

			got, err := processor.getMatchingPaths(dir, "*.log")
			require.NoError(t, err)
			require.Equal(t, []string{filepath.Join(dir, "app.log")}, got)

			got, err = processor.getMatchingPaths(dir, "cache-*/")
			require.NoError(t, err)
			require.Equal(t, []string{filepath.Join(dir, "cache-1")}, got)
		})
	}
}

// TestLoadIgnoreFileRejectsMalformedPattern checks that a malformed pattern is
// reported when the file is loaded, naming the file and line, so a bad global
// ignore file is not blamed on the mount being processed.
func TestLoadIgnoreFileRejectsMalformedPattern(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		content string
		line    int
		pattern string
	}{
		{name: "unclosed bracket", content: ".env\n# comment\n[invalid\n", line: 3, pattern: "[invalid"},
		{name: "directory pattern", content: "secrets-[/\n", line: 1, pattern: "secrets-[/"},
		// filepath.Match(pattern, "") stops at the first chunk that does not
		// match, so these only fail when every '*'-delimited chunk is checked.
		{name: "bad chunk after star", content: "secrets-*[/\n", line: 1, pattern: "secrets-*[/"},
		{name: "bad chunk after star and slash", content: ".env\na/*/b[\n", line: 2, pattern: "a/*/b["},
		{name: "unclosed class after text and star", content: "foo*[invalid\n", line: 1, pattern: "foo*[invalid"},
		{name: "bad chunk after two stars", content: "a*b*[c-]\n", line: 1, pattern: "a*b*[c-]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "thvignore")
			require.NoError(t, os.WriteFile(path, []byte(tc.content), 0o600))

			patterns, err := NewProcessor(&Config{}).loadIgnoreFile(path)
			require.ErrorIs(t, err, filepath.ErrBadPattern)
			require.ErrorContains(t, err, fmt.Sprintf("%s line %d: invalid ignore pattern %q", path, tc.line, tc.pattern))
			require.Nil(t, patterns)
		})
	}
}

func TestGetMatchingPathsLiteralNameDoesNotShadowGlob(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		pattern string
		dirs    []string
		files   []string
		want    []string
	}{
		{
			name:    "file pattern",
			pattern: "*.pem",
			files:   []string{"*.pem", "a.pem", "b.pem", "c.txt"},
			want:    []string{"*.pem", "a.pem", "b.pem"},
		},
		{
			name:    "directory pattern",
			pattern: "secrets-*/",
			dirs:    []string{"secrets-*", "secrets-a", "secrets-b"},
			files:   []string{"secrets-c"},
			want:    []string{"secrets-*", "secrets-a", "secrets-b"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmpDir := t.TempDir()
			for _, d := range tc.dirs {
				require.NoError(t, os.Mkdir(filepath.Join(tmpDir, d), 0o755))
			}
			for _, f := range tc.files {
				require.NoError(t, os.WriteFile(filepath.Join(tmpDir, f), []byte("x"), 0o644))
			}
			got, err := NewProcessor(&Config{LoadGlobal: false}).getMatchingPaths(tmpDir, tc.pattern)
			require.NoError(t, err)
			var want []string
			for _, w := range tc.want {
				want = append(want, filepath.Join(tmpDir, w))
			}
			require.ElementsMatch(t, want, got)
		})
	}
}
