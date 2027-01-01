// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/container/templates"
)

func TestIsLocalGoPath(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		path     string
		expected bool
	}{
		{
			name:     "current directory",
			path:     ".",
			expected: true,
		},
		{
			name:     "relative path with ./",
			path:     "./cmd/server",
			expected: true,
		},
		{
			name:     "relative path with ../",
			path:     "../other-project",
			expected: true,
		},
		{
			name:     "absolute path",
			path:     "/home/user/project",
			expected: true,
		},
		{
			name:     "remote package",
			path:     "github.com/example/package",
			expected: false,
		},
		{
			name:     "remote package with version",
			path:     "github.com/example/package@v1.0.0",
			expected: false,
		},
		{
			name:     "simple package name",
			path:     "mypackage",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result := isLocalGoPath(tt.path)
			if result != tt.expected {
				t.Errorf("isLocalGoPath(%q) = %v, want %v", tt.path, result, tt.expected)
			}
		})
	}
}

func TestPackageNameToImageName(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "simple package name",
			input:    "mypackage",
			expected: "mypackage",
		},
		{
			name:     "package with slashes",
			input:    "github.com/user/repo",
			expected: "github-com-user-repo",
		},
		{
			name:     "package with version",
			input:    "github.com/user/repo@v1.0.0",
			expected: "github-com-user-repo-v1-0-0",
		},
		{
			name:     "relative path with ./",
			input:    "./cmd/server",
			expected: "cmd-server",
		},
		{
			name:     "relative path with ../",
			input:    "../other-project",
			expected: "other-project",
		},
		{
			name:     "current directory",
			input:    ".",
			expected: "toolhive-container",
		},
		{
			name:     "path with dots",
			input:    "./my.project",
			expected: "my-project",
		},
		{
			name:     "complex path",
			input:    "./cmd/my.server/main",
			expected: "cmd-my-server-main",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result := PackageNameToImageName(tt.input)
			if result != tt.expected {
				t.Errorf("PackageNameToImageName(%q) = %q, want %q", tt.input, result, tt.expected)
			}
		})
	}
}

func TestIsImageProtocolScheme(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		input    string
		expected bool
	}{
		{
			name:     "uvx scheme",
			input:    "uvx://package-name",
			expected: true,
		},
		{
			name:     "npx scheme",
			input:    "npx://package-name",
			expected: true,
		},
		{
			name:     "go scheme",
			input:    "go://package-name",
			expected: true,
		},
		{
			name:     "go scheme with local path",
			input:    "go://./cmd/server",
			expected: true,
		},
		{
			name:     "regular image name",
			input:    "docker.io/library/alpine:latest",
			expected: false,
		},
		{
			name:     "registry server name",
			input:    "fetch",
			expected: false,
		},
		{
			name:     "empty string",
			input:    "",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result := IsImageProtocolScheme(tt.input)
			if result != tt.expected {
				t.Errorf("IsImageProtocolScheme(%q) = %v, want %v", tt.input, result, tt.expected)
			}
		})
	}
}

func TestTemplateDataWithLocalPath(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		packageName string
		expected    templates.TemplateData
	}{
		{
			name:        "remote package",
			packageName: "github.com/example/package",
			expected: templates.TemplateData{
				MCPPackage:  "github.com/example/package",
				IsLocalPath: false,
				BuildArgs:   nil,
			},
		},
		{
			name:        "local relative path",
			packageName: "./cmd/server",
			expected: templates.TemplateData{
				MCPPackage:  "./cmd/server",
				IsLocalPath: true,
				BuildArgs:   nil,
			},
		},
		{
			name:        "current directory",
			packageName: ".",
			expected: templates.TemplateData{
				MCPPackage:  ".",
				IsLocalPath: true,
				BuildArgs:   nil,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			// Test the logic that would be used in HandleProtocolScheme
			isLocalPath := isLocalGoPath(tt.packageName)

			templateData := templates.TemplateData{
				MCPPackage:  tt.packageName,
				IsLocalPath: isLocalPath,
				BuildArgs:   nil,
			}

			if templateData.MCPPackage != tt.expected.MCPPackage {
				t.Errorf("MCPPackage = %q, want %q", templateData.MCPPackage, tt.expected.MCPPackage)
			}
			if templateData.IsLocalPath != tt.expected.IsLocalPath {
				t.Errorf("IsLocalPath = %v, want %v", templateData.IsLocalPath, tt.expected.IsLocalPath)
			}
		})
	}
}

func TestBuildFromProtocolSchemeWithNameDryRun(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name            string
		serverOrImage   string
		caCertPath      string
		buildArgs       []string
		runtimeOverride *templates.RuntimeConfig
		wantContains    []string
		wantErr         bool
	}{
		{
			name:          "NPX with buildArgs in dry-run",
			serverOrImage: "npx://@launchdarkly/mcp-server",
			buildArgs:     []string{"start"},
			wantContains: []string{
				`ENTRYPOINT ["npx", "@launchdarkly/mcp-server", "start"]`,
				"FROM node:24-alpine",
			},
			wantErr: false,
		},
		{
			name:          "UVX with multiple buildArgs in dry-run",
			serverOrImage: "uvx://example-package",
			buildArgs:     []string{"--transport", "stdio"},
			wantContains: []string{
				"example-package",
				"--transport",
				"stdio",
				"FROM python:3.14-slim",
			},
			wantErr: false,
		},
		{
			name:          "GO with buildArgs in dry-run",
			serverOrImage: "go://github.com/example/package",
			buildArgs:     []string{"serve"},
			wantContains: []string{
				`ENTRYPOINT ["/app/mcp-server", "serve"]`,
			},
			wantErr: false,
		},
		{
			name:          "NPX with buildArgs and invalid CA cert path",
			serverOrImage: "npx://@launchdarkly/mcp-server",
			caCertPath:    "/nonexistent/ca-cert.crt",
			buildArgs:     []string{"start"},
			wantErr:       true,
		},
		{
			// Motivating case: the Okta MCP server needs a non-default keyring
			// backend baked into the runtime image since the default backend
			// requires a desktop session that isn't available in a container.
			name:          "UVX with RuntimeEnv override in dry-run (Okta case)",
			serverOrImage: "uvx://okta-mcp-server@1.1.3",
			runtimeOverride: &templates.RuntimeConfig{
				RuntimeEnv: map[string]string{
					"PYTHON_KEYRING_BACKEND": "keyrings.alt.file.PlaintextKeyring",
				},
			},
			wantContains: []string{
				`ENV PYTHON_KEYRING_BACKEND="keyrings.alt.file.PlaintextKeyring"`,
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()

			// Call BuildFromProtocolSchemeWithName with dry-run=true
			dockerfileContent, err := BuildFromProtocolSchemeWithName(
				ctx, nil, tt.serverOrImage, tt.caCertPath, "", tt.buildArgs, tt.runtimeOverride, true)

			if (err != nil) != tt.wantErr {
				t.Errorf("BuildFromProtocolSchemeWithName() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if err == nil {
				for _, want := range tt.wantContains {
					if !strings.Contains(dockerfileContent, want) {
						t.Errorf("Dockerfile does not contain expected string %q", want)
					}
				}
			}
		})
	}
}

func TestLoadRuntimeConfigMergesPerTransportDefaults(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name           string
		transport      templates.TransportType
		override       *templates.RuntimeConfig
		wantImage      string
		wantPackages   []string
		wantRuntimeEnv map[string]string
	}{
		{
			name:      "only packages override, no image (--runtime-add-package without --runtime-image) — image falls back to default",
			transport: templates.TransportTypeNPX,
			override: &templates.RuntimeConfig{
				BuilderImage:       "",
				AdditionalPackages: []string{"curl"},
			},
			wantImage:      "node:24-alpine",
			wantPackages:   []string{"git", "ca-certificates", "curl"},
			wantRuntimeEnv: nil,
		},
		{
			name:      "both image and packages override — image from override, packages merged",
			transport: templates.TransportTypeNPX,
			override: &templates.RuntimeConfig{
				BuilderImage:       "node:20-alpine",
				AdditionalPackages: []string{"curl"},
			},
			wantImage:      "node:20-alpine",
			wantPackages:   []string{"git", "ca-certificates", "curl"},
			wantRuntimeEnv: nil,
		},
		{
			name:      "duplicate package in override — not added twice",
			transport: templates.TransportTypeNPX,
			override: &templates.RuntimeConfig{
				BuilderImage:       "",
				AdditionalPackages: []string{"git"},
			},
			wantImage:      "node:24-alpine",
			wantPackages:   []string{"git", "ca-certificates"},
			wantRuntimeEnv: nil,
		},
		{
			name:      "empty override — all defaults",
			transport: templates.TransportTypeNPX,
			override: &templates.RuntimeConfig{
				BuilderImage:       "",
				AdditionalPackages: nil,
			},
			wantImage:      "node:24-alpine",
			wantPackages:   []string{"git", "ca-certificates"},
			wantRuntimeEnv: nil,
		},
		{
			name:      "go transport — defaults apply",
			transport: templates.TransportTypeGO,
			override: &templates.RuntimeConfig{
				BuilderImage:       "",
				AdditionalPackages: []string{"make"},
			},
			wantImage:      "golang:1.27-alpine",
			wantPackages:   []string{"ca-certificates", "git", "make"},
			wantRuntimeEnv: nil,
		},
		{
			name:      "uvx transport — defaults apply",
			transport: templates.TransportTypeUVX,
			override: &templates.RuntimeConfig{
				BuilderImage:       "",
				AdditionalPackages: []string{"curl"},
			},
			wantImage:      "python:3.14-slim",
			wantPackages:   []string{"ca-certificates", "git", "curl"},
			wantRuntimeEnv: nil,
		},
		{
			name:      "override sets RuntimeEnv — passes through",
			transport: templates.TransportTypeNPX,
			override: &templates.RuntimeConfig{
				RuntimeEnv: map[string]string{"NODE_ENV": "production"},
			},
			wantImage:      "node:24-alpine",
			wantPackages:   []string{"git", "ca-certificates"},
			wantRuntimeEnv: map[string]string{"NODE_ENV": "production"},
		},
		{
			name:      "override RuntimeEnv nil — result nil since defaults never set RuntimeEnv",
			transport: templates.TransportTypeNPX,
			override: &templates.RuntimeConfig{
				RuntimeEnv: nil,
			},
			wantImage:      "node:24-alpine",
			wantPackages:   []string{"git", "ca-certificates"},
			wantRuntimeEnv: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := loadRuntimeConfig(tt.transport, tt.override)
			require.NoError(t, err)

			if got.BuilderImage != tt.wantImage {
				t.Errorf("BuilderImage = %q, want %q", got.BuilderImage, tt.wantImage)
			}
			if len(got.AdditionalPackages) != len(tt.wantPackages) {
				t.Errorf("AdditionalPackages = %v, want %v", got.AdditionalPackages, tt.wantPackages)
			} else {
				for i, pkg := range tt.wantPackages {
					if got.AdditionalPackages[i] != pkg {
						t.Errorf("AdditionalPackages[%d] = %q, want %q", i, got.AdditionalPackages[i], pkg)
					}
				}
			}
			if !reflect.DeepEqual(got.RuntimeEnv, tt.wantRuntimeEnv) {
				t.Errorf("RuntimeEnv = %v, want %v", got.RuntimeEnv, tt.wantRuntimeEnv)
			}
		})
	}
}

func TestCreateTemplateData(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name          string
		transportType templates.TransportType
		packageName   string
		caCertPath    string
		buildArgs     []string
		expected      templates.TemplateData
		wantErr       bool
	}{
		{
			name:          "NPX with buildArgs",
			transportType: templates.TransportTypeNPX,
			packageName:   "@launchdarkly/mcp-server",
			caCertPath:    "",
			buildArgs:     []string{"start"},
			expected: templates.TemplateData{
				MCPPackage:  "@launchdarkly/mcp-server",
				IsLocalPath: false,
				BuildArgs:   []string{"start"},
			},
			wantErr: false,
		},
		{
			name:          "UVX with multiple buildArgs",
			transportType: templates.TransportTypeUVX,
			packageName:   "example-package",
			caCertPath:    "",
			buildArgs:     []string{"--transport", "stdio"},
			expected: templates.TemplateData{
				MCPPackage:  "example-package",
				IsLocalPath: false,
				BuildArgs:   []string{"--transport", "stdio"},
			},
			wantErr: false,
		},
		{
			name:          "GO with buildArgs",
			transportType: templates.TransportTypeGO,
			packageName:   "github.com/example/package",
			caCertPath:    "",
			buildArgs:     []string{"serve", "--verbose"},
			expected: templates.TemplateData{
				MCPPackage:  "github.com/example/package",
				IsLocalPath: false,
				BuildArgs:   []string{"serve", "--verbose"},
			},
			wantErr: false,
		},
		{
			name:          "GO local path with buildArgs",
			transportType: templates.TransportTypeGO,
			packageName:   "./cmd/server",
			caCertPath:    "",
			buildArgs:     []string{"--config", "config.yaml"},
			expected: templates.TemplateData{
				MCPPackage:  "./cmd/server",
				IsLocalPath: true,
				BuildArgs:   []string{"--config", "config.yaml"},
			},
			wantErr: false,
		},
		{
			name:          "NPX without buildArgs",
			transportType: templates.TransportTypeNPX,
			packageName:   "package-name",
			caCertPath:    "",
			buildArgs:     nil,
			expected: templates.TemplateData{
				MCPPackage:  "package-name",
				IsLocalPath: false,
				BuildArgs:   nil,
			},
			wantErr: false,
		},
		{
			name:          "buildArgs with single quote should fail",
			transportType: templates.TransportTypeUVX,
			packageName:   "example-package",
			caCertPath:    "",
			buildArgs:     []string{"--name", "test'arg"},
			expected:      templates.TemplateData{},
			wantErr:       true,
		},
		{
			name:          "buildArgs with other special characters should succeed",
			transportType: templates.TransportTypeNPX,
			packageName:   "example-package",
			caCertPath:    "",
			buildArgs:     []string{"--config", "file$with`special\"chars"},
			expected: templates.TemplateData{
				MCPPackage:  "example-package",
				IsLocalPath: false,
				BuildArgs:   []string{"--config", "file$with`special\"chars"},
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result, err := createTemplateData(tt.transportType, tt.packageName, tt.caCertPath, tt.buildArgs, nil)

			if (err != nil) != tt.wantErr {
				t.Errorf("createTemplateData() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if result.MCPPackage != tt.expected.MCPPackage {
				t.Errorf("MCPPackage = %q, want %q", result.MCPPackage, tt.expected.MCPPackage)
			}
			if result.IsLocalPath != tt.expected.IsLocalPath {
				t.Errorf("IsLocalPath = %v, want %v", result.IsLocalPath, tt.expected.IsLocalPath)
			}
			if len(result.BuildArgs) != len(tt.expected.BuildArgs) {
				t.Errorf("BuildArgs length = %d, want %d", len(result.BuildArgs), len(tt.expected.BuildArgs))
			} else {
				for i, arg := range result.BuildArgs {
					if arg != tt.expected.BuildArgs[i] {
						t.Errorf("BuildArgs[%d] = %q, want %q", i, arg, tt.expected.BuildArgs[i])
					}
				}
			}
		})
	}
}

func TestLoadRuntimeConfig_UsesBaseConfigWhenOverrideNil(t *testing.T) {
	t.Parallel()

	base, err := loadRuntimeConfig(templates.TransportTypeGO, nil)
	require.NoError(t, err)
	require.NotNil(t, base)
	assert.NotEmpty(t, base.BuilderImage)
}

func TestLoadRuntimeConfig_MergesBaseConfigWithOverride(t *testing.T) {
	t.Parallel()

	base, err := loadRuntimeConfig(templates.TransportTypeGO, nil)
	require.NoError(t, err)
	require.NotNil(t, base)

	override := &templates.RuntimeConfig{
		BuilderImage:       "golang:1.24-alpine",
		AdditionalPackages: []string{"curl"},
	}
	got, err := loadRuntimeConfig(templates.TransportTypeGO, override)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, override.BuilderImage, got.BuilderImage)
	expectedPackages := append([]string{}, base.AdditionalPackages...)
	expectedPackages = append(expectedPackages, "curl")
	assert.Equal(t, expectedPackages, got.AdditionalPackages)

	// Ensure the returned config is detached from input slices.
	override.AdditionalPackages[0] = "git"
	assert.Equal(t, expectedPackages, got.AdditionalPackages)
}

func TestLoadRuntimeConfigCarriesBuildWith(t *testing.T) {
	t.Parallel()

	got, err := loadRuntimeConfig(templates.TransportTypeUVX, &templates.RuntimeConfig{
		BuildWith: []string{"mcp<2"},
	})
	require.NoError(t, err)
	if len(got.BuildWith) != 1 || got.BuildWith[0] != "mcp<2" {
		t.Errorf("BuildWith = %v, want [mcp<2]", got.BuildWith)
	}

	// No override specifiers: merged config must not invent any.
	got, err = loadRuntimeConfig(templates.TransportTypeUVX, &templates.RuntimeConfig{})
	require.NoError(t, err)
	if len(got.BuildWith) != 0 {
		t.Errorf("BuildWith = %v, want empty", got.BuildWith)
	}
}

func TestCreateTemplateDataRejectsBuildWithForNonUVX(t *testing.T) {
	t.Parallel()

	for _, transport := range []templates.TransportType{
		templates.TransportTypeNPX, templates.TransportTypeGO,
	} {
		_, err := createTemplateData(transport, "some-package", "", nil,
			&templates.RuntimeConfig{BuildWith: []string{"mcp<2"}})
		if err == nil {
			t.Errorf("createTemplateData(%s) with BuildWith should error, got nil", transport)
		}
	}

	// uvx accepts constraints.
	_, err := createTemplateData(templates.TransportTypeUVX, "some-package", "", nil,
		&templates.RuntimeConfig{BuildWith: []string{"mcp<2"}})
	if err != nil {
		t.Errorf("createTemplateData(uvx) with BuildWith should succeed, got %v", err)
	}
}

func TestValidatePackageName(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		packageName string
		wantErr     bool
	}{
		// Valid names across all three ecosystems.
		{"npm plain", "package-name", false},
		{"npm scoped", "@launchdarkly/mcp-server", false},
		{"npm scoped with version", "@org/package@1.2.3", false},
		{"pypi with pin", "okta-mcp-server==1.1.3", false},
		{"pypi with extra", "package[extra]==1.0", false},
		{"go module path", "github.com/example/package@v1.2.3", false},
		{"go module with port", "example.com:8443/mod/cmd", false},
		{"go local path", "./cmd/server", false},
		{"go parent path", "../server", false},
		{"go current dir", ".", false},

		// Shell metacharacters that must not reach a RUN instruction.
		{"empty", "", true},
		{"semicolon", "foo; echo INJECTED > /tmp/pwned; #", true},
		{"double quote break", `foo"; echo INJECTED; echo "`, true},
		{"command substitution", "foo$(id)", true},
		{"backtick substitution", "foo`id`", true},
		{"pipe", "foo|id", true},
		{"background", "foo&", true},
		{"redirect", "foo>/tmp/x", true},
		{"logical and", "foo&&id", true},
		{"space", "foo bar", true},
		{"newline", "foo\nRUN id", true},
		{"single quote", "foo'", true},
		{"backslash", `foo\`, true},
		{"variable expansion", "foo$HOME", true},
		{"comment", "foo#bar", true},
		{"glob", "foo*", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := validatePackageName(tt.packageName)
			if tt.wantErr {
				require.Error(t, err, "expected %q to be rejected", tt.packageName)
				return
			}
			require.NoError(t, err, "expected %q to be accepted", tt.packageName)
		})
	}
}

// TestCreateTemplateDataRejectsInjectedPackageName checks the guard is wired
// into the single chokepoint both the CLI and the API path go through, for
// every transport type.
func TestCreateTemplateDataRejectsInjectedPackageName(t *testing.T) {
	t.Parallel()
	transports := []templates.TransportType{
		templates.TransportTypeNPX,
		templates.TransportTypeUVX,
		templates.TransportTypeGO,
	}
	payloads := []string{
		"foo; echo INJECTED > /tmp/pwned; #",
		`foo"; echo INJECTED > /tmp/pwned2; echo "`,
		"foo$(cat /root/.netrc)",
	}

	for _, transport := range transports {
		for _, payload := range payloads {
			t.Run(string(transport)+"/"+payload, func(t *testing.T) {
				t.Parallel()
				_, err := createTemplateData(transport, payload, "", nil, nil)
				require.Error(t, err)
				assert.Contains(t, err.Error(), "invalid package name")
			})
		}
	}
}

type recordingImageManager struct {
	onBuild func(contextDir, imageName string)
}

func (*recordingImageManager) ImageExists(_ context.Context, _ string) (bool, error) {
	return false, nil
}

func (*recordingImageManager) PullImage(_ context.Context, _ string) error {
	return nil
}

func (m *recordingImageManager) BuildImage(_ context.Context, contextDir, imageName string) error {
	if m.onBuild != nil {
		m.onBuild(contextDir, imageName)
	}
	return nil
}

func openTestRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = root.Close() })
	return root
}

//nolint:paralleltest // mutates working directory via t.Chdir
func TestBuildImageFromTemplateSkipsAuthFilesForExistingDockerfile(t *testing.T) {
	checkoutDir := t.TempDir()
	existingDockerfile := "FROM scratch\nCOPY . /app\n"
	require.NoError(t, os.WriteFile(filepath.Join(checkoutDir, dockerfileName), []byte(existingDockerfile), 0600))
	t.Chdir(checkoutDir)

	var netrcExistsDuringBuild bool
	var dockerfileDuringBuild string
	mgr := &recordingImageManager{
		onBuild: func(contextDir, _ string) {
			_, err := os.Lstat(filepath.Join(contextDir, ".netrc"))
			netrcExistsDuringBuild = err == nil
			content, readErr := os.ReadFile(filepath.Join(contextDir, dockerfileName))
			require.NoError(t, readErr)
			dockerfileDuringBuild = string(content)
		},
	}

	_, err := buildImageFromTemplateWithName(
		context.Background(),
		mgr,
		templates.TransportTypeGO,
		".",
		templates.TemplateData{
			MCPPackage:     ".",
			IsLocalPath:    true,
			BuildAuthFiles: map[string]string{"netrc": "machine example.com login user password secret\n"},
		},
		"example.com/test/mcp:latest",
	)
	require.NoError(t, err)
	assert.False(t, netrcExistsDuringBuild, "auth files must not be written when reusing checkout Dockerfile")
	assert.Equal(t, existingDockerfile, dockerfileDuringBuild)

	after, err := os.ReadFile(filepath.Join(checkoutDir, dockerfileName))
	require.NoError(t, err)
	assert.Equal(t, existingDockerfile, string(after))
	_, err = os.Lstat(filepath.Join(checkoutDir, ".netrc"))
	assert.ErrorIs(t, err, os.ErrNotExist)
}

//nolint:paralleltest // mutates working directory via t.Chdir
func TestBuildImageFromTemplateWritesAndCleansUpGeneratedFiles(t *testing.T) {
	checkoutDir := t.TempDir()
	t.Chdir(checkoutDir)

	var netrcExistsDuringBuild bool
	var dockerfileExistsDuringBuild bool
	mgr := &recordingImageManager{
		onBuild: func(contextDir, _ string) {
			_, err := os.Lstat(filepath.Join(contextDir, ".netrc"))
			netrcExistsDuringBuild = err == nil
			_, err = os.Lstat(filepath.Join(contextDir, dockerfileName))
			dockerfileExistsDuringBuild = err == nil
		},
	}

	_, err := buildImageFromTemplateWithName(
		context.Background(),
		mgr,
		templates.TransportTypeGO,
		".",
		templates.TemplateData{
			MCPPackage:     ".",
			IsLocalPath:    true,
			BuildAuthFiles: map[string]string{"netrc": "machine example.com login user password secret\n"},
		},
		"example.com/test/mcp:latest",
	)
	require.NoError(t, err)
	assert.True(t, dockerfileExistsDuringBuild)
	assert.True(t, netrcExistsDuringBuild)

	_, err = os.Lstat(filepath.Join(checkoutDir, dockerfileName))
	assert.ErrorIs(t, err, os.ErrNotExist)
	_, err = os.Lstat(filepath.Join(checkoutDir, ".netrc"))
	assert.ErrorIs(t, err, os.ErrNotExist)
}

//nolint:paralleltest // mutates working directory via t.Chdir
func TestBuildImageFromTemplateRegeneratesStaleGeneratedDockerfile(t *testing.T) {
	checkoutDir := t.TempDir()
	staleDockerfile := generatedDockerfileMarker + " - temporary file\n" +
		"FROM golang:1.0\n" +
		"ENV OLD_SECRET=\"stale\"\n" +
		"COPY .netrc /root/.netrc\n"
	require.NoError(t, os.WriteFile(filepath.Join(checkoutDir, dockerfileName), []byte(staleDockerfile), 0600))
	t.Chdir(checkoutDir)

	var netrcExistsDuringBuild bool
	var dockerfileDuringBuild string
	mgr := &recordingImageManager{
		onBuild: func(contextDir, _ string) {
			_, err := os.Lstat(filepath.Join(contextDir, ".netrc"))
			netrcExistsDuringBuild = err == nil
			content, readErr := os.ReadFile(filepath.Join(contextDir, dockerfileName))
			require.NoError(t, readErr)
			dockerfileDuringBuild = string(content)
		},
	}

	_, err := buildImageFromTemplateWithName(
		context.Background(),
		mgr,
		templates.TransportTypeGO,
		".",
		templates.TemplateData{
			MCPPackage:     ".",
			IsLocalPath:    true,
			BuildEnv:       map[string]string{"GOPROXY": "https://fresh.example.com"},
			BuildAuthFiles: map[string]string{"netrc": "machine example.com login user password fresh\n"},
		},
		"example.com/test/mcp:latest",
	)
	require.NoError(t, err)
	assert.True(t, netrcExistsDuringBuild, "auth files should be written after regenerating stale Dockerfile")
	assert.Contains(t, dockerfileDuringBuild, `ENV GOPROXY="https://fresh.example.com"`)
	assert.NotContains(t, dockerfileDuringBuild, "OLD_SECRET")
	assert.NotContains(t, dockerfileDuringBuild, "stale")

	_, err = os.Lstat(filepath.Join(checkoutDir, dockerfileName))
	assert.ErrorIs(t, err, os.ErrNotExist)
	_, err = os.Lstat(filepath.Join(checkoutDir, ".netrc"))
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestWriteBuildContextRejectsSymlinksAndExistingFiles(t *testing.T) {
	t.Parallel()

	t.Run("writeDockerfile rejects symlink to external file", func(t *testing.T) {
		t.Parallel()
		ctxDir := t.TempDir()
		outsideDir := t.TempDir()
		target := filepath.Join(outsideDir, "victim")
		require.NoError(t, os.WriteFile(target, []byte("original"), 0600))
		require.NoError(t, os.Symlink(target, filepath.Join(ctxDir, dockerfileName)))

		root := openTestRoot(t, ctxDir)
		_, err := writeDockerfile(root, ctxDir, "FROM scratch\n", true)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "symlink")

		got, readErr := os.ReadFile(target)
		require.NoError(t, readErr)
		assert.Equal(t, "original", string(got))
	})

	t.Run("writeDockerfile rejects dangling symlink", func(t *testing.T) {
		t.Parallel()
		ctxDir := t.TempDir()
		outsideDir := t.TempDir()
		target := filepath.Join(outsideDir, "created-outside")
		require.NoError(t, os.Symlink(target, filepath.Join(ctxDir, dockerfileName)))

		root := openTestRoot(t, ctxDir)
		_, err := writeDockerfile(root, ctxDir, "FROM scratch\n", true)
		require.Error(t, err)
		_, statErr := os.Lstat(target)
		assert.ErrorIs(t, statErr, os.ErrNotExist)
	})

	t.Run("writeAuthFiles rejects symlink and cleans up earlier files", func(t *testing.T) {
		t.Parallel()
		ctxDir := t.TempDir()
		outsideDir := t.TempDir()
		target := filepath.Join(outsideDir, "netrc-target")
		require.NoError(t, os.Symlink(target, filepath.Join(ctxDir, ".netrc")))

		root := openTestRoot(t, ctxDir)
		_, err := writeAuthFiles(root, ctxDir, map[string]string{
			"npmrc": "//registry.example.com/:_authToken=token\n",
			"netrc": "machine example.com login user password secret\n",
		}, true)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "symlink")
		_, statErr := os.Lstat(target)
		assert.ErrorIs(t, statErr, os.ErrNotExist)
		_, npmrcErr := os.Lstat(filepath.Join(ctxDir, ".npmrc"))
		assert.ErrorIs(t, npmrcErr, os.ErrNotExist)
	})

	t.Run("writeCACertificate rejects symlink to external file", func(t *testing.T) {
		t.Parallel()
		ctxDir := t.TempDir()
		outsideDir := t.TempDir()
		target := filepath.Join(outsideDir, "ca-target")
		require.NoError(t, os.WriteFile(target, []byte("keep"), 0600))
		require.NoError(t, os.Symlink(target, filepath.Join(ctxDir, caCertFileName)))

		root := openTestRoot(t, ctxDir)
		_, err := writeCACertificate(root, ctxDir, "CERT", true)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "symlink")

		got, readErr := os.ReadFile(target)
		require.NoError(t, readErr)
		assert.Equal(t, "keep", string(got))
	})

	t.Run("writeAuthFiles and writeCACertificate refuse to overwrite existing regular files", func(t *testing.T) {
		t.Parallel()
		ctxDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(ctxDir, ".netrc"), []byte("user-netrc"), 0600))
		require.NoError(t, os.WriteFile(filepath.Join(ctxDir, caCertFileName), []byte("user-ca"), 0600))

		root := openTestRoot(t, ctxDir)
		_, err := writeAuthFiles(root, ctxDir, map[string]string{"netrc": "new-netrc"}, true)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "overwrite")
		gotNetrc, readErr := os.ReadFile(filepath.Join(ctxDir, ".netrc"))
		require.NoError(t, readErr)
		assert.Equal(t, "user-netrc", string(gotNetrc))

		_, err = writeCACertificate(root, ctxDir, "new-ca", true)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "overwrite")
		gotCA, readErr := os.ReadFile(filepath.Join(ctxDir, caCertFileName))
		require.NoError(t, readErr)
		assert.Equal(t, "user-ca", string(gotCA))
	})
}
