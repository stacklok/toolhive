// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package updates

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// Constants for testing
const (
	testInstanceID     = "test-instance-id"
	testCurrentVersion = "1.0.0"
	testLatestVersion  = "1.1.0"
	testOldVersion     = "1.0.5"
	testComponentCLI   = "CLI"
)

// MockVersionClient is a mock implementation of the VersionClient interface
type MockVersionClient struct {
	mock.Mock
}

func (m *MockVersionClient) GetLatestVersion(instanceID string, currentVersion string) (string, error) {
	args := m.Called(instanceID, currentVersion)
	return args.String(0), args.Error(1)
}

func (m *MockVersionClient) GetComponent() string {
	args := m.Called()
	return args.String(0)
}

// Test helpers
func setupMockVersionClient(_ *testing.T) *MockVersionClient {
	return &MockVersionClient{}
}

func createTempUpdateFile(t *testing.T, contents updateFile) string {
	t.Helper()
	tempDir, err := os.MkdirTemp("", "toolhive-test-*")
	require.NoError(t, err)
	t.Cleanup(func() {
		os.RemoveAll(tempDir)
	})

	filePath := filepath.Join(tempDir, "updates.json")
	data, err := json.Marshal(contents)
	require.NoError(t, err)
	err = os.WriteFile(filePath, data, 0600)
	require.NoError(t, err)
	return filePath
}

// TestCheckLatestVersion tests the CheckLatestVersion method
func TestCheckLatestVersion(t *testing.T) {
	t.Parallel()
	t.Run("file doesn't exist - creates new file", func(t *testing.T) {
		t.Parallel()
		// Setup
		mockClient := setupMockVersionClient(t)
		latestVersion := testLatestVersion
		componentName := testComponentCLI

		// Create unique temp file path to avoid test interference
		tempDir, err := os.MkdirTemp("", "toolhive-test-*")
		require.NoError(t, err)
		defer os.RemoveAll(tempDir)
		tempFile := filepath.Join(tempDir, "updates.json")

		mockClient.On("GetLatestVersion", mock.AnythingOfType("string"), mock.AnythingOfType("string")).Return(latestVersion, nil)

		// Create checker manually to control file path
		checker := &defaultUpdateChecker{
			instanceID:          testInstanceID,
			currentVersion:      testCurrentVersion,
			updateFilePath:      tempFile,
			versionClient:       mockClient,
			previousAPIResponse: "",
			component:           componentName,
		}

		// Execute (calls GetLatestVersion since file doesn't exist)
		err = checker.CheckLatestVersion()

		// Verify
		require.NoError(t, err)
		mockClient.AssertExpectations(t)
	})

	t.Run("different components share same file but have independent throttling", func(t *testing.T) {
		t.Parallel()
		components := []string{testComponentCLI, "API", "UI"}

		for _, component := range components {
			//nolint:paralleltest // Intentionally not parallel due to shared test setup
			t.Run(component, func(t *testing.T) {
				// Setup
				mockClient := setupMockVersionClient(t)
				latestVersion := testLatestVersion

				// Create unique temp file path to avoid test interference
				tempDir, err := os.MkdirTemp("", "toolhive-test-*")
				require.NoError(t, err)
				defer os.RemoveAll(tempDir)
				tempFile := filepath.Join(tempDir, "updates.json")

				// Mock client methods - GetComponent not called since we create checker manually
				mockClient.On("GetLatestVersion", mock.AnythingOfType("string"), mock.AnythingOfType("string")).Return(latestVersion, nil)

				// Create checker manually to control file path
				checker := &defaultUpdateChecker{
					instanceID:          testInstanceID,
					currentVersion:      testCurrentVersion,
					updateFilePath:      tempFile,
					versionClient:       mockClient,
					previousAPIResponse: "",
					component:           component,
				}

				// Execute (calls GetLatestVersion since no throttling data exists)
				err = checker.CheckLatestVersion()

				// Verify
				require.NoError(t, err)
				mockClient.AssertExpectations(t)
			})
		}
	})

	t.Run("component within throttle window skips API call", func(t *testing.T) {
		t.Parallel()
		// Setup
		mockClient := setupMockVersionClient(t)
		componentName := "UI"
		existingVersion := testLatestVersion

		// Create existing file with fresh component data
		existingFile := updateFile{
			InstanceID:    testInstanceID,
			LatestVersion: existingVersion,
			Components: map[string]componentInfo{
				componentName: {
					LastCheck: time.Now().UTC().Add(-15 * time.Minute), // Within 4-hour window
				},
			},
		}

		tempFile := createTempUpdateFile(t, existingFile)

		checker := &defaultUpdateChecker{
			instanceID:          testInstanceID,
			currentVersion:      testCurrentVersion,
			updateFilePath:      tempFile,
			versionClient:       mockClient,
			previousAPIResponse: existingVersion,
			component:           componentName,
		}

		// Execute
		err := checker.CheckLatestVersion()

		// Verify
		require.NoError(t, err)

		// Verify no methods were called (due to throttling)
		mockClient.AssertNotCalled(t, "GetLatestVersion")
		mockClient.AssertNotCalled(t, "GetComponent")
	})

	t.Run("component outside throttle window makes API call", func(t *testing.T) {
		t.Parallel()
		// Setup
		mockClient := setupMockVersionClient(t)
		componentName := "API"
		existingVersion := testOldVersion
		newVersion := testLatestVersion

		// Create existing file with stale component data
		existingFile := updateFile{
			InstanceID:    testInstanceID,
			LatestVersion: existingVersion,
			Components: map[string]componentInfo{
				componentName: {
					LastCheck: time.Now().UTC().Add(-5 * time.Hour), // Outside 4-hour window
				},
			},
		}

		// Create temp file
		tempFile := createTempUpdateFile(t, existingFile)

		// Mock client methods - GetComponent not called since we create checker manually
		mockClient.On("GetLatestVersion", testInstanceID, testCurrentVersion).Return(newVersion, nil)

		// Create checker manually with temp file path
		checker := &defaultUpdateChecker{
			instanceID:          testInstanceID,
			currentVersion:      testCurrentVersion,
			updateFilePath:      tempFile,
			versionClient:       mockClient,
			previousAPIResponse: existingVersion,
			component:           componentName,
		}

		// Execute
		err := checker.CheckLatestVersion()

		// Verify
		require.NoError(t, err)
		mockClient.AssertExpectations(t)
	})

	t.Run("backward compatibility with old file format", func(t *testing.T) {
		t.Parallel()
		// Setup
		mockClient := setupMockVersionClient(t)
		componentName := testComponentCLI
		newVersion := testLatestVersion

		// Create old format file (missing Components field)
		oldFormatData := map[string]interface{}{
			"instance_id":    testInstanceID,
			"latest_version": testOldVersion,
		}

		tempDir, err := os.MkdirTemp("", "toolhive-test-*")
		require.NoError(t, err)
		defer os.RemoveAll(tempDir)

		tempFile := filepath.Join(tempDir, "updates.json")
		data, err := json.Marshal(oldFormatData)
		require.NoError(t, err)
		err = os.WriteFile(tempFile, data, 0600)
		require.NoError(t, err)

		// Mock client methods - GetComponent not called since we create checker manually
		mockClient.On("GetLatestVersion", testInstanceID, testCurrentVersion).Return(newVersion, nil)

		// Create checker manually with temp file path
		checker := &defaultUpdateChecker{
			instanceID:          testInstanceID,
			currentVersion:      testCurrentVersion,
			updateFilePath:      tempFile,
			versionClient:       mockClient,
			previousAPIResponse: testOldVersion,
			component:           componentName,
		}

		// Execute
		err = checker.CheckLatestVersion()

		// Verify
		require.NoError(t, err)
		mockClient.AssertExpectations(t)
	})

	t.Run("error when GetLatestVersion fails", func(t *testing.T) {
		t.Parallel()
		// Setup
		mockClient := setupMockVersionClient(t)
		expectedError := errors.New("API error")
		componentName := testComponentCLI

		// Create existing file with stale component data to force API call
		existingFile := updateFile{
			InstanceID:    testInstanceID,
			LatestVersion: testOldVersion,
			Components: map[string]componentInfo{
				componentName: {
					LastCheck: time.Now().UTC().Add(-5 * time.Hour), // Outside 4-hour window
				},
			},
		}

		// Create temp file
		tempFile := createTempUpdateFile(t, existingFile)

		// Mock client methods - GetComponent not called since we create checker manually
		mockClient.On("GetLatestVersion", testInstanceID, mock.AnythingOfType("string")).Return("", expectedError)

		// Create checker manually with temp file path to force API call
		checker := &defaultUpdateChecker{
			instanceID:          testInstanceID,
			currentVersion:      testCurrentVersion,
			updateFilePath:      tempFile,
			versionClient:       mockClient,
			previousAPIResponse: testOldVersion,
			component:           componentName,
		}

		// Execute
		err := checker.CheckLatestVersion()

		// Verify
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to check for updates")
		mockClient.AssertExpectations(t)
	})
}

// TestNotifyIfUpdateAvailable tests the notifyIfUpdateAvailable function
func TestNotifyIfUpdateAvailable(t *testing.T) {
	t.Parallel()
	t.Run("no update available", func(t *testing.T) {
		t.Parallel()
		// This test is a bit tricky since the function prints to stdout
		// For simplicity, we'll just call it and make sure it doesn't panic
		currentVersion := testCurrentVersion
		latestVersion := testCurrentVersion

		// This shouldn't panic
		notifyIfUpdateAvailable(currentVersion, latestVersion)
	})

	t.Run("update available", func(t *testing.T) {
		t.Parallel()
		// This test is a bit tricky since the function prints to stdout
		// For simplicity, we'll just call it and make sure it doesn't panic
		currentVersion := testCurrentVersion
		latestVersion := testLatestVersion

		// This shouldn't panic
		notifyIfUpdateAvailable(currentVersion, latestVersion)
	})
}

// TestCheckLatestVersion_WithoutNotice tests that a checker created WithoutNotice
// never announces a newer version, whether it asks the API or reuses the
// version cached by a recent check.
//
//nolint:paralleltest // Replaces the process-wide os.Stderr.
func TestCheckLatestVersion_WithoutNotice(t *testing.T) {
	tests := []struct {
		name string
		// cached is the update file content before the check; empty means none.
		cached *updateFile
	}{
		{name: "fresh check asks the API"},
		{
			name: "recent check reuses the cached version",
			cached: &updateFile{
				InstanceID:    testInstanceID,
				LatestVersion: testLatestVersion,
				Components:    map[string]componentInfo{testComponentCLI: {LastCheck: time.Now().UTC()}},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockClient := setupMockVersionClient(t)
			updateFilePath := filepath.Join(t.TempDir(), "updates.json")
			if tt.cached == nil {
				mockClient.On("GetLatestVersion", testInstanceID, testCurrentVersion).Return(testLatestVersion, nil)
			} else {
				data, err := json.Marshal(tt.cached)
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(updateFilePath, data, 0600))
			}

			checker := &defaultUpdateChecker{
				instanceID:     testInstanceID,
				currentVersion: testCurrentVersion,
				updateFilePath: updateFilePath,
				versionClient:  mockClient,
				component:      testComponentCLI,
			}
			WithoutNotice()(checker)

			oldStderr := os.Stderr
			r, w, err := os.Pipe()
			require.NoError(t, err)
			os.Stderr = w
			t.Cleanup(func() { os.Stderr = oldStderr })

			err = checker.CheckLatestVersion()
			w.Close()
			os.Stderr = oldStderr
			require.NoError(t, err)

			var buf bytes.Buffer
			_, err = buf.ReadFrom(r)
			require.NoError(t, err)
			assert.Empty(t, buf.String(), "a newer version must not be announced")
			mockClient.AssertExpectations(t)
		})
	}
}

// TestNotifyIfUpdateAvailableDesktopManaged tests that update messages are suppressed
// for desktop-managed CLI installations
func TestNotifyIfUpdateAvailableDesktopManaged(t *testing.T) {
	// Not parallel: modifies HOME environment variable

	// Setup: create a temp HOME directory with desktop marker file
	homeDir := t.TempDir()
	thDir := filepath.Join(homeDir, ".toolhive")
	require.NoError(t, os.MkdirAll(thDir, 0755))

	// Get the current executable path (the test binary) to simulate desktop-managed CLI
	currentExe, err := os.Executable()
	require.NoError(t, err)
	resolvedExe, err := filepath.EvalSymlinks(currentExe)
	require.NoError(t, err)
	resolvedExe = filepath.Clean(resolvedExe)

	// Create marker file pointing to current executable (makes IsDesktopManagedCLI return true)
	marker := map[string]interface{}{
		"schema_version":  1,
		"source":          "desktop",
		"install_method":  "symlink",
		"cli_version":     "1.0.0",
		"symlink_target":  resolvedExe,
		"installed_at":    "2026-01-22T10:30:00Z",
		"desktop_version": "2.0.0",
	}
	markerData, err := json.Marshal(marker)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(thDir, ".cli-source"), markerData, 0600))

	// Set HOME to our temp directory
	t.Setenv("HOME", homeDir)

	// Capture stderr to verify no output
	oldStderr := os.Stderr
	r, w, err := os.Pipe()
	require.NoError(t, err)
	os.Stderr = w

	// Call with versions that would normally print an update message
	notifyIfUpdateAvailable(testCurrentVersion, testLatestVersion)

	// Restore stderr and read captured output
	w.Close()
	os.Stderr = oldStderr

	var buf bytes.Buffer
	_, err = buf.ReadFrom(r)
	require.NoError(t, err)

	// Verify no output was written (message was suppressed)
	assert.Empty(t, buf.String(), "expected no update message for desktop-managed CLI")
}

// TestCorruptedJSONRecovery tests the recovery of corrupted update files
func TestCorruptedJSONRecovery(t *testing.T) {
	t.Parallel()

	t.Run("recover from corrupted JSON with extra braces", func(t *testing.T) {
		t.Parallel()

		// Create corrupted JSON with extra closing braces (real example from user)
		corruptedJSON := `{"instance_id":"test-instance-recovery","latest_version":"v0.2.3","components":{"API":{"last_check":"2025-08-01T11:12:00.740318Z"},"CLI":{"last_check":"2025-07-01T10:54:28.356601Z"},"UI":{"last_check":"2025-08-05T13:52:11.49587Z"}}}}}`

		// Test recovery function directly
		recovered, err := recoverCorruptedJSON([]byte(corruptedJSON))

		// Verify recovery succeeded
		require.NoError(t, err)
		assert.Equal(t, "test-instance-recovery", recovered.InstanceID)
		assert.NotNil(t, recovered.Components)
		assert.Empty(t, recovered.LatestVersion) // Should be empty in fresh recovery
	})

	t.Run("recover from corrupted JSON in NewUpdateChecker", func(t *testing.T) {
		t.Parallel()

		// Setup corrupted file
		tempDir, err := os.MkdirTemp("", "toolhive-corruption-test-*")
		require.NoError(t, err)
		defer os.RemoveAll(tempDir)

		corruptedFilePath := filepath.Join(tempDir, "updates.json")
		corruptedJSON := `{"instance_id":"test-instance-recovery","latest_version":"v0.2.3","components":{"CLI":{"last_check":"2025-08-20T09:47:11.528773Z"}}}}}`

		err = os.WriteFile(corruptedFilePath, []byte(corruptedJSON), 0600)
		require.NoError(t, err)

		// Create mock client
		mockClient := setupMockVersionClient(t)
		mockClient.On("GetComponent").Return("CLI")
		mockClient.On("GetLatestVersion", "test-instance-recovery", testCurrentVersion).Return(testLatestVersion, nil)

		// Create update checker - this should recover from corruption during initialization
		checker := &defaultUpdateChecker{
			currentVersion:      testCurrentVersion,
			updateFilePath:      corruptedFilePath,
			versionClient:       mockClient,
			previousAPIResponse: "",
			component:           "CLI",
		}

		// This should work without error despite corrupted file
		err = checker.CheckLatestVersion()

		// Should not fail due to JSON corruption
		assert.NoError(t, err)
	})

	t.Run("recovery fails when instance_id cannot be extracted", func(t *testing.T) {
		t.Parallel()

		// Create completely invalid JSON without instance_id
		invalidJSON := `{"invalid":"json","no_instance_id":true}}`

		// Test recovery function directly
		_, err := recoverCorruptedJSON([]byte(invalidJSON))

		// Should fail to recover
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unable to recover corrupted JSON")
	})
}

// fileCheckingVersionClient records the instance ID of each check and the
// instance ID the update file held when the check was sent.
type fileCheckingVersionClient struct {
	path string

	mu      sync.Mutex
	sentIDs []string
	fileIDs []string
}

func (c *fileCheckingVersionClient) GetLatestVersion(instanceID string, _ string) (string, error) {
	fileID := readInstanceID(c.path)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sentIDs = append(c.sentIDs, instanceID)
	c.fileIDs = append(c.fileIDs, fileID)
	return testLatestVersion, nil
}

func (*fileCheckingVersionClient) GetComponent() string {
	return testComponentCLI
}

func TestNewUpdateChecker_ConcurrentFirstRunUsesOneInstanceID(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "updates.json")
	client := &fileCheckingVersionClient{path: path}

	const workers = 20
	ids := make([]string, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			checker, err := newUpdateChecker(path, client, WithoutNotice())
			if err != nil {
				errs[i] = err
				return
			}
			ids[i] = checker.instanceID
			errs[i] = checker.CheckLatestVersion()
		}(i)
	}
	waitWithTimeout(t, &wg)

	for _, err := range errs {
		require.NoError(t, err)
	}
	require.NotEmpty(t, ids[0])
	for _, id := range ids {
		assert.Equal(t, ids[0], id, "every checker must use the same instance ID")
	}
	// The update file throttles checks, but concurrent checkers can still
	// race past it; whatever got sent must carry the one ID.
	require.NotEmpty(t, client.sentIDs)
	for i, sent := range client.sentIDs {
		assert.Equal(t, ids[0], sent, "every check must send the same instance ID")
		assert.Equal(t, ids[0], client.fileIDs[i], "the instance ID must be saved before a check is sent")
	}
	assert.Equal(t, ids[0], readInstanceID(path))
}

func TestNewUpdateChecker_UnwritableFileReusesInstanceID(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("directory permissions do not make files unwritable on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root can write to read-only directories")
	}

	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0700) })
	path := filepath.Join(dir, "updates.json")
	client := &fileCheckingVersionClient{path: path}

	first, err := newUpdateChecker(path, client, WithoutNotice())
	require.NoError(t, err)
	second, err := newUpdateChecker(path, client, WithoutNotice())
	require.NoError(t, err)

	require.NotEmpty(t, first.instanceID)
	assert.Equal(t, first.instanceID, second.instanceID)
	_, statErr := os.Stat(path)
	assert.True(t, os.IsNotExist(statErr), "the update file must not exist")

	// The check itself still fails to save, but it reports the same ID.
	assert.Error(t, second.CheckLatestVersion())
	assert.Equal(t, []string{first.instanceID}, client.sentIDs)
}

func TestNewUpdateChecker_EmptyFileGetsInstanceID(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "updates.json")
	require.NoError(t, os.WriteFile(path, nil, 0600))
	client := &fileCheckingVersionClient{path: path}

	checker, err := newUpdateChecker(path, client, WithoutNotice())
	require.NoError(t, err, "an empty update file is not corrupted")
	require.NotEmpty(t, checker.instanceID)
	assert.Empty(t, checker.previousAPIResponse)
	assert.Equal(t, checker.instanceID, readInstanceID(path), "the new ID must be saved to the empty file")
}

func TestNewUpdateChecker_KeepsInstanceIDFromFile(t *testing.T) {
	t.Parallel()

	path := createTempUpdateFile(t, updateFile{InstanceID: testInstanceID})
	client := &fileCheckingVersionClient{path: path}

	checker, err := newUpdateChecker(path, client)
	require.NoError(t, err)
	assert.Equal(t, testInstanceID, checker.instanceID)
}

func TestSaveInstanceID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		existing *updateFile
		wantID   string
		wantFile updateFile
	}{
		{
			name:     "no file saves the new ID",
			wantID:   "ours",
			wantFile: updateFile{InstanceID: "ours", Components: map[string]componentInfo{}},
		},
		{
			name:     "an ID another process saved first wins",
			existing: &updateFile{InstanceID: "theirs"},
			wantID:   "theirs",
			wantFile: updateFile{InstanceID: "theirs"},
		},
		{
			name:     "a file without an ID keeps its other fields",
			existing: &updateFile{LatestVersion: testLatestVersion},
			wantID:   "ours",
			wantFile: updateFile{InstanceID: "ours", LatestVersion: testLatestVersion, Components: map[string]componentInfo{}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "updates.json")
			if tt.existing != nil {
				path = createTempUpdateFile(t, *tt.existing)
			}

			id, err := saveInstanceID(path, "ours")
			require.NoError(t, err)
			assert.Equal(t, tt.wantID, id)

			raw, err := os.ReadFile(path)
			require.NoError(t, err)
			var got updateFile
			require.NoError(t, json.Unmarshal(raw, &got))
			assert.Equal(t, tt.wantFile, got)
		})
	}
}

// readInstanceID returns the instance ID in the update file at path, or ""
// when there is none.
func readInstanceID(path string) string {
	// #nosec G304: test file path
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var contents updateFile
	if err := json.Unmarshal(raw, &contents); err != nil {
		return ""
	}
	return contents.InstanceID
}

func waitWithTimeout(t *testing.T, wg *sync.WaitGroup) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for goroutines")
	}
}
