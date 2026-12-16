// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package updates contains logic for checking if an update is available for ToolHive.
package updates

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/adrg/xdg"
	"github.com/google/uuid"
	"golang.org/x/mod/semver"

	"github.com/stacklok/toolhive/pkg/desktop"
	"github.com/stacklok/toolhive/pkg/fileutils"
	"github.com/stacklok/toolhive/pkg/lockfile"
	"github.com/stacklok/toolhive/pkg/versions"
)

// UpdateChecker is an interface for checking if a new version of ToolHive is available.
type UpdateChecker interface {
	// CheckLatestVersion checks if a new version of ToolHive is available
	// and, unless the checker was created WithoutNotice, prints a message to
	// stderr when one is.
	CheckLatestVersion() error
}

// CheckerOption configures the UpdateChecker NewUpdateChecker returns.
type CheckerOption func(*defaultUpdateChecker)

// WithoutNotice keeps the checker from printing a message when a newer version
// is available. Servers such as vMCP use it, because the message is meant for a
// user at a terminal, not for server logs. The check is still reported and
// throttled as usual.
func WithoutNotice() CheckerOption {
	return func(d *defaultUpdateChecker) {
		d.withoutNotice = true
	}
}

// NewUpdateChecker creates a new instance of UpdateChecker.
//
// The instance ID is resolved once per process: when the update file holds no
// ID yet, a new one is written to it under the file lock before any check is
// sent, and if that write fails, the process keeps reusing the same ID instead
// of creating a new one for every checker.
func NewUpdateChecker(versionClient VersionClient, opts ...CheckerOption) (UpdateChecker, error) {
	path, err := xdg.DataFile(updateFilePathSuffix)
	if err != nil {
		return nil, fmt.Errorf("unable to access update file path %w", err)
	}
	return newUpdateChecker(path, versionClient, opts...)
}

// CheckInterval is the minimum time between two update checks for the same
// component.
const CheckInterval = 30 * time.Minute

const updateFilePathSuffix = "toolhive/updates.json"

// TryGetAnonymousID returns the instance ID from the updates file if it exists.
// This is a read-only operation - it never generates a new ID.
// Returns empty string if the file doesn't exist or doesn't contain an instance ID.
// Use this for optional features like metrics that shouldn't trigger ID generation.
// TODO this should probably be extracted into its own package to handle instance ID generation.
func TryGetAnonymousID() (string, error) {
	path, err := xdg.DataFile(updateFilePathSuffix)
	if err != nil {
		return "", fmt.Errorf("unable to access update file path: %w", err)
	}

	// #nosec G304: File path is not configurable at this time.
	rawContents, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			// File doesn't exist yet - return empty (don't generate)
			return "", nil
		}
		return "", fmt.Errorf("failed to read update file: %w", err)
	}

	var contents updateFile
	if err := json.Unmarshal(rawContents, &contents); err != nil {
		// If corrupted, try to recover the instance ID
		if recoveredFile, recoverErr := recoverCorruptedJSON(rawContents); recoverErr == nil {
			return recoveredFile.InstanceID, nil
		}
		return "", fmt.Errorf("failed to deserialize update file: %w", err)
	}

	// Return whatever is in the file, even if empty
	return contents.InstanceID, nil
}

// componentInfo represents component-specific update timing information.
type componentInfo struct {
	LastCheck time.Time `json:"last_check"`
}

// updateFile represents the structure of the update file.
type updateFile struct {
	InstanceID    string                   `json:"instance_id"`
	LatestVersion string                   `json:"latest_version"`
	Components    map[string]componentInfo `json:"components"`
}

type defaultUpdateChecker struct {
	instanceID          string
	currentVersion      string
	previousAPIResponse string
	updateFilePath      string
	versionClient       VersionClient
	component           string
	withoutNotice       bool
}

func (d *defaultUpdateChecker) CheckLatestVersion() error {
	// Read the current update file to get component-specific data
	var currentFile updateFile
	// #nosec G304: File path is not configurable at this time.
	rawContents, err := os.ReadFile(d.updateFilePath)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to read update file: %w", err)
	}

	// Initialize file structure if it doesn't exist or is empty
	if os.IsNotExist(err) || len(rawContents) == 0 {
		currentFile = updateFile{
			InstanceID: d.instanceID,
			Components: make(map[string]componentInfo),
		}
	} else {
		if err := json.Unmarshal(rawContents, &currentFile); err != nil {
			// If the file is corrupted, attempt to recover
			if recoveredFile, recoverErr := recoverCorruptedJSON(rawContents); recoverErr == nil {
				currentFile = recoveredFile
				// Note: Recovered corrupted update file, preserving instance ID
			} else {
				return fmt.Errorf("failed to deserialize update file: %w", err)
			}
		}

		// Initialize components map if it doesn't exist (for backward compatibility)
		if currentFile.Components == nil {
			currentFile.Components = make(map[string]componentInfo)
		}

		// Use the instance ID from file, but fallback to the one we generated
		if currentFile.InstanceID == "" {
			currentFile.InstanceID = d.instanceID
		}
	}

	// Check component-specific timing
	if componentData, exists := currentFile.Components[d.component]; exists {
		if time.Since(componentData.LastCheck) < CheckInterval {
			// If it is too soon - notify the user if we already know there is
			// an update, then exit.
			d.notify(currentFile.LatestVersion)
			return nil
		}
	}

	// If the component data is stale or does not exist - get the latest version
	// from the API.
	latestVersion, err := d.versionClient.GetLatestVersion(currentFile.InstanceID, d.currentVersion)
	if err != nil {
		return fmt.Errorf("failed to check for updates: %w", err)
	}

	d.notify(latestVersion)

	// Update shared latest version and component-specific timing
	currentFile.LatestVersion = latestVersion
	currentFile.Components[d.component] = componentInfo{
		LastCheck: time.Now().UTC(),
	}

	// Write the updated file
	updatedData, err := json.Marshal(currentFile)
	if err != nil {
		return fmt.Errorf("failed to marshal updated data: %w", err)
	}

	// Acquire lock just before writing to minimize lock time
	lockPath := d.updateFilePath + ".lock"
	lockFile := lockfile.NewTrackedLock(lockPath)
	if err := lockFile.Lock(); err != nil {
		return fmt.Errorf("failed to acquire lock on update file: %w", err)
	}
	defer lockfile.ReleaseTrackedLock(lockPath, lockFile)

	// Write atomically, so a reader without the lock never sees a torn file.
	if err := fileutils.AtomicWriteFile(d.updateFilePath, updatedData, 0600); err != nil {
		return fmt.Errorf("failed to write updated file: %w", err)
	}

	return nil
}

// newUpdateChecker creates an update checker for the update file at path.
func newUpdateChecker(path string, versionClient VersionClient, opts ...CheckerOption) (*defaultUpdateChecker, error) {
	// Get component name for component-specific data
	component := getComponentFromVersionClient(versionClient)

	// Read the instance ID and the last reported version from the file if it
	// exists. An empty file holds no ID, as in CheckLatestVersion.
	var fileInstanceID, previousVersion string
	// #nosec G304: File path is not configurable at this time.
	rawContents, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, fmt.Errorf("failed to read update file: %w", err)
		}
	} else if len(rawContents) > 0 {
		var contents updateFile
		err = json.Unmarshal(rawContents, &contents)
		if err != nil {
			// If the file is corrupted, attempt to recover
			if recoveredFile, recoverErr := recoverCorruptedJSON(rawContents); recoverErr == nil {
				contents = recoveredFile
				// Note: Update file is corrupted, attempting to preserve instance ID
			} else {
				return nil, fmt.Errorf("failed to deserialize update file: %w", err)
			}
		}
		fileInstanceID = contents.InstanceID
		previousVersion = contents.LatestVersion
	}

	checker := &defaultUpdateChecker{
		currentVersion:      versions.GetVersionInfo().Version,
		instanceID:          processInstanceID(path, fileInstanceID),
		updateFilePath:      path,
		versionClient:       versionClient,
		previousAPIResponse: previousVersion,
		component:           component,
	}
	for _, opt := range opts {
		opt(checker)
	}
	return checker, nil
}

var (
	instanceIDMu sync.Mutex
	// instanceIDs holds the instance ID this process reports, keyed by update
	// file path. Outside tests there is a single path, so a single entry.
	instanceIDs = make(map[string]string)
)

// processInstanceID returns the instance ID this process reports for the
// update file at path. fromFile is the ID read from the file, if any, and
// always wins. Otherwise the process reuses the ID it resolved earlier, or
// creates one, and saves it to the file before any check is sent. If saving
// fails, the in-memory ID is still reused for the life of the process, so an
// unwritable file cannot turn one machine into many instances.
func processInstanceID(path, fromFile string) string {
	instanceIDMu.Lock()
	defer instanceIDMu.Unlock()

	if fromFile != "" {
		instanceIDs[path] = fromFile
		return fromFile
	}

	id := instanceIDs[path]
	if id == "" {
		id = uuid.NewString()
	}
	saved, err := saveInstanceID(path, id)
	if err != nil {
		slog.Debug("could not save the update check instance ID, reusing it in memory", "error", err)
	} else {
		id = saved
	}
	instanceIDs[path] = id
	return id
}

// saveInstanceID writes id to the update file at path under the file lock,
// keeping the rest of the file. If another process saved an ID first, that ID
// is kept and returned instead.
func saveInstanceID(path, id string) (string, error) {
	lockPath := path + ".lock"
	lockFile := lockfile.NewTrackedLock(lockPath)
	if err := lockFile.Lock(); err != nil {
		return "", fmt.Errorf("failed to acquire lock on update file: %w", err)
	}
	defer lockfile.ReleaseTrackedLock(lockPath, lockFile)

	var contents updateFile
	// #nosec G304: File path is not configurable at this time.
	rawContents, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return "", fmt.Errorf("failed to read update file: %w", err)
	}
	if len(rawContents) > 0 {
		if err := json.Unmarshal(rawContents, &contents); err != nil {
			recoveredFile, recoverErr := recoverCorruptedJSON(rawContents)
			if recoverErr != nil {
				return "", fmt.Errorf("failed to deserialize update file: %w", err)
			}
			contents = recoveredFile
		}
	}
	if contents.InstanceID != "" {
		return contents.InstanceID, nil
	}

	contents.InstanceID = id
	if contents.Components == nil {
		contents.Components = make(map[string]componentInfo)
	}
	data, err := json.Marshal(contents)
	if err != nil {
		return "", fmt.Errorf("failed to marshal update file: %w", err)
	}
	// Write atomically, so a reader without the lock never sees a torn file.
	if err := fileutils.AtomicWriteFile(path, data, 0600); err != nil {
		return "", fmt.Errorf("failed to write update file: %w", err)
	}
	return id, nil
}

// notify announces a newer version unless the checker was created WithoutNotice.
func (d *defaultUpdateChecker) notify(latestVersion string) {
	if d.withoutNotice {
		return
	}
	notifyIfUpdateAvailable(d.currentVersion, latestVersion)
}

// getComponentFromVersionClient extracts the component name from a VersionClient.
func getComponentFromVersionClient(versionClient VersionClient) string {
	return versionClient.GetComponent()
}

func notifyIfUpdateAvailable(current, latest string) {
	// Desktop app manages its own updates, suppress CLI update message
	if desktop.IsDesktopManagedCLI() {
		return
	}
	// Print a meaningful message for people running local builds.
	if strings.HasPrefix(current, "build-") {
		// No need to compare versions, user is already aware they are not on the latest release.
		return
	}
	// Ensure both versions have the 'v' prefix for proper semantic version comparison
	if !semver.IsValid(current) {
		current = fmt.Sprintf("v%s", current)
	}
	if !semver.IsValid(latest) {
		latest = fmt.Sprintf("v%s", latest)
	}
	// Compare the versions ensuring their canonical forms
	if semver.Compare(semver.Canonical(current), semver.Canonical(latest)) < 0 {
		fmt.Fprintf(os.Stderr, "A new version of ToolHive is available: %s\nCurrently running: %s\n", latest, current)
	}
}

// recoverCorruptedJSON attempts to recover from common JSON corruption issues
// while preserving the instance_id to avoid regenerating it.
func recoverCorruptedJSON(rawContents []byte) (updateFile, error) {
	content := string(rawContents)

	// Extract the instance_id from the corrupted JSON and regenerate the file
	instanceIDRegex := regexp.MustCompile(`"instance_id":"([^"]+)"`)
	if matches := instanceIDRegex.FindStringSubmatch(content); len(matches) > 1 {
		return updateFile{
			InstanceID: matches[1],
			Components: make(map[string]componentInfo),
		}, nil
	}

	return updateFile{}, fmt.Errorf("unable to recover corrupted JSON")
}
