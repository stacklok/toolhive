// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package apple

import (
	"fmt"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/stacklok/toolhive-core/permissions"
	"github.com/stacklok/toolhive/pkg/container/runtime"
	"github.com/stacklok/toolhive/pkg/ignore"
)

// readOnlyScratchPaths are the writable tmpfs paths added when ReadOnlyRootfs is enabled,
// matching ToolHive's Docker/Podman read-only rootfs defaults.
var readOnlyScratchPaths = []string{"/tmp", "/var/tmp", "/run"}

// readOnlyScratchTmpfsOptions mirrors Docker's read-only rootfs scratch mount options
// and is appended when the detected apple/container CLI supports `--tmpfs path:options` (1.3.0+).
const readOnlyScratchTmpfsOptions = "rw,nosuid,nodev,noexec,size=64m"

func getPermissionConfigFromProfile(
	profile *permissions.Profile,
	transportType string,
	ignoreConfig *ignore.Config,
) (_ *runtime.PermissionConfig, err error) {
	// Overlay artifacts are created per mount. When building the config fails
	// after some exist, remove them all so a failed run leaves nothing behind.
	var processors []*ignore.Processor
	defer func() {
		if err == nil {
			return
		}
		for _, processor := range processors {
			if cleanupErr := processor.Cleanup(); cleanupErr != nil {
				slog.Warn("failed to clean up ignore overlay artifacts", "error", cleanupErr)
			}
		}
	}()

	switch transportType {
	case "sse", "stdio", "inspector", "streamable-http":
		// valid
	default:
		return nil, fmt.Errorf("unsupported transport type: %s", transportType)
	}

	networkMode := ""
	if profile != nil && profile.Network != nil {
		networkMode = strings.TrimSpace(profile.Network.Mode)
	}

	if strings.EqualFold(networkMode, "host") {
		return nil, fmt.Errorf(
			"network mode %q is not supported by the Apple container runtime because containers run in isolated Linux VMs",
			networkMode,
		)
	}

	if profile != nil && profile.Privileged {
		return nil, fmt.Errorf("privileged mode is not supported by the Apple container runtime")
	}

	config := &runtime.PermissionConfig{
		Mounts:      []runtime.Mount{},
		NetworkMode: networkMode,
		CapDrop:     []string{"ALL"},
		CapAdd:      []string{},
	}

	if profile != nil {
		if err := addReadOnlyMounts(config, profile.Read, ignoreConfig, &processors); err != nil {
			return nil, err
		}
		if err := addReadWriteMounts(config, profile.Write, ignoreConfig, &processors); err != nil {
			return nil, err
		}
	}

	if err := validateBindMounts(config.Mounts); err != nil {
		return nil, err
	}

	return config, nil
}

func addReadOnlyMounts(
	config *runtime.PermissionConfig,
	mounts []permissions.MountDeclaration,
	ignoreConfig *ignore.Config,
	processors *[]*ignore.Processor,
) error {
	for _, mountDecl := range mounts {
		source, target, err := mountDecl.Parse()
		if err != nil {
			slog.Warn("skipping invalid mount declaration", "mount", mountDecl, "error", err)
			continue
		}
		if strings.Contains(source, "://") {
			slog.Warn("resource URI mounts not yet supported", "source", source)
			continue
		}

		absPath, ok := convertRelativePathToAbsolute(source, mountDecl)
		if !ok {
			continue
		}
		cleanSource := filepath.Clean(absPath)
		cleanTarget := path.Clean(target)

		duplicate := false
		for _, existing := range config.Mounts {
			if path.Clean(existing.Target) != cleanTarget {
				continue
			}
			if filepath.Clean(existing.Source) != cleanSource {
				return fmt.Errorf(
					"conflicting mounts for target %q: %q conflicts with %q",
					target, existing.Source, absPath,
				)
			}
			duplicate = true
			break
		}
		if duplicate {
			continue
		}

		config.Mounts = append(config.Mounts, runtime.Mount{
			Source:   absPath,
			Target:   target,
			ReadOnly: true,
			Type:     runtime.MountTypeBind,
		})

		if err := addIgnoreOverlays(config, absPath, target, ignoreConfig, processors); err != nil {
			return err
		}
	}
	return nil
}

func addReadWriteMounts(
	config *runtime.PermissionConfig,
	mounts []permissions.MountDeclaration,
	ignoreConfig *ignore.Config,
	processors *[]*ignore.Processor,
) error {
	for _, mountDecl := range mounts {
		source, target, err := mountDecl.Parse()
		if err != nil {
			slog.Warn("skipping invalid mount declaration", "mount", mountDecl, "error", err)
			continue
		}
		if strings.Contains(source, "://") {
			slog.Warn("resource URI mounts not yet supported", "source", source)
			continue
		}

		absPath, ok := convertRelativePathToAbsolute(source, mountDecl)
		if !ok {
			continue
		}
		cleanSource := filepath.Clean(absPath)
		cleanTarget := path.Clean(target)

		alreadyMounted := false
		for idx, existing := range config.Mounts {
			if path.Clean(existing.Target) != cleanTarget {
				continue
			}
			if filepath.Clean(existing.Source) != cleanSource {
				return fmt.Errorf(
					"conflicting mounts for target %q: %q conflicts with %q",
					target, existing.Source, absPath,
				)
			}
			config.Mounts[idx].ReadOnly = false
			alreadyMounted = true
			break
		}

		if alreadyMounted {
			// The read-only pass already added the .thvignore overlays for
			// this target; adding them again would pass duplicate --volume
			// arguments for every ignored path.
			continue
		}

		config.Mounts = append(config.Mounts, runtime.Mount{
			Source:   absPath,
			Target:   target,
			ReadOnly: false,
			Type:     runtime.MountTypeBind,
		})
		if err := addIgnoreOverlays(config, absPath, target, ignoreConfig, processors); err != nil {
			return err
		}
	}
	return nil
}

// addIgnoreOverlays processes ignore patterns for a mount and adds overlay
// mounts. It returns an error when an ignore file exists but cannot be read,
// or when a path it names cannot be hidden, so the container is not started
// with that path visible. A missing ignore file is not an error.
func addIgnoreOverlays(
	config *runtime.PermissionConfig,
	sourceDir, containerPath string,
	ignoreConfig *ignore.Config,
	processors *[]*ignore.Processor,
) error {
	if ignoreConfig == nil {
		return nil
	}

	ignoreProcessor := ignore.NewProcessor(ignoreConfig)
	*processors = append(*processors, ignoreProcessor)

	if ignoreConfig.LoadGlobal {
		if err := ignoreProcessor.LoadGlobal(); err != nil {
			return fmt.Errorf("failed to load global ignore patterns "+
				"(fix the file, or disable global patterns with thv run --ignore-globally=false): %w", err)
		}
	}

	if err := ignoreProcessor.LoadLocal(sourceDir); err != nil {
		return fmt.Errorf("failed to load ignore patterns for mount %s: %w", sourceDir, err)
	}

	overlayMounts, err := ignoreProcessor.GetOverlayMounts(sourceDir, containerPath)
	if err != nil {
		return fmt.Errorf("failed to set up .thvignore overlays for mount %s: %w", sourceDir, err)
	}
	for _, overlayMount := range overlayMounts {
		config.Mounts = append(config.Mounts, runtime.Mount{
			Source:   overlayMount.HostPath,
			Target:   overlayMount.ContainerPath,
			ReadOnly: false,
			Type:     runtime.MountTypeBind,
		})
		slog.Debug("added bind overlay for ignored path",
			"host_path", overlayMount.HostPath,
			"container_path", overlayMount.ContainerPath)
	}
	return nil
}

func convertRelativePathToAbsolute(source string, mountDecl permissions.MountDeclaration) (string, bool) {
	if filepath.IsAbs(source) {
		return source, true
	}

	absPath, err := filepath.Abs(source)
	if err != nil {
		slog.Warn("failed to convert to absolute path", "mount", mountDecl, "error", err)
		return "", false
	}

	slog.Debug("converting relative path to absolute", "mount", mountDecl, "abs_path", absPath)
	return absPath, true
}

func validateBindMounts(mounts []runtime.Mount) error {
	type bindDir struct {
		rawSource string
		canonical string
		info      os.FileInfo
	}
	type bindFile struct {
		rawSource string
		canonical string
	}

	var bindDirs []bindDir
	var bindFiles []bindFile

	for _, mnt := range mounts {
		if mnt.Type == runtime.MountTypeTmpfs {
			// Reject ':' and ',' in tmpfs targets so user-supplied paths cannot
			// smuggle mount options on newer apple/container builds or create
			// unexpected literal paths on 1.0.x.
			if strings.ContainsAny(mnt.Target, ":,") {
				return fmt.Errorf(
					"tmpfs mount target %q contains ':' or ',', which is not supported by Apple container --tmpfs",
					mnt.Target,
				)
			}
			continue
		}
		if strings.Contains(mnt.Source, ":") || strings.Contains(mnt.Target, ":") {
			return fmt.Errorf(
				"bind mount path %q -> %q contains ':', which is not supported by Apple container --volume",
				mnt.Source, mnt.Target,
			)
		}

		info, err := os.Stat(mnt.Source)
		if err != nil {
			continue
		}
		canonical := canonicalBindSource(mnt.Source)
		if info.IsDir() {
			bindDirs = append(bindDirs, bindDir{
				rawSource: mnt.Source,
				canonical: canonical,
				info:      info,
			})
		} else {
			bindFiles = append(bindFiles, bindFile{
				rawSource: mnt.Source,
				canonical: canonical,
			})
		}
	}

	// On apple/container (tested through 1.7.1), bind-mounting a host file
	// alongside its immediate parent host directory causes the parent directory
	// mount to disappear or appear empty inside the container, regardless of
	// mount order or container destination paths. Compare via both canonical
	// path and os.SameFile so case-insensitive APFS aliases (e.g. Project vs
	// project) are also detected.
	for _, bf := range bindFiles {
		parent := filepath.Dir(bf.canonical)
		parentInfo, parentErr := os.Stat(parent)
		for _, bd := range bindDirs {
			if bd.canonical == parent || (parentErr == nil && os.SameFile(bd.info, parentInfo)) {
				return fmt.Errorf(
					"bind mount file %q cannot be mounted alongside its immediate parent directory %q "+
						"on the Apple container runtime (apple/container drops or empties the directory mount); "+
						"mount the directory alone or place the file in a different directory",
					bf.rawSource, bd.rawSource,
				)
			}
		}
	}
	return nil
}

func canonicalBindSource(src string) string {
	cleaned := filepath.Clean(src)
	if resolved, err := filepath.EvalSymlinks(cleaned); err == nil {
		return filepath.Clean(resolved)
	}
	return cleaned
}

func appendMountArgs(args []string, permConfig *runtime.PermissionConfig, supportsTmpfsOptions bool) ([]string, error) {
	if permConfig == nil {
		return args, nil
	}
	if err := validateBindMounts(permConfig.Mounts); err != nil {
		return nil, err
	}

	mountedTargets := make(map[string]bool, len(permConfig.Mounts))
	for _, mnt := range permConfig.Mounts {
		mountedTargets[path.Clean(mnt.Target)] = true
		if mnt.Type == runtime.MountTypeTmpfs {
			args = append(args, "--tmpfs", mnt.Target)
			continue
		}

		// Use --volume rather than --mount for user bind mounts and .thvignore
		// overlays because apple/container's --volume accepts both files and
		// directories, whereas --mount rejects non-directory host paths.
		volSpec := fmt.Sprintf("%s:%s", mnt.Source, mnt.Target)
		if mnt.ReadOnly {
			volSpec += ":ro"
		}
		args = append(args, "--volume", volSpec)
	}

	if permConfig.ReadOnlyRootfs {
		args = append(args, "--read-only")
		for _, scratchPath := range readOnlyScratchPaths {
			if !mountedTargets[scratchPath] {
				// apple/container 1.3.0+ parses `--tmpfs path:options`; 1.0.x-1.2.2
				// treats `--tmpfs` as a bare destination path.
				tmpfsSpec := scratchPath
				if supportsTmpfsOptions {
					tmpfsSpec += ":" + readOnlyScratchTmpfsOptions
				}
				args = append(args, "--tmpfs", tmpfsSpec)
			}
		}
	}

	return args, nil
}

func appendSecurityArgs(args []string, permConfig *runtime.PermissionConfig) ([]string, error) {
	if permConfig == nil {
		return append(args, "--cap-drop", "ALL"), nil
	}

	if permConfig.Privileged {
		return nil, fmt.Errorf("privileged mode is not supported by the Apple container runtime")
	}

	for _, capName := range permConfig.CapDrop {
		args = append(args, "--cap-drop", capName)
	}
	for _, capName := range permConfig.CapAdd {
		args = append(args, "--cap-add", capName)
	}
	return args, nil
}
