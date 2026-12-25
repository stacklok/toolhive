// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"bytes"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/container/images"
	"github.com/stacklok/toolhive/pkg/container/templates"
)

// The generated Dockerfile carries environment values in ENV instructions, and
// build values can come from the secrets store, so none may reach the log.
//
//nolint:paralleltest // slog.SetDefault mutates process-global state
func TestBuildImageFromTemplateKeepsEnvValuesOutOfLogs(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	runtimeConfig := templates.GetDefaultRuntimeConfig(templates.TransportTypeNPX)
	runtimeConfig.RuntimeEnv = map[string]string{"CACHE_URL": "runtime-env-value"}
	templateData := templates.TemplateData{
		MCPPackage:    "example-package",
		BuildEnv:      map[string]string{"NPM_TOKEN": "build-env-value"},
		RuntimeConfig: &runtimeConfig,
	}

	_, err := buildImageFromTemplateWithName(
		t.Context(), &images.NoopImageManager{}, templates.TransportTypeNPX, "example-package", templateData, "")
	require.NoError(t, err)

	require.Contains(t, logs.String(), "Building Docker image for package", "debug output must be captured")
	assert.NotContains(t, logs.String(), "build-env-value")
	assert.NotContains(t, logs.String(), "runtime-env-value")
}
