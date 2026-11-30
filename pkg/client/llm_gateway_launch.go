// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"fmt"
	"slices"

	"github.com/stacklok/toolhive/pkg/llmgateway"
)

// ResolveLLMLaunch resolves how "thv llm run" starts a launch-mode client.
// name is either the client ID (e.g. "antigravity") or the client's binary
// name (e.g. "agy"). proxyBaseURL is the base URL of the localhost proxy the
// client must talk to; env values such as "ProxyOrigin" are derived from it.
//
// It only resolves the spec: it does not look the binary up on $PATH or start
// anything. An error is returned when name matches no client, or a client
// that is not configured at launch time (llmgateway.ModeLaunch).
func (cm *ClientManager) ResolveLLMLaunch(name, proxyBaseURL string) (llmgateway.LaunchSpec, error) {
	appCfg := cm.lookupLLMLaunchClient(name)
	switch {
	case appCfg == nil:
		return llmgateway.LaunchSpec{}, fmt.Errorf("unknown client %q", name)
	case appCfg.LLMGatewayMode == "":
		return llmgateway.LaunchSpec{}, fmt.Errorf("client %q does not support LLM gateway configuration", name)
	case appCfg.LLMGatewayMode != llmgateway.ModeLaunch:
		return llmgateway.LaunchSpec{}, fmt.Errorf(
			"client %q is not launched through \"thv llm run\"; configure it with \"thv llm setup\" instead",
			appCfg.ClientType)
	}

	applyCfg := llmgateway.ApplyConfig{ProxyBaseURL: proxyBaseURL}
	env := make([]string, 0, len(appCfg.LLMLaunchEnv))
	for _, spec := range appCfg.LLMLaunchEnv {
		val, err := envFileValueForSpec(spec, applyCfg)
		if err != nil {
			return llmgateway.LaunchSpec{}, err
		}
		env = append(env, spec.Name+"="+val)
	}
	return llmgateway.LaunchSpec{
		Client: string(appCfg.ClientType),
		Binary: appCfg.LLMBinaryName,
		Env:    env,
		Args:   slices.Clone(appCfg.LLMLaunchArgs),
	}, nil
}

// lookupLLMLaunchClient finds the client whose ID equals name, or else the
// LLM-gateway-capable client whose LLMBinaryName equals name.
func (cm *ClientManager) lookupLLMLaunchClient(name string) *clientAppConfig {
	if cfg := cm.lookupClientAppConfig(ClientApp(name)); cfg != nil {
		return cfg
	}
	for i := range cm.clientIntegrations {
		cfg := &cm.clientIntegrations[i]
		if cfg.LLMGatewayMode != "" && cfg.LLMBinaryName != "" && cfg.LLMBinaryName == name {
			return cfg
		}
	}
	return nil
}

// launchModeNoFilesError reports that a launch-mode client has no files to
// patch or revert, so a caller that reaches a file writer for it gets a clear
// error instead of a write to a meaningless path.
func launchModeNoFilesError(clientType ClientApp) error {
	return fmt.Errorf("client %q is configured at launch time by \"thv llm run\"; it has no files to configure",
		clientType)
}
