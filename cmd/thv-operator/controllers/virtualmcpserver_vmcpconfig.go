// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"context"
	stderrors "errors"
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/log"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/externalauthsupport"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/kubernetes/configmaps"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/oidc"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/runconfig/configmap/checksum"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/virtualmcpserverstatus"
	operatorvmcpconfig "github.com/stacklok/toolhive/cmd/thv-operator/pkg/vmcpconfig"
	"github.com/stacklok/toolhive/pkg/authserver"
	"github.com/stacklok/toolhive/pkg/groups"
	vmcptypes "github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/aggregator"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
	vmcpconfig "github.com/stacklok/toolhive/pkg/vmcp/config"
	"github.com/stacklok/toolhive/pkg/vmcp/workloads"
)

// ensureVmcpConfigConfigMap ensures the vmcp Config ConfigMap exists and is up to date.
// workloadInfos is the list of workloads in the group, passed in to ensure consistency
// across multiple calls that need the same workload list.
// telemetryCfg is the already-fetched MCPTelemetryConfig (nil when not referenced),
// passed through from handleConfigRefs to avoid redundant API calls.
// statusManager is used to set auth config conditions for any conversion failures.
func (r *VirtualMCPServerReconciler) ensureVmcpConfigConfigMap(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	typedWorkloads []workloads.TypedWorkload,
	telemetryCfg *mcpv1beta1.MCPTelemetryConfig,
	statusManager virtualmcpserverstatus.StatusManager,
) error {
	// Mirror admission before OIDC resolution can replace an omitted resource URL.
	if err := validateScopeAuthReference(vmcp.Spec.IncomingAuth); err != nil {
		return authInvalid(vmcp, statusManager, fmt.Sprintf("invalid scope authorization configuration: %v", err))
	}
	// Create OIDC resolver and converter for CRD-to-config transformation
	oidcResolver := oidc.NewResolver(r.Client)
	converter, err := operatorvmcpconfig.NewConverter(oidcResolver, r.Client,
		operatorvmcpconfig.WithDefaultRedisConfig(r.DefaultRedisConfig))
	if err != nil {
		return fmt.Errorf("failed to create vmcp converter: %w", err)
	}
	config, authServerRC, err := converter.Convert(ctx, vmcp, telemetryCfg)
	r.emitInlineTelemetryIgnoredEvent(vmcp)
	if err != nil {
		return r.handleConvertError(ctx, vmcp, typedWorkloads, statusManager, err)
	}

	// Reject invalid OIDC file paths (for example a relative jwksAuthTokenPath
	// from an inline MCPOIDCConfig) and unusable proxy token header settings
	// before they reach the ConfigMap. vMCP also checks them at startup, but a
	// failure there shows up only as a crash loop.
	if err := validateIncomingOIDCConfig(config); err != nil {
		return authInvalid(vmcp, statusManager, fmt.Sprintf("invalid incoming OIDC configuration: %v", err))
	}

	// Process outgoing auth configuration for both inline and discovered modes
	if err := r.processOutgoingAuth(ctx, vmcp, config, typedWorkloads, statusManager); err != nil {
		return err
	}

	// Auto-populate optimizer config from EmbeddingServerRef or emit warnings.
	if err := r.populateOptimizerEmbeddingService(ctx, vmcp, config); err != nil {
		return err
	}

	// Validate the assembled policy after resolving OIDC references and optimizer
	// configuration. Admission cannot validate the referenced gateway resource URL.
	if err := vmcpconfig.ValidateScopeAuthorization(config); err != nil {
		return authInvalid(vmcp, statusManager, fmt.Sprintf("invalid scope authorization configuration: %v", err))
	}

	// Validate the vmcp Config before creating the ConfigMap
	validator := operatorvmcpconfig.NewValidator()
	if err := validator.Validate(ctx, config); err != nil {
		return fmt.Errorf("invalid vmcp Config: %w", err)
	}

	// Cross-validate auth server RunConfig against backend strategies.
	// TODO: Move this into the operator's vmcpconfig.Validator wrapper so callers
	// don't need to know about the two-step validation sequence.
	if err := vmcpconfig.ValidateAuthServerIntegration(config, authServerRC); err != nil {
		message := fmt.Sprintf("invalid auth server integration: %v", err)
		statusManager.SetPhase(mcpv1beta1.VirtualMCPServerPhaseFailed)
		statusManager.SetMessage(message)
		statusManager.SetAuthServerConfigValidatedCondition(
			mcpv1beta1.ConditionReasonAuthServerConfigInvalid,
			message,
			metav1.ConditionFalse,
		)
		statusManager.SetObservedGeneration(vmcp.Generation)
		return &SpecValidationError{Message: message}
	}

	// Marshal the serializable Config to YAML for storage in ConfigMap.
	// Note: go.yaml.in/yaml/v3 produces deterministic output by sorting map keys alphabetically.
	// This ensures stable checksums for triggering pod rollouts only when content actually changes.
	vmcpConfigYAML, err := yaml.Marshal(config)
	if err != nil {
		return fmt.Errorf("failed to marshal vmcp config: %w", err)
	}

	configMapName := vmcpConfigMapName(vmcp.Name)
	configMapData := map[string]string{
		"config.yaml": string(vmcpConfigYAML),
	}

	// If an embedded auth server is configured, serialize its RunConfig as a separate key.
	// RunConfig contains only references (file paths, env var names) — never actual secrets —
	// so it is safe for ConfigMap storage. The vMCP binary loads this alongside config.yaml.
	if authServerRC != nil {
		authServerYAML, marshalErr := yaml.Marshal(authServerRC)
		if marshalErr != nil {
			return fmt.Errorf("failed to marshal auth server config: %w", marshalErr)
		}
		configMapData["authserver-config.yaml"] = string(authServerYAML)
	}

	configMap := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      configMapName,
			Namespace: vmcp.Namespace,
			Labels:    labelsForVmcpConfig(vmcp.Name),
		},
		Data: configMapData,
	}

	// Compute and add content checksum annotation using robust SHA256-based checksum
	checksumCalculator := checksum.NewRunConfigConfigMapChecksum()
	checksumValue := checksumCalculator.ComputeConfigMapChecksum(configMap)
	configMap.Annotations = map[string]string{
		checksum.ContentChecksumAnnotation: checksumValue,
	}

	// Use the kubernetes configmaps client for upsert operations
	configMapsClient := configmaps.NewClient(r.Client, r.Scheme)
	if _, err := configMapsClient.UpsertWithOwnerReference(ctx, configMap, vmcp); err != nil {
		return fmt.Errorf("failed to upsert vmcp Config ConfigMap: %w", err)
	}

	return nil
}

func validateIncomingOIDCConfig(config *vmcpconfig.Config) error {
	if config.IncomingAuth == nil {
		return nil
	}
	if err := vmcpconfig.ValidateOIDCFilePaths(config.IncomingAuth.OIDC); err != nil {
		return err
	}
	return vmcpconfig.ValidateProxyTokenHeader(config)
}

func validateScopeAuthReference(incoming *mcpv1beta1.IncomingAuthConfig) error {
	if incoming == nil || incoming.ScopeAuthorization == nil {
		return nil
	}
	if incoming.OIDCConfigRef == nil || strings.TrimSpace(incoming.OIDCConfigRef.ResourceURL) == "" {
		return fmt.Errorf("scope authorization requires explicit incomingAuth.oidcConfigRef.resourceUrl")
	}
	return nil
}

func authInvalid(vmcp *mcpv1beta1.VirtualMCPServer, sm virtualmcpserverstatus.StatusManager, message string) error {
	sm.SetPhase(mcpv1beta1.VirtualMCPServerPhaseFailed)
	sm.SetMessage(message)
	sm.SetAuthConfiguredCondition(mcpv1beta1.ConditionReasonAuthInvalid, message, metav1.ConditionFalse)
	sm.SetObservedGeneration(vmcp.Generation)
	return &SpecValidationError{Message: message}
}

// handleConvertError records why the vmcp Config could not be built from vmcp
// and returns a *SpecValidationError when only a spec or referenced config
// change can fix it, or the wrapped error otherwise so the reconcile retries.
func (r *VirtualMCPServerReconciler) handleConvertError(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	typedWorkloads []workloads.TypedWorkload,
	statusManager virtualmcpserverstatus.StatusManager,
	err error,
) error {
	// The resource stops reading Ready, like the unsupported-auth case below,
	// while the previously published config keeps serving.
	authServerConfigInvalid := func(message string) error {
		statusManager.SetPhase(mcpv1beta1.VirtualMCPServerPhaseFailed)
		statusManager.SetMessage(message)
		statusManager.SetAuthServerConfigValidatedCondition(
			mcpv1beta1.ConditionReasonAuthServerConfigInvalid,
			message,
			metav1.ConditionFalse,
		)
		statusManager.SetReadyCondition(
			mcpv1beta1.ConditionReasonAuthServerConfigInvalid,
			message,
			metav1.ConditionFalse,
		)
		statusManager.SetObservedGeneration(vmcp.Generation)
		return &SpecValidationError{Message: message}
	}

	// Checked before the delegate-client error, which wraps whatever the auth
	// server config conversion returned when delegate clients are configured.
	var callbackErr *authserver.CallbackConfigError
	if stderrors.As(err, &callbackErr) {
		return authServerConfigInvalid(
			fmt.Sprintf("invalid upstream provider callback settings in spec.authServerConfig: %v", callbackErr))
	}

	var delegateErr *operatorvmcpconfig.DelegateClientConfigValidationError
	if stderrors.As(err, &delegateErr) {
		return authServerConfigInvalid(
			fmt.Sprintf("invalid delegate clients in spec.authServerConfig: %v", delegateErr))
	}

	// The converter resolves every auth entry declared in spec.outgoingAuth and
	// fails as a whole when one cannot be resolved. That refusal is what keeps a
	// config from being published with the entry missing, where a backend
	// relying on it would fall back to another credential or to no auth.
	// Record which entries failed before returning, so the refusal is explained
	// on the resource and not only in the operator log.
	_, authErrors := r.evaluateOutgoingAuth(ctx, vmcp, typedWorkloads, statusManager)

	// An entry referencing a type VirtualMCPServer does not support only heals
	// when the spec or the referenced MCPExternalAuthConfig changes, and both are
	// watched, so retrying the same generation cannot make progress. Report it as
	// terminal, so the resource stops reading Ready while the previously published
	// config keeps serving. Any other failure (a missing config or Secret, an API
	// error) may heal on its own and is returned for a retry.
	if message := unsupportedDeclaredAuthMessage(authErrors); message != "" {
		statusManager.SetPhase(mcpv1beta1.VirtualMCPServerPhaseFailed)
		statusManager.SetMessage(message)
		statusManager.SetReadyCondition(
			mcpv1beta1.ConditionReasonUnsupportedAuthType,
			message,
			metav1.ConditionFalse,
		)
		statusManager.SetObservedGeneration(vmcp.Generation)
		return &SpecValidationError{Message: message}
	}
	return fmt.Errorf("failed to create vmcp Config from VirtualMCPServer: %w", err)
}

// populateOptimizerEmbeddingService wires the EmbeddingServer URL into the optimizer
// config and emits warnings for non-recommended configurations.
//
// Decision matrix (ref = EmbeddingServerRef, svc = config.optimizer.embeddingService):
//
//	ref set + optimizer set + svc set → ref overrides svc (warning)
//	ref set + optimizer set + svc empty → ref populates svc (auto-configured event)
//	ref nil + optimizer set + svc set → warning: prefer embeddingServerRef
//	ref nil + optimizer set + svc empty → rejected earlier by Validate()
//
// Note: ApplyDefaults() populates optimizer defaults before validation when ref is set but optimizer is nil,
// so the "ref set + optimizer nil" case no longer reaches this function.
func (r *VirtualMCPServerReconciler) populateOptimizerEmbeddingService(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	config *vmcpconfig.Config,
) error {
	ctxLogger := log.FromContext(ctx)
	hasRef := vmcp.Spec.EmbeddingServerRef != nil

	if hasRef && config.Optimizer != nil {
		// When the optimizer has no embeddingService set, it will be auto-populated
		// from the EmbeddingServerRef URL.
		return r.populateOptimizerFromRef(ctx, vmcp, config)
	}

	// No ref — warn if the user manually set the embedding service.
	// Only warn when the spec changed since the last observed generation,
	// matching emitInlineTelemetryIgnoredEvent: the ConfigMap is rebuilt on
	// every reconcile, so an ungated warning would repeat forever.
	if config.Optimizer != nil && config.Optimizer.EmbeddingService != "" {
		if vmcp.Generation == vmcp.Status.ObservedGeneration {
			return nil
		}
		ctxLogger.Info("config.optimizer.embeddingService is set without embeddingServerRef; "+
			"consider using embeddingServerRef for managed lifecycle",
			"embeddingService", config.Optimizer.EmbeddingService)
		if r.Recorder != nil {
			r.Recorder.Eventf(vmcp, nil, corev1.EventTypeWarning, "EmbeddingServiceManual", "ValidateEmbeddingService",
				"config.optimizer.embeddingService is set without embeddingServerRef; "+
					"specifying an embeddingServerRef is the recommended configuration")
		}
	}
	return nil
}

// populateOptimizerFromRef resolves the EmbeddingServer URL and writes it into
// config.Optimizer.EmbeddingService, warning if it overrides a manually-set value.
func (r *VirtualMCPServerReconciler) populateOptimizerFromRef(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	config *vmcpconfig.Config,
) error {
	ctxLogger := log.FromContext(ctx)

	esURL, err := r.resolveEmbeddingServiceURL(ctx, vmcp)
	if err != nil {
		return fmt.Errorf("failed to resolve embedding service URL: %w", err)
	}
	if config.Optimizer.EmbeddingService != "" && esURL != "" {
		// Same one-shot rule as the manual warning: the override is only news
		// when the spec changed, not every time the ConfigMap is rebuilt.
		if vmcp.Generation != vmcp.Status.ObservedGeneration {
			ctxLogger.Info("EmbeddingServerRef overrides config.optimizer.embeddingService",
				"ref", vmcp.Spec.EmbeddingServerRef.Name,
				"overridden", config.Optimizer.EmbeddingService,
				"new", esURL)
			if r.Recorder != nil {
				r.Recorder.Eventf(vmcp, nil, corev1.EventTypeWarning, "EmbeddingServiceOverridden", "ResolveEmbeddingService",
					"config.optimizer.embeddingService will be replaced by EmbeddingServerRef %q URL",
					vmcp.Spec.EmbeddingServerRef.Name)
			}
		}
	}
	if esURL != "" {
		config.Optimizer.EmbeddingService = esURL
	}
	return nil
}

// labelsForVmcpConfig returns labels for vmcp config ConfigMap
func labelsForVmcpConfig(vmcpName string) map[string]string {
	return map[string]string{
		"toolhive.stacklok.io/component":          "vmcp-config",
		"toolhive.stacklok.io/virtual-mcp-server": vmcpName,
		"toolhive.stacklok.io/managed-by":         "toolhive-operator",
	}
}

// discoverBackendsWithMetadata discovers backends and returns full Backend objects with metadata.
// Used in static mode for ConfigMap generation to preserve backend metadata.
func (r *VirtualMCPServerReconciler) discoverBackendsWithMetadata(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
) ([]vmcptypes.Backend, error) {
	groupsManager := groups.NewCRDManager(r.Client, vmcp.Namespace)
	workloadDiscoverer := workloads.NewK8SDiscovererWithClient(r.Client, vmcp.Namespace)

	// Build auth config if OutgoingAuth is configured
	var authConfig *vmcpconfig.OutgoingAuthConfig
	if vmcp.Spec.OutgoingAuth != nil {
		typedWorkloads, err := workloadDiscoverer.ListWorkloadsInGroup(ctx, vmcp.ResolveGroupName())
		if err != nil {
			return nil, fmt.Errorf("failed to list workloads in group: %w", err)
		}

		// Build auth config and collect any errors (but don't fail the operation)
		// Note: Auth errors are collected and reported via status conditions by processOutgoingAuth.
		// In static mode, we still attempt to build the auth config for ConfigMap embedding.
		authConfig, _, _ = r.buildOutgoingAuthConfig(ctx, vmcp, typedWorkloads)
	}

	backendDiscoverer := aggregator.NewUnifiedBackendDiscoverer(workloadDiscoverer, groupsManager, authConfig)
	backends, err := backendDiscoverer.Discover(ctx, vmcp.ResolveGroupName())
	if err != nil {
		return nil, fmt.Errorf("failed to discover backends: %w", err)
	}

	return backends, nil
}

// buildTransportMap builds a map of backend names to transport types from workload Specs.
// Used in static mode to populate transport field in ConfigMap.
func (r *VirtualMCPServerReconciler) buildTransportMap(
	ctx context.Context,
	namespace string,
	typedWorkloads []workloads.TypedWorkload,
) (map[string]string, error) {
	transportMap := make(map[string]string, len(typedWorkloads))

	mcpServerMap, err := r.listMCPServersAsMap(ctx, namespace)
	if err != nil {
		return nil, fmt.Errorf("failed to list MCPServers: %w", err)
	}

	mcpRemoteProxyMap, err := r.listMCPRemoteProxiesAsMap(ctx, namespace)
	if err != nil {
		return nil, fmt.Errorf("failed to list MCPRemoteProxies: %w", err)
	}

	mcpServerEntryMap, err := r.listMCPServerEntriesAsMap(ctx, namespace)
	if err != nil {
		return nil, fmt.Errorf("failed to list MCPServerEntries: %w", err)
	}

	for _, workload := range typedWorkloads {
		var transport string

		switch workload.Type {
		case workloads.WorkloadTypeMCPServer:
			if mcpServer, found := mcpServerMap[workload.Name]; found {
				// Read effective transport (ProxyMode takes precedence over Transport)
				// For stdio servers, ProxyMode indicates how they're proxied (sse or streamable-http)
				if mcpServer.Spec.ProxyMode != "" {
					transport = string(mcpServer.Spec.ProxyMode)
				} else {
					transport = string(mcpServer.Spec.Transport)
				}
			}

		case workloads.WorkloadTypeMCPRemoteProxy:
			if mcpRemoteProxy, found := mcpRemoteProxyMap[workload.Name]; found {
				transport = string(mcpRemoteProxy.Spec.Transport)
			}

		case workloads.WorkloadTypeMCPServerEntry:
			if mcpServerEntry, found := mcpServerEntryMap[workload.Name]; found {
				transport = mcpServerEntry.Spec.Transport
			}
		}

		if transport != "" {
			transportMap[workload.Name] = transport
		}
	}

	return transportMap, nil
}

// buildCABundlePathMap builds a map of backend names to CA bundle file paths for MCPServerEntry backends.
// Only entries with a caBundleRef are included in the map.
func (r *VirtualMCPServerReconciler) buildCABundlePathMap(
	ctx context.Context,
	namespace string,
	typedWorkloads []workloads.TypedWorkload,
) (map[string]string, error) {
	caBundlePathMap := make(map[string]string)

	// Early return if no MCPServerEntry workloads to avoid unnecessary API calls
	hasEntries := false
	for _, workload := range typedWorkloads {
		if workload.Type == workloads.WorkloadTypeMCPServerEntry {
			hasEntries = true
			break
		}
	}
	if !hasEntries {
		return caBundlePathMap, nil
	}

	mcpServerEntryMap, err := r.listMCPServerEntriesAsMap(ctx, namespace)
	if err != nil {
		return nil, fmt.Errorf("failed to list MCPServerEntries: %w", err)
	}

	for _, workload := range typedWorkloads {
		if workload.Type != workloads.WorkloadTypeMCPServerEntry {
			continue
		}
		entry, found := mcpServerEntryMap[workload.Name]
		if !found || entry.Spec.CABundleRef == nil || entry.Spec.CABundleRef.ConfigMapRef == nil {
			continue
		}
		caBundlePathMap[workload.Name] = caBundleMountPath(workload.Name, entry.Spec.CABundleRef)
	}

	return caBundlePathMap, nil
}

// extractInlineBackendNames extracts the list of inline backend names from the VirtualMCPServer spec.
func extractInlineBackendNames(vmcp *mcpv1beta1.VirtualMCPServer) []string {
	if vmcp.Spec.OutgoingAuth == nil || vmcp.Spec.OutgoingAuth.Backends == nil {
		return nil
	}
	names := make([]string, 0, len(vmcp.Spec.OutgoingAuth.Backends))
	for backendName := range vmcp.Spec.OutgoingAuth.Backends {
		names = append(names, backendName)
	}
	return names
}

// backendsWithFailedAuth returns the set of backend names whose outgoing auth strategy
// failed to build (conversion error, mirrored-invalid source, or subject-provider
// injection error). These backends must never be served: since ResolveForBackend falls
// through to Default for any backend absent from OutgoingAuthConfig.Backends, silently
// omitting a failed backend from that map is not enough to keep it from being routed to
// with the wrong (Default) identity — it must also be dropped from the served backend set.
//
// Default-only errors (empty BackendName) are excluded here: they aren't tied to a
// specific backend, and a backend that falls through to a nil Default degrades to the
// explicit "unauthenticated" strategy rather than picking up a different identity.
//
// A backend name recorded in authErrors is only added to the exclusion set if it also
// lacks a successfully-resolved strategy in resolvedBackends. A backend can accumulate an
// error from one path (e.g. a broken discovered ExternalAuthConfigRef) while still ending
// up with a valid strategy from another (e.g. an inline override) — discoverExternalAuthConfigs
// records the discovered-path error before checking whether an inline override makes the
// discovered result irrelevant. Excluding such a backend would drop a fully routable backend
// from the served set.
func backendsWithFailedAuth(
	authErrors []AuthConfigError,
	resolvedBackends map[string]*authtypes.BackendAuthStrategy,
) map[string]struct{} {
	failed := make(map[string]struct{})
	for _, authErr := range authErrors {
		if authErr.BackendName == "" {
			continue
		}
		if resolvedBackends[authErr.BackendName] != nil {
			continue
		}
		failed[authErr.BackendName] = struct{}{}
	}
	return failed
}

// determineValidInlineBackends determines which inline backends have valid auth configs.
func determineValidInlineBackends(authConfig *vmcpconfig.OutgoingAuthConfig, inlineBackendNames []string) []string {
	if authConfig == nil || authConfig.Backends == nil {
		return nil
	}
	valid := make([]string, 0)
	for backendName := range authConfig.Backends {
		// Only count inline backends (not discovered backends)
		for _, inlineBackend := range inlineBackendNames {
			if backendName == inlineBackend {
				valid = append(valid, backendName)
				break
			}
		}
	}
	return valid
}

// evaluateOutgoingAuth builds the outgoing auth config for vmcp and records a
// status condition for every auth entry: the default, the backends declared in
// spec.outgoingAuth, and the backends discovered from workloads. A condition is
// True when its entry resolved and False, with the failure, when it did not.
// It publishes nothing; the caller decides what to do with the returned config
// and errors.
func (r *VirtualMCPServerReconciler) evaluateOutgoingAuth(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	typedWorkloads []workloads.TypedWorkload,
	statusManager virtualmcpserverstatus.StatusManager,
) (*vmcpconfig.OutgoingAuthConfig, []AuthConfigError) {
	// Build auth config and collect all errors (default, backend-specific, discovered)
	authConfig, backendsWithAuthConfig, allAuthErrors := r.buildOutgoingAuthConfig(ctx, vmcp, typedWorkloads)

	// Extract inline backend names and determine valid auth configs
	inlineBackendNames := extractInlineBackendNames(vmcp)
	hasValidDefaultAuth := authConfig != nil && authConfig.Default != nil
	validInlineBackends := determineValidInlineBackends(authConfig, inlineBackendNames)

	// Set conditions for all auth config types (default, backend-specific, discovered)
	// True for success, False for errors
	setAuthConfigConditions(
		statusManager,
		backendsWithAuthConfig,
		inlineBackendNames,
		hasValidDefaultAuth,
		validInlineBackends,
		allAuthErrors,
	)

	return authConfig, allAuthErrors
}

// unsupportedDeclaredAuthMessage returns a status message naming the entries
// declared in spec.outgoingAuth that failed, when every one of them failed
// because it references an external auth type VirtualMCPServer does not
// support. It returns "" when no declared entry failed or when any of them
// failed for another reason. Discovered entries are ignored: they never fail
// the config build.
func unsupportedDeclaredAuthMessage(authErrors []AuthConfigError) string {
	var entries []string
	for _, authErr := range authErrors {
		var entry string
		switch {
		case authErr.Context == authContextDefault:
			entry = "default"
		case strings.HasPrefix(authErr.Context, authContextBackendPrefix):
			entry = "backends." + authErr.BackendName
		default:
			continue
		}
		var unsupported *externalauthsupport.UnsupportedTypeError
		if !stderrors.As(authErr.Error, &unsupported) {
			return ""
		}
		entries = append(entries, fmt.Sprintf("%s (%s)", entry, unsupported.AuthType))
	}
	if len(entries) == 0 {
		return ""
	}
	// Backends come from a map; sort so the message, and so the status, is stable.
	slices.Sort(entries)
	return fmt.Sprintf(
		"spec.outgoingAuth references external auth types VirtualMCPServer does not support: %s; "+
			"the vmcp configuration was not updated",
		strings.Join(entries, ", "))
}

// processOutgoingAuth processes outgoing auth configuration for both inline and discovered modes.
// It builds auth configs, sets status conditions for all auth config types, and configures static backends for inline mode.
func (r *VirtualMCPServerReconciler) processOutgoingAuth(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	config *vmcpconfig.Config,
	typedWorkloads []workloads.TypedWorkload,
	statusManager virtualmcpserverstatus.StatusManager,
) error {
	// Clean up stale conditions if outgoing auth is not configured
	if config.OutgoingAuth == nil {
		setAuthConfigConditions(statusManager, nil, nil, false, nil, nil)
		return nil
	}

	isInlineMode := config.OutgoingAuth.Source == OutgoingAuthSourceInline
	isDiscoveredMode := config.OutgoingAuth.Source == OutgoingAuthSourceDiscovered

	// Clean up stale conditions if not using inline or discovered mode
	if !isInlineMode && !isDiscoveredMode {
		setAuthConfigConditions(statusManager, nil, nil, false, nil, nil)
		return nil
	}

	// Build the auth config and set a condition for every auth entry.
	// All errors are non-fatal - the system continues in degraded mode with partial auth config
	authConfig, allAuthErrors := r.evaluateOutgoingAuth(ctx, vmcp, typedWorkloads, statusManager)

	// Backends whose auth strategy failed to build must be excluded from the served
	// set entirely — see backendsWithFailedAuth for why omission from
	// authConfig.Backends alone is not sufficient.
	var resolvedBackends map[string]*authtypes.BackendAuthStrategy
	if authConfig != nil {
		resolvedBackends = authConfig.Backends
	}
	excludedBackends := backendsWithFailedAuth(allAuthErrors, resolvedBackends)

	// Static mode (inline): Embed full backend details in ConfigMap
	if isInlineMode {
		if authConfig != nil {
			config.OutgoingAuth = authConfig
		}

		// Discover backends with metadata
		backends, err := r.discoverBackendsWithMetadata(ctx, vmcp)
		if err != nil {
			return fmt.Errorf("failed to discover backends for static mode: %w", err)
		}

		// Get transport types from workload specs
		transportMap, err := r.buildTransportMap(ctx, vmcp.Namespace, typedWorkloads)
		if err != nil {
			return fmt.Errorf("failed to build transport map for static mode: %w", err)
		}

		// Build CA bundle path map for MCPServerEntry backends
		caBundlePathMap, err := r.buildCABundlePathMap(ctx, vmcp.Namespace, typedWorkloads)
		if err != nil {
			return fmt.Errorf("failed to build CA bundle path map for static mode: %w", err)
		}

		config.Backends = convertBackendsToStaticBackends(ctx, backends, transportMap, caBundlePathMap, excludedBackends)

		// Validate at least one backend exists
		if len(config.Backends) == 0 {
			return fmt.Errorf(
				"static mode requires at least one backend with valid transport (%v), "+
					"but none were discovered in group %s",
				vmcpconfig.StaticModeAllowedTransports,
				config.Group,
			)
		}
	}
	// Dynamic mode (discovered): vMCP discovers backends at runtime via K8s API
	// Conditions are already set above, no additional ConfigMap config needed

	return nil
}
