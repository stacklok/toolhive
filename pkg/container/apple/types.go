// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package apple

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/stacklok/toolhive/pkg/container/runtime"
)

const (
	// RuntimeName is the registered name for the Apple container runtime.
	RuntimeName = "apple"

	containerBinary        = "container"
	swVersBinary           = "sw_vers"
	minContainerMajor      = 1
	minMacOSIsolationMajor = 26
)

// appleReferenceEpoch is Apple's CFAbsoluteTime / Foundation.Date JSON epoch (2001-01-01T00:00:00Z).
var appleReferenceEpoch = time.Date(2001, time.January, 1, 0, 0, 0, 0, time.UTC)

// appleTimestamp decodes timestamps from Apple container JSON, which may be either
// RFC3339 strings (container 1.7+) or CFAbsoluteTime float64 seconds (container 1.0).
type appleTimestamp struct {
	time.Time
}

func (ts *appleTimestamp) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		ts.Time = time.Time{}
		return nil
	}

	if trimmed[0] == '"' {
		var raw string
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return err
		}
		raw = strings.TrimSpace(raw)
		if raw == "" {
			ts.Time = time.Time{}
			return nil
		}
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return fmt.Errorf("invalid apple timestamp %q: %w", raw, err)
		}
		ts.Time = parsed
		return nil
	}

	var secs float64
	if err := json.Unmarshal(trimmed, &secs); err != nil {
		return err
	}
	ts.Time = parseAppleTimestamp(&secs)
	return nil
}

// appleContainerJSON mirrors the JSON emitted by `container inspect <id>` and
// `container list --all --format json` across apple/container 1.0+ releases.
// It supports both the flat 1.0 schema (string status, top-level startedDate/networks)
// and the nested 1.7+ schema (status object containing state, startedDate, and networks).
type appleContainerJSON struct {
	ID            string
	Status        string
	StartedAt     time.Time
	CreatedAt     time.Time
	Configuration appleContainerConfigJSON
	Networks      []appleContainerNetworkJSON
}

type appleContainerStatusJSON struct {
	State       string                      `json:"state"`
	StartedDate appleTimestamp              `json:"startedDate,omitempty"`
	Networks    []appleContainerNetworkJSON `json:"networks,omitempty"`
}

func (cont *appleContainerJSON) UnmarshalJSON(data []byte) error {
	var raw struct {
		ID            string                      `json:"id,omitempty"`
		Status        json.RawMessage             `json:"status,omitempty"`
		StartedDate   appleTimestamp              `json:"startedDate,omitempty"`
		Configuration appleContainerConfigJSON    `json:"configuration"`
		Networks      []appleContainerNetworkJSON `json:"networks,omitempty"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}

	cont.ID = raw.ID
	cont.Configuration = raw.Configuration
	cont.Networks = raw.Networks
	cont.StartedAt = raw.StartedDate.Time
	cont.CreatedAt = raw.Configuration.CreationDate.Time

	return cont.decodeStatus(raw.Status)
}

func (cont *appleContainerJSON) decodeStatus(rawStatus json.RawMessage) error {
	trimmed := bytes.TrimSpace(rawStatus)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}

	if trimmed[0] == '"' {
		return json.Unmarshal(trimmed, &cont.Status)
	}

	var statusObj appleContainerStatusJSON
	if err := json.Unmarshal(trimmed, &statusObj); err != nil {
		return err
	}
	cont.Status = statusObj.State
	if !statusObj.StartedDate.IsZero() {
		cont.StartedAt = statusObj.StartedDate.Time
	}
	if len(statusObj.Networks) > 0 {
		cont.Networks = statusObj.Networks
	}
	return nil
}

type appleContainerConfigJSON struct {
	ID             string                   `json:"id"`
	CreationDate   appleTimestamp           `json:"creationDate,omitempty"`
	Labels         map[string]string        `json:"labels,omitempty"`
	Image          appleContainerImageJSON  `json:"image"`
	PublishedPorts []applePublishedPortJSON `json:"publishedPorts,omitempty"`
	ReadOnly       bool                     `json:"readOnly,omitempty"`
	CapAdd         []string                 `json:"capAdd,omitempty"`
	CapDrop        []string                 `json:"capDrop,omitempty"`
	InitProcess    appleInitProcessJSON     `json:"initProcess,omitempty"`
}

type appleContainerImageJSON struct {
	Reference string `json:"reference"`
}

type applePublishedPortJSON struct {
	HostAddress   string `json:"hostAddress,omitempty"`
	ContainerPort int    `json:"containerPort"`
	HostPort      int    `json:"hostPort"`
	Count         int    `json:"count,omitempty"`
	Proto         string `json:"proto,omitempty"`
}

type appleInitProcessJSON struct {
	Environment []string `json:"environment,omitempty"`
}

type appleContainerNetworkJSON struct {
	Network     string `json:"network"`
	IPv4Address string `json:"ipv4Address,omitempty"`
	IPv4Gateway string `json:"ipv4Gateway,omitempty"`
	IPv6Address string `json:"ipv6Address,omitempty"`
	Hostname    string `json:"hostname,omitempty"`
}

// appleNetworkJSON mirrors the JSON emitted by `container network list --format json`
// and `container network inspect <name>` across apple/container 1.0+ releases.
type appleNetworkJSON struct {
	ID            string                 `json:"id"`
	State         string                 `json:"state,omitempty"`
	Mode          string                 `json:"mode,omitempty"`
	Labels        map[string]string      `json:"labels,omitempty"`
	Config        appleNetworkConfigJSON `json:"config,omitempty"`
	Configuration appleNetworkConfigJSON `json:"configuration,omitempty"`
	Status        appleNetworkStatusJSON `json:"status,omitempty"`
}

type appleNetworkConfigJSON struct {
	ID     string            `json:"id,omitempty"`
	Mode   string            `json:"mode,omitempty"`
	Labels map[string]string `json:"labels,omitempty"`
}

func (netInfo appleNetworkJSON) networkMode() string {
	if netInfo.Config.Mode != "" {
		return netInfo.Config.Mode
	}
	if netInfo.Configuration.Mode != "" {
		return netInfo.Configuration.Mode
	}
	return netInfo.Mode
}

func (netInfo appleNetworkJSON) networkLabels() map[string]string {
	if len(netInfo.Config.Labels) > 0 {
		return netInfo.Config.Labels
	}
	if len(netInfo.Configuration.Labels) > 0 {
		return netInfo.Configuration.Labels
	}
	return netInfo.Labels
}

type appleNetworkStatusJSON struct {
	IPv4Gateway string `json:"ipv4Gateway,omitempty"`
	IPv6Gateway string `json:"ipv6Gateway,omitempty"`
	IPv4Subnet  string `json:"ipv4Subnet,omitempty"`
	IPv6Subnet  string `json:"ipv6Subnet,omitempty"`
}

func parseAppleTimestamp(secs *float64) time.Time {
	if secs == nil || math.IsNaN(*secs) || math.IsInf(*secs, 0) || *secs <= 0 {
		return time.Time{}
	}
	wholeSec, fracSec := math.Modf(*secs)
	return appleReferenceEpoch.Add(
		time.Duration(wholeSec)*time.Second + time.Duration(fracSec*float64(time.Second)),
	)
}

func stripCIDR(addr string) string {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return ""
	}
	if prefix, err := netip.ParsePrefix(trimmed); err == nil {
		return prefix.Addr().String()
	}
	if parsed, err := netip.ParseAddr(trimmed); err == nil {
		return parsed.String()
	}
	if idx := strings.IndexByte(trimmed, '/'); idx >= 0 {
		return trimmed[:idx]
	}
	return trimmed
}

func appleToDomainStatus(status string) runtime.WorkloadStatus {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "running":
		return runtime.WorkloadStatusRunning
	case "stopped", "exited":
		return runtime.WorkloadStatusStopped
	case "created", "booting", "starting":
		return runtime.WorkloadStatusStarting
	case "stopping":
		return runtime.WorkloadStatusStopping
	case "error", "failed":
		return runtime.WorkloadStatusError
	default:
		return runtime.WorkloadStatusUnknown
	}
}

func (cont appleContainerJSON) containerID() string {
	if cont.Configuration.ID != "" {
		return cont.Configuration.ID
	}
	return cont.ID
}

func toContainerInfo(cont appleContainerJSON) runtime.ContainerInfo {
	labels := maps.Clone(cont.Configuration.Labels)
	if labels == nil {
		labels = make(map[string]string)
	}

	ports := expandPublishedPorts(cont.Configuration.PublishedPorts)

	name := cont.containerID()

	startedAt := cont.StartedAt
	createdAt := cont.CreatedAt
	if createdAt.IsZero() {
		createdAt = startedAt
	}

	return runtime.ContainerInfo{
		Name:      name,
		Image:     cont.Configuration.Image.Reference,
		Status:    cont.Status,
		State:     appleToDomainStatus(cont.Status),
		Created:   createdAt,
		StartedAt: startedAt,
		Labels:    labels,
		Ports:     ports,
	}
}

func expandPublishedPorts(published []applePublishedPortJSON) []runtime.PortMapping {
	const maxPortNumber = 65535
	ports := make([]runtime.PortMapping, 0, len(published))
	for _, pub := range published {
		count := pub.Count
		if count <= 0 {
			count = 1
		}
		if !validPublishedPortRange(pub, count, maxPortNumber) {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(pub.Proto))
		if proto == "" {
			proto = "tcp"
		}
		for offset := range count {
			hostPort := 0
			if pub.HostPort > 0 {
				hostPort = pub.HostPort + offset
			}
			ports = append(ports, runtime.PortMapping{
				ContainerPort: pub.ContainerPort + offset,
				HostPort:      hostPort,
				Protocol:      proto,
			})
		}
	}
	return ports
}

func validPublishedPortRange(pub applePublishedPortJSON, count, maxPort int) bool {
	if pub.ContainerPort <= 0 || pub.ContainerPort > maxPort {
		return false
	}
	if pub.HostPort < 0 || pub.HostPort > maxPort {
		return false
	}
	if count > maxPort || pub.ContainerPort+count-1 > maxPort {
		return false
	}
	if pub.HostPort > 0 && pub.HostPort+count-1 > maxPort {
		return false
	}
	return true
}

// isNotFoundError reports whether err from a container CLI command says the
// referenced container, image, or network does not exist. Structured Apple
// `notFound: ...` diagnostics are only matched at a diagnostic boundary and
// when referencing a container, image, or network so image references like
// `registry.example/notfound:latest` and unrelated missing host resources
// (kernel, rootfs) do not get misclassified as absent workloads/images.
func isNotFoundError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	var cmdErr *CommandError
	if errors.As(err, &cmdErr) {
		switch {
		case cmdErr.rawStderr != "":
			msg = cmdErr.rawStderr
		case cmdErr.Stderr != "":
			msg = cmdErr.Stderr
		}
	}
	lower := strings.ToLower(msg)
	return hasResourceNotFound(lower, "container") ||
		hasResourceNotFound(lower, "image") ||
		hasResourceNotFound(lower, "network") ||
		hasStructuredResourceNotFound(lower) ||
		hasContainerWithIDNotFound(lower) ||
		hasGetContainerNotFound(lower) ||
		hasNoSuchResource(lower, "container") ||
		hasNoSuchResource(lower, "image") ||
		hasNoSuchResource(lower, "network")
}

func hasResourceNotFound(lower, resource string) bool {
	needle := resource + " not found"
	search := lower
	offset := 0
	for {
		idx := strings.Index(search, needle)
		if idx < 0 {
			return false
		}
		absIdx := offset + idx
		before := strings.TrimRight(lower[:absIdx], " \t")
		if before == "" {
			return true
		}
		prev := before[len(before)-1]
		if prev == ':' || prev == '"' || prev == '\'' || prev == '\n' || prev == '\r' || prev == '(' || prev == ',' || prev == ';' {
			return true
		}
		next := idx + len(needle)
		offset += next
		search = search[next:]
	}
}

func hasSingleTokenNotFound(rest string) bool {
	const suffix = " not found"
	end := strings.Index(rest, suffix)
	return end > 0 && !strings.ContainsAny(rest[:end], " \t\r\n")
}

func hasContainerWithIDNotFound(lower string) bool {
	const prefix = "container with id "
	search := lower
	for {
		idx := strings.Index(search, prefix)
		if idx < 0 {
			return false
		}
		rest := search[idx+len(prefix):]
		if hasSingleTokenNotFound(rest) {
			return true
		}
		search = rest
	}
}

func hasGetContainerNotFound(lower string) bool {
	const prefix = "get failed: container "
	search := lower
	for {
		idx := strings.Index(search, prefix)
		if idx < 0 {
			return false
		}
		rest := search[idx+len(prefix):]
		if hasSingleTokenNotFound(rest) {
			return true
		}
		search = rest
	}
}

func hasNoSuchResource(lower, resource string) bool {
	needle := "no such " + resource
	search := lower
	for {
		idx := strings.Index(search, needle)
		if idx < 0 {
			return false
		}
		rest := search[idx+len(needle):]
		if rest == "" || rest[0] == ':' || rest[0] == '"' || rest[0] == '\'' ||
			rest[0] == '\n' || rest[0] == '\r' || rest[0] == ')' || rest[0] == ',' {
			return true
		}
		search = rest
	}
}

func hasStructuredResourceNotFound(lower string) bool {
	const token = "notfound: "
	search := lower
	for {
		idx := strings.Index(search, token)
		if idx < 0 {
			return false
		}
		validBoundary := idx == 0
		if idx > 0 {
			prev := search[idx-1]
			validBoundary = prev == ' ' || prev == '\t' || prev == '\n' || prev == '"' || prev == ':' || prev == '('
		}
		tail := search[idx+len(token):]
		if validBoundary && isResourceNotFoundDiagnostic(extractStructuredDiagnostic(tail)) {
			return true
		}
		search = tail
	}
}

func extractStructuredDiagnostic(tail string) string {
	trimmed := strings.TrimLeft(tail, " \t")
	switch {
	case strings.HasPrefix(trimmed, `\"`):
		rest := trimmed[2:]
		if end := strings.Index(rest, `\"`); end >= 0 {
			return rest[:end]
		}
		return rest
	case strings.HasPrefix(trimmed, `"`):
		rest := trimmed[1:]
		for i := 0; i < len(rest); i++ {
			if rest[i] == '\\' && i+1 < len(rest) {
				i++
				continue
			}
			if rest[i] == '"' {
				return rest[:i]
			}
		}
		return rest
	default:
		if end := strings.IndexAny(trimmed, "\n)"); end >= 0 {
			return strings.TrimSpace(trimmed[:end])
		}
		return strings.TrimSpace(trimmed)
	}
}

func isResourceNotFoundDiagnostic(diag string) bool {
	trimmed := strings.TrimSpace(diag)
	if isContainerIDNotFoundDiagnostic(trimmed) {
		return true
	}
	trimmed = strings.TrimPrefix(trimmed, "the ")
	for _, resource := range []string{"container", "image", "network"} {
		if matchesResourceDiagnosticPrefix(trimmed, resource) {
			return true
		}
	}
	return false
}

func isContainerIDNotFoundDiagnostic(trimmed string) bool {
	if strings.HasPrefix(trimmed, "no network for id ") ||
		strings.HasPrefix(trimmed, "no container for id ") {
		return true
	}
	for _, prefix := range []string{"container with id ", "get failed: container ", "container "} {
		if rest, ok := strings.CutPrefix(trimmed, prefix); ok && hasSingleTokenNotFound(rest) {
			return true
		}
	}
	return false
}

func matchesResourceDiagnosticPrefix(trimmed, resource string) bool {
	if trimmed == resource {
		return true
	}
	for _, suffix := range []string{":", " not found", ` "`, ` \"`, " '"} {
		if strings.HasPrefix(trimmed, resource+suffix) {
			return true
		}
	}
	return false
}

func parseInspectOutput(data []byte) (appleContainerJSON, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("[]")) || bytes.Equal(trimmed, []byte("null")) {
		return appleContainerJSON{}, runtime.ErrContainerNotFound
	}

	if trimmed[0] == '[' {
		var items []appleContainerJSON
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return appleContainerJSON{}, fmt.Errorf("failed to parse container inspect array: %w", err)
		}
		if len(items) == 0 {
			return appleContainerJSON{}, runtime.ErrContainerNotFound
		}
		return items[0], nil
	}

	var item appleContainerJSON
	if err := json.Unmarshal(trimmed, &item); err != nil {
		return appleContainerJSON{}, fmt.Errorf("failed to parse container inspect object: %w", err)
	}
	return item, nil
}

func parseNetworkInspectOutput(data []byte) (appleNetworkJSON, bool, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("[]")) || bytes.Equal(trimmed, []byte("null")) {
		return appleNetworkJSON{}, false, nil
	}

	if trimmed[0] == '[' {
		var items []appleNetworkJSON
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return appleNetworkJSON{}, false, fmt.Errorf("failed to parse network inspect array: %w", err)
		}
		if len(items) == 0 {
			return appleNetworkJSON{}, false, nil
		}
		return items[0], true, nil
	}

	var item appleNetworkJSON
	if err := json.Unmarshal(trimmed, &item); err != nil {
		return appleNetworkJSON{}, false, fmt.Errorf("failed to parse network inspect object: %w", err)
	}
	return item, true, nil
}
