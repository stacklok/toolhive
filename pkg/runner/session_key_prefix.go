// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"errors"
	"fmt"
	"strings"

	rt "github.com/stacklok/toolhive/pkg/container/runtime"
	"github.com/stacklok/toolhive/pkg/k8s"
)

// DefaultProxySessionKeyPrefix is the base of every proxy session key when no
// key prefix is configured. Redis ACL key patterns written for it, such as
// "~thv:proxy:session:*", keep matching the workload-scoped keys.
const DefaultProxySessionKeyPrefix = "thv:proxy:session:"

// Kinds that scope session keys. The operator writes the first three; the
// proxy runner uses SessionKeyKindWorkload for a RunConfig without a prefix,
// so its keys never collide with operator keys.
const (
	SessionKeyKindMCPServer        = "mcpserver"
	SessionKeyKindMCPRemoteProxy   = "mcpremoteproxy"
	SessionKeyKindVirtualMCPServer = "virtualmcpserver"
	SessionKeyKindWorkload         = "workload"
)

// ScopedSessionKeyPrefix returns the Redis key prefix for one workload's
// session records: "<base>{<kind>:<namespace>:<name>}:". An empty base means
// DefaultProxySessionKeyPrefix.
//
// Session records carry the backend a request is routed to, so a record must
// only be readable by the replicas of the workload that created it. A
// namespace or name containing ':', '{' or '}' is refused, so one scoped prefix
// never starts another. Kubernetes names and namespaces cannot contain these
// characters, so only a hand-written RunConfig name can hit the error. The
// braces form a Redis Cluster hash tag, as in the auth server
// ("thv:auth:{ns:name}:") and rate limiter ("thv:rl:{ns:name}:") layouts. A
// base containing '{' or '}' is refused too: Redis Cluster hashes the first
// "{...}" of a key, so braces in the base would replace the workload's hash
// tag with the base's.
//
// The scope is the kind, namespace and name, not the object's UID: a resource
// deleted and recreated under the same name reaches the old sessions that are
// still inside their TTL.
func ScopedSessionKeyPrefix(base, kind, namespace, name string) (string, error) {
	if strings.ContainsAny(namespace, ":{}") || strings.ContainsAny(name, ":{}") {
		return "", fmt.Errorf("redis session storage: namespace %q and name %q must not contain ':', '{' or '}'",
			namespace, name)
	}
	if strings.ContainsAny(base, "{}") {
		return "", fmt.Errorf("redis session storage: key prefix %q must not contain '{' or '}'; "+
			"the workload's own segment is added after it as the Redis Cluster hash tag", base)
	}
	if base == "" {
		base = DefaultProxySessionKeyPrefix
	}
	return fmt.Sprintf("%s{%s:%s:%s}:", base, kind, namespace, name), nil
}

// proxySessionKeyPrefix returns the Redis key prefix for this workload's proxy
// session records.
//
// An explicit prefix is used as-is. The operator always writes one, already
// scoped by ScopedSessionKeyPrefix, so operator configs are never scoped
// twice. A prefix a user sets in a hand-written RunConfig is also kept:
// workloads given the same explicit prefix share sessions by choice.
//
// Without a prefix, the default is scoped to the workload as
// "thv:proxy:session:{workload:<namespace>:<name>}:". namespace is only called
// in that case. It fails rather than derive a prefix another workload could
// also derive: when the name is empty, or when the namespace cannot be read.
func proxySessionKeyPrefix(explicit, name string, namespace func() (string, error)) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	if name == "" {
		return "", errors.New("redis session storage: the workload has no name to scope its session keys; " +
			"set the RunConfig name or scaling_config.session_redis.key_prefix")
	}
	ns, err := namespace()
	if err != nil {
		return "", fmt.Errorf("redis session storage: cannot scope session keys to this workload: %w; "+
			"set POD_NAMESPACE (for example from the downward API) or scaling_config.session_redis.key_prefix", err)
	}
	return ScopedSessionKeyPrefix(DefaultProxySessionKeyPrefix, SessionKeyKindWorkload, ns, name)
}

// redisSessionKeyPrefix returns the proxy session key prefix of a RunConfig
// with Redis session storage, and "" without it. Run calls it before deploying
// the workload, so a runner that cannot scope its keys creates nothing.
func redisSessionKeyPrefix(c *RunConfig) (string, error) {
	if c.ScalingConfig == nil || c.ScalingConfig.SessionRedis == nil {
		return "", nil
	}
	return proxySessionKeyPrefix(c.ScalingConfig.SessionRedis.KeyPrefix, c.Name, sessionKeyNamespace)
}

// sessionKeyNamespace returns the namespace that scopes proxy session keys.
// Outside Kubernetes it is empty. In Kubernetes it must come from the pod
// itself (the service account mount or POD_NAMESPACE): the kubeconfig context
// and the "default" fallback of k8s.GetCurrentNamespace would let same-named
// workloads in different namespaces share a prefix.
func sessionKeyNamespace() (string, error) {
	if !rt.IsKubernetesRuntime() {
		return "", nil
	}
	return k8s.GetPodNamespace()
}
