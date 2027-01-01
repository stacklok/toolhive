// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package vmcp

import "strings"

// namespacedResourceURIPrefix is the wrapper that puts a workload ID in front
// of a backend resource URI under the prefix conflict strategy.
//
// The workload is not prepended with prefixFormat ("{workload}_" by default):
// an underscore is not a valid URI scheme character, and resources/read
// admission refuses a URI that is not in canonical form. A wrapper scheme
// keeps a canonical backend URI canonical, and leaves RFC 6570 expressions in
// a template untouched so template matching still works.
const namespacedResourceURIPrefix = "vmcp-ns:/"

// NamespaceResourceURI returns the client-visible URI for uri on backendID.
// Workload IDs cannot contain '/', so the first '/' after the wrapper ends
// the backend ID and the remainder is the backend's own URI.
func NamespaceResourceURI(backendID, uri string) string {
	return namespacedResourceURIPrefix + backendID + "/" + uri
}

// SplitNamespacedResourceURI reverses NamespaceResourceURI. ok is false when
// uri is not in the namespaced form.
func SplitNamespacedResourceURI(uri string) (backendID, original string, ok bool) {
	rest, found := strings.CutPrefix(uri, namespacedResourceURIPrefix)
	if !found {
		return "", "", false
	}
	backendID, original, found = strings.Cut(rest, "/")
	if !found || backendID == "" {
		return "", "", false
	}
	return backendID, original, true
}

// BackendResourceURI returns the URI to forward to target for a client URI.
// When the client URI is namespaced for this target's workload, the backend's
// own URI is returned. Otherwise uri is returned unchanged, so a template
// target (whose OriginalCapabilityName is empty) still forwards a concrete
// expanded URI, and an un-namespaced URI is left alone.
func BackendResourceURI(target *BackendTarget, uri string, namespaced bool) string {
	if !namespaced || target == nil {
		return uri
	}
	backendID, original, ok := SplitNamespacedResourceURI(uri)
	if !ok || backendID != target.WorkloadID {
		return uri
	}
	return original
}
