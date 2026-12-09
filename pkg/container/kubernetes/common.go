// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package kubernetes

import (
	"context"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/cenkalti/backoff/v7"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/rest"
)

// Platform represents the Kubernetes platform type
type Platform int

const (
	// PlatformKubernetes represents standard Kubernetes
	PlatformKubernetes Platform = iota
	// PlatformOpenShift represents OpenShift
	PlatformOpenShift
)

// String returns the string representation of the Platform
func (p Platform) String() string {
	switch p {
	case PlatformKubernetes:
		return "Kubernetes"
	case PlatformOpenShift:
		return "OpenShift"
	default:
		return "Unknown"
	}
}

// PlatformDetector defines the interface for detecting the Kubernetes platform type
type PlatformDetector interface {
	DetectPlatform(config *rest.Config) (Platform, error)
}

// DefaultPlatformDetector implements PlatformDetector using the existing OpenShift detection logic
type DefaultPlatformDetector struct {
	once     sync.Once
	platform Platform
	err      error
}

// extra kinds
const (
	// defaultRetries is the maximum number of resource discovery attempts
	defaultRetries = 10

	// defaultRetryInterval is the maximum interval between retries for resource discovery (used as cap in exponential backoff)
	defaultRetryInterval = 3 * time.Second
)

// DetectPlatform implements the PlatformDetector interface
func (d *DefaultPlatformDetector) DetectPlatform(config *rest.Config) (Platform, error) {
	d.once.Do(func() {
		// Check if we are running on OpenShift via environment variable override
		value, ok := os.LookupEnv("OPERATOR_OPENSHIFT")
		if ok {
			//nolint:gosec // G706: env var value from trusted OPERATOR_OPENSHIFT
			slog.Info("openshift set by env var", "env", "OPERATOR_OPENSHIFT", "value", value)
			if strings.ToLower(value) == "true" {
				d.platform = PlatformOpenShift
			} else {
				d.platform = PlatformKubernetes
			}
			return
		}

		// Check for OpenShift by attempting to discover the Route resource
		discoveryClient, err := discovery.NewDiscoveryClientForConfig(config)
		if err != nil {
			d.err = err
			return
		}

		// wait.Backoff is not used here: it stops retrying as soon as the delay
		// reaches its Cap, which ends discovery long before defaultRetries.
		expBackoff := backoff.NewExponentialBackOff()
		expBackoff.InitialInterval = time.Second
		expBackoff.Multiplier = 2.0
		expBackoff.RandomizationFactor = 0.1
		expBackoff.MaxInterval = defaultRetryInterval

		isOpenShiftResourcePresent, err := backoff.Retry(context.Background(), func() (bool, error) {
			return discovery.IsResourceEnabled(discoveryClient,
				schema.GroupVersionResource{
					Group:    "route.openshift.io",
					Version:  "v1",
					Resource: "routes",
				})
		}, backoff.WithBackOff(expBackoff), backoff.WithMaxTries(defaultRetries))
		if err != nil {
			d.err = err
			return
		}

		if isOpenShiftResourcePresent {
			slog.Info("OpenShift detected by route resource check")
			d.platform = PlatformOpenShift
		} else {
			d.platform = PlatformKubernetes
		}
	})

	return d.platform, d.err
}

// NewDefaultPlatformDetector creates a new DefaultPlatformDetector
func NewDefaultPlatformDetector() PlatformDetector {
	return &DefaultPlatformDetector{}
}
