// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package transport provides utilities for handling different transport modes
// for communication between the client and MCP server.
package transport

import (
	"fmt"

	"github.com/stacklok/toolhive/pkg/transport/errors"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

// Factory creates transports
type Factory struct{}

// NewFactory creates a new transport factory
func NewFactory() *Factory {
	return &Factory{}
}

// Option is a function that configures a transport
type Option func(types.Transport) error

// WithContainerName returns an option that sets the container name on a transport
func WithContainerName(containerName string) Option {
	return func(t types.Transport) error {
		if setter, ok := t.(interface{ setContainerName(string) }); ok {
			setter.setContainerName(containerName)
		}
		return nil
	}
}

// WithContainerBaseName returns an option that sets the canonical workload base
// name on a transport so exact-ID runtime operations can verify ownership.
func WithContainerBaseName(baseName string) Option {
	return func(t types.Transport) error {
		if setter, ok := t.(interface{ setContainerBaseName(string) }); ok {
			setter.setContainerBaseName(baseName)
		}
		return nil
	}
}

// WithTargetURI returns an option that sets the target URI on a transport
func WithTargetURI(targetURI string) Option {
	return func(t types.Transport) error {
		if setter, ok := t.(interface{ setTargetURI(string) }); ok {
			setter.setTargetURI(targetURI)
		}
		return nil
	}
}

// Create creates a transport based on the provided configuration
func (*Factory) Create(config types.Config, opts ...Option) (types.Transport, error) {
	if config.ReadTimeout < 0 {
		return nil, fmt.Errorf("read timeout must be non-negative, got %s", config.ReadTimeout)
	}

	var tr types.Transport

	switch config.Type {
	case types.TransportTypeStdio:
		stdio := NewStdioTransport(
			config.Host, config.ProxyPort, config.Deployer, config.Debug, config.TrustProxyHeaders,
			config.PrometheusHandler, config.Middlewares...,
		)
		stdio.SetProxyMode(config.ProxyMode)
		stdio.SetStrictProtocolValidation(config.StrictProtocolValidation)
		if config.SessionStorage != nil {
			stdio.SetSessionStorage(config.SessionStorage)
		}
		stdio.SetSessionTTL(config.SessionTTL)
		stdio.SetReadTimeout(config.ReadTimeout)
		if config.AuthInfoHandler != nil {
			stdio.SetAuthInfoHandler(config.AuthInfoHandler)
		}
		if len(config.PrefixHandlers) > 0 {
			stdio.SetPrefixHandlers(config.PrefixHandlers)
		}
		tr = stdio
	case types.TransportTypeSSE:
		httpTransport := NewHTTPTransport(
			types.TransportTypeSSE,
			config.Host,
			config.ProxyPort,
			config.TargetPort,
			config.Deployer,
			config.Debug,
			config.TargetHost,
			config.AuthInfoHandler,
			config.PrometheusHandler,
			config.PrefixHandlers,
			config.EndpointPrefix,
			config.TrustProxyHeaders,
			config.Middlewares...,
		)
		httpTransport.sessionStorage = config.SessionStorage
		httpTransport.sessionTTL = config.SessionTTL
		httpTransport.readTimeout = config.ReadTimeout
		httpTransport.stripConsentCookie = config.StripConsentCookie
		httpTransport.ingressToken = config.IngressToken
		tr = httpTransport
	case types.TransportTypeStreamableHTTP:
		httpTransport := NewHTTPTransport(
			types.TransportTypeStreamableHTTP,
			config.Host,
			config.ProxyPort,
			config.TargetPort,
			config.Deployer,
			config.Debug,
			config.TargetHost,
			config.AuthInfoHandler,
			config.PrometheusHandler,
			config.PrefixHandlers,
			config.EndpointPrefix,
			config.TrustProxyHeaders,
			config.Middlewares...,
		)
		httpTransport.sessionStorage = config.SessionStorage
		httpTransport.sessionTTL = config.SessionTTL
		httpTransport.readTimeout = config.ReadTimeout
		httpTransport.stripConsentCookie = config.StripConsentCookie
		httpTransport.ingressToken = config.IngressToken
		tr = httpTransport
	case types.TransportTypeInspector:
		// HTTP transport is not implemented yet
		return nil, errors.ErrUnsupportedTransport
	default:
		return nil, errors.ErrUnsupportedTransport
	}

	// Apply options to the transport
	for _, opt := range opts {
		if err := opt(tr); err != nil {
			return nil, err
		}
	}

	return tr, nil
}
