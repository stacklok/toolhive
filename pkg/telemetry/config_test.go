// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"

	"github.com/stacklok/toolhive-core/telemetry/providers"
)

// TestTelemetryProviderValidation tests the five main telemetry configuration scenarios
// with detailed validation of the created providers and their configurations.
func TestTelemetryProviderValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	tests := []struct {
		name                    string
		config                  Config
		expectError             bool
		errorContains           string
		expectedTracerType      string
		expectedMeterType       string
		expectPrometheusHandler bool
		description             string
	}{
		{
			name: "Scenario 1: Prometheus-only (no OTLP endpoint) - should create Prometheus endpoint",
			config: Config{
				ServiceName:                 "test-service",
				ServiceVersion:              "1.0.0",
				Endpoint:                    "", // No OTLP endpoint
				TracingEnabled:              false,
				MetricsEnabled:              false,
				EnablePrometheusMetricsPath: true, // Only Prometheus enabled
			},
			expectError:             false,
			expectedTracerType:      "trace/noop.TracerProvider",
			expectedMeterType:       "sdk/metric.MeterProvider",
			expectPrometheusHandler: true,
			description:             "Should create no-op tracer and SDK meter with Prometheus handler",
		},
		{
			name: "Scenario 2: OTLP endpoint with both tracing and metrics disabled - should error",
			config: Config{
				ServiceName:                 "test-service",
				ServiceVersion:              "1.0.0",
				Endpoint:                    "localhost:4318", // OTLP endpoint configured
				TracingEnabled:              false,            // Tracing disabled
				MetricsEnabled:              false,            // Metrics disabled
				EnablePrometheusMetricsPath: false,
			},
			expectError:   true,
			errorContains: "OTLP endpoint is configured but both tracing and metrics are disabled",
			description:   "Should error when OTLP endpoint is configured but not used",
		},
		{
			name: "Scenario 3: OTLP endpoint with metrics enabled, tracing disabled - should configure OTLP metrics only",
			config: Config{
				ServiceName:                 "test-service",
				ServiceVersion:              "1.0.0",
				Endpoint:                    "localhost:4318", // OTLP endpoint configured
				TracingEnabled:              false,            // Tracing disabled
				MetricsEnabled:              true,             // Metrics enabled
				EnablePrometheusMetricsPath: false,
			},
			expectError:             false,
			expectedTracerType:      "trace/noop.TracerProvider",
			expectedMeterType:       "sdk/metric.MeterProvider",
			expectPrometheusHandler: false,
			description:             "Should create no-op tracer and SDK meter with OTLP reader",
		},
		{
			name: "Scenario 4: OTLP endpoint with both metrics and tracing enabled - should configure both",
			config: Config{
				ServiceName:                 "test-service",
				ServiceVersion:              "1.0.0",
				Endpoint:                    "localhost:4318", // OTLP endpoint configured
				TracingEnabled:              true,             // Tracing enabled
				MetricsEnabled:              true,             // Metrics enabled
				EnablePrometheusMetricsPath: false,
			},
			expectError:             false,
			expectedTracerType:      "sdk/trace.TracerProvider",
			expectedMeterType:       "sdk/metric.MeterProvider",
			expectPrometheusHandler: false,
			description:             "Should create SDK tracer and SDK meter with OTLP readers",
		},
		{
			name: "Scenario 5: OTLP endpoint with both metrics and tracing enabled - should configure both. With Prometheus enabled - should create metrics path",
			config: Config{
				ServiceName:                 "test-service",
				ServiceVersion:              "1.0.0",
				Endpoint:                    "localhost:4318", // OTLP endpoint configured
				TracingEnabled:              true,             // Tracing enabled
				MetricsEnabled:              true,             // Metrics enabled
				EnablePrometheusMetricsPath: true,
			},
			expectError:             false,
			expectedTracerType:      "sdk/trace.TracerProvider",
			expectedMeterType:       "sdk/metric.MeterProvider",
			expectPrometheusHandler: true,
			description:             "Should create SDK tracer and SDK meter with OTLP readers",
		},
	}

	for _, tt := range tests {
		tt := tt // capture range variable
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			provider, err := NewProvider(ctx, tt.config)

			if tt.expectError {
				require.Error(t, err, tt.description)
				if tt.errorContains != "" {
					assert.Contains(t, err.Error(), tt.errorContains)
				}
				return
			}

			require.NoError(t, err, tt.description)
			require.NotNil(t, provider)

			// Validate tracer provider type
			tracerProvider := provider.TracerProvider()
			require.NotNil(t, tracerProvider)
			actualTracerType := getProviderTypeName(tracerProvider)
			assert.Equal(t, tt.expectedTracerType, actualTracerType,
				"Tracer provider type should match expected for %s", tt.name)

			// Validate meter provider type
			meterProvider := provider.MeterProvider()
			require.NotNil(t, meterProvider)
			actualMeterType := getProviderTypeName(meterProvider)
			assert.Equal(t, tt.expectedMeterType, actualMeterType,
				"Meter provider type should match expected for %s", tt.name)

			// Validate Prometheus handler presence
			prometheusHandler := provider.PrometheusHandler()
			if tt.expectPrometheusHandler {
				assert.NotNil(t, prometheusHandler,
					"Should have Prometheus handler for %s", tt.name)
			} else {
				assert.Nil(t, prometheusHandler,
					"Should not have Prometheus handler for %s", tt.name)
			}

			// Clean up - ignore connection errors during test shutdown
			err = provider.Shutdown(ctx)
			if err != nil && !isConnectionError(err) {
				t.Errorf("Shutdown error (non-connection): %v", err)
			}
		})
	}
}

// getProviderTypeName returns a readable type name for telemetry providers
func getProviderTypeName(provider interface{}) string {
	t := reflect.TypeOf(provider)
	if t.Kind() == reflect.Pointer {
		return t.Elem().PkgPath()[len("go.opentelemetry.io/otel/"):] + "." + t.Elem().Name()
	}
	return t.PkgPath()[len("go.opentelemetry.io/otel/"):] + "." + t.Name()
}

// isConnectionError checks if the error is a connection-related error that can be ignored in tests
func isConnectionError(err error) bool {
	errorStr := err.Error()
	return strings.Contains(errorStr, "connection refused") ||
		strings.Contains(errorStr, "dial tcp") ||
		strings.Contains(errorStr, "no such host")
}

// TestResolveServiceName tests service name resolution from workload name
func TestResolveServiceName(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		config         *Config
		serverName     string
		expectedResult string
	}{
		{
			name:           "nil config is a no-op",
			config:         nil,
			serverName:     "fetch",
			expectedResult: "",
		},
		{
			name:           "empty service name gets workload name with prefix",
			config:         &Config{},
			serverName:     "fetch",
			expectedResult: "thv-fetch",
		},
		{
			name:           "explicit service name is preserved",
			config:         &Config{ServiceName: "my-custom-name"},
			serverName:     "fetch",
			expectedResult: "my-custom-name",
		},
		{
			name:           "empty server name leaves service name empty",
			config:         &Config{},
			serverName:     "",
			expectedResult: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ResolveServiceName(tt.config, tt.serverName)
			if tt.config != nil {
				assert.Equal(t, tt.expectedResult, tt.config.ServiceName)
			}
		})
	}
}

// TestProvider_Middleware tests middleware creation
func TestProvider_Middleware(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	config := Config{
		ServiceName:                 "test-service",
		ServiceVersion:              "1.0.0",
		SamplingRate:                "0.1",
		Headers:                     make(map[string]string),
		EnablePrometheusMetricsPath: true,
	}

	provider, err := NewProvider(ctx, config)
	require.NoError(t, err)
	require.NotNil(t, provider)

	middleware := provider.Middleware("github", "stdio")
	assert.NotNil(t, middleware)

	// Test that middleware can wrap a handler
	testHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("test"))
	})

	wrappedHandler := middleware(testHandler)
	assert.NotNil(t, wrappedHandler)
}

// TestProvider_ShutdownTimeout tests provider shutdown with timeout
func TestProvider_ShutdownTimeout(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	config := Config{
		ServiceName:                 "test-service",
		ServiceVersion:              "1.0.0",
		TracingEnabled:              true,
		MetricsEnabled:              true,
		SamplingRate:                "0.1",
		Headers:                     make(map[string]string),
		Endpoint:                    "localhost:4318",
		Insecure:                    true,
		EnablePrometheusMetricsPath: true,
	}

	provider, err := NewProvider(ctx, config)
	require.NoError(t, err)
	require.NotNil(t, provider)

	// Test shutdown with timeout
	shutdownCtx, cancel := context.WithTimeout(ctx, 1*time.Second)
	defer cancel()

	// Shutdown may fail due to network connection (expected in tests)
	_ = provider.Shutdown(shutdownCtx)
}

// TestConfigString_HeaderRedaction tests that String() and GoString() redact header values
// across all header scenarios (populated, empty, nil).
func TestConfigString_HeaderRedaction(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		headers        map[string]string
		expectRedacted bool
	}{
		{
			name:           "single header is redacted",
			headers:        map[string]string{"Authorization": "Bearer token123"},
			expectRedacted: true,
		},
		{
			name: "multiple headers are redacted",
			headers: map[string]string{
				"Authorization":  "Bearer eyJhbGciOiJIUzI1NiJ9...",
				"X-API-Key":      "sk_live_1234567890abcdef",
				"X-Custom-Token": "supersecret",
			},
			expectRedacted: true,
		},
		{
			name:           "empty headers produce no redaction",
			headers:        map[string]string{},
			expectRedacted: false,
		},
		{
			name:           "nil headers produce no redaction and no panic",
			headers:        nil,
			expectRedacted: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			config := Config{
				Endpoint:       "localhost:4318",
				ServiceName:    "test-service",
				ServiceVersion: "1.0.0",
				Headers:        tt.headers,
			}

			// String() and GoString() must produce the same output
			output := config.String()
			assert.Equal(t, output, config.GoString(), "GoString() should delegate to String()")
			assert.Equal(t, output, fmt.Sprintf("%#v", config), "%%#v should use GoString()")

			// Config fields should always be present
			assert.Contains(t, output, "localhost:4318")
			assert.Contains(t, output, "test-service")

			if tt.expectRedacted {
				assert.Contains(t, output, "[REDACTED]")
				for key, value := range tt.headers {
					assert.Contains(t, output, key, "header key should be visible")
					assert.NotContains(t, output, value, "header value must not be visible")
				}
			} else {
				assert.NotContains(t, output, "[REDACTED]")
			}
		})
	}
}

// TestConfigString_EnvironmentVariablesRedaction verifies that String() does not
// print EnvironmentVariables entries, which may carry credentials.
func TestConfigString_EnvironmentVariablesRedaction(t *testing.T) {
	t.Parallel()

	config := Config{
		Endpoint:             "localhost:4318",
		EnvironmentVariables: []string{"OTEL_EXPORTER_OTLP_HEADERS=Authorization=Basic dG9rZW46cHc=", "HOME"},
	}

	output := config.String()
	assert.NotContains(t, output, "dG9rZW46cHc=")
	assert.NotContains(t, output, "OTEL_EXPORTER_OTLP_HEADERS")
	assert.NotContains(t, output, "HOME")
}

// TestNewProviderFromComposite verifies the wrapper reuses the caller's
// providers, leaves the process-wide providers alone, exposes no scrape
// handler, and does not own the composite's lifecycle.
func TestNewProviderFromComposite(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	composite, err := providers.NewCompositeProvider(ctx,
		providers.WithServiceName("test-service"),
		providers.WithServiceVersion("1.0.0"),
		providers.WithEnablePrometheusMetricsPath(true),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = composite.Shutdown(ctx) })

	provider := NewProviderFromComposite(Config{}, composite)

	assert.Equal(t, composite.MeterProvider(), provider.MeterProvider())
	assert.Equal(t, composite.TracerProvider(), provider.TracerProvider())
	assert.NotEqual(t, composite.MeterProvider(), otel.GetMeterProvider(), "must not install the composite as the global meter provider")
	assert.NotNil(t, composite.PrometheusHandler(), "composite serves its own handler")
	assert.Nil(t, provider.PrometheusHandler(), "wrapper must not start a second metrics listener")
	require.NoError(t, provider.Shutdown(ctx))
	// The composite must still be running: a delegated Shutdown would make
	// this second call return an error.
	require.NoError(t, composite.Shutdown(ctx), "provider.Shutdown must leave the composite running")
	assert.NotNil(t, provider.Middleware("github", "stdio"))
}

func TestNewProviderFromComposite_NilComposite(t *testing.T) {
	t.Parallel()

	assert.PanicsWithValue(t,
		"telemetry: NewProviderFromComposite requires a non-nil composite provider",
		func() { NewProviderFromComposite(Config{}, nil) })
}
