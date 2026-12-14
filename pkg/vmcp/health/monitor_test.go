// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package health

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/vmcp"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
	"github.com/stacklok/toolhive/pkg/vmcp/mocks"
)

func TestNewMonitor_Validation(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)

	mockClient := mocks.NewMockBackendClient(ctrl)
	backends := []vmcp.Backend{
		{ID: "backend-1", Name: "Backend 1", BaseURL: "http://localhost:8080"},
	}

	tests := []struct {
		name        string
		config      MonitorConfig
		expectError bool
	}{
		{
			name: "valid config",
			config: MonitorConfig{
				CheckInterval:      30 * time.Second,
				UnhealthyThreshold: 3,
				Timeout:            10 * time.Second,
			},
			expectError: false,
		},
		{
			name: "invalid check interval",
			config: MonitorConfig{
				CheckInterval:      0,
				UnhealthyThreshold: 3,
				Timeout:            10 * time.Second,
			},
			expectError: true,
		},
		{
			name: "invalid unhealthy threshold",
			config: MonitorConfig{
				CheckInterval:      30 * time.Second,
				UnhealthyThreshold: 0,
				Timeout:            10 * time.Second,
			},
			expectError: true,
		},
		{
			name: "valid config with circuit breaker",
			config: MonitorConfig{
				CheckInterval:      30 * time.Second,
				UnhealthyThreshold: 3,
				Timeout:            10 * time.Second,
				CircuitBreaker: &CircuitBreakerConfig{
					Enabled:          true,
					FailureThreshold: 5,
					Timeout:          60 * time.Second,
				},
			},
			expectError: false,
		},
		{
			name: "invalid circuit breaker failure threshold",
			config: MonitorConfig{
				CheckInterval:      30 * time.Second,
				UnhealthyThreshold: 3,
				Timeout:            10 * time.Second,
				CircuitBreaker: &CircuitBreakerConfig{
					Enabled:          true,
					FailureThreshold: 0,
					Timeout:          60 * time.Second,
				},
			},
			expectError: true,
		},
		{
			name: "invalid circuit breaker timeout",
			config: MonitorConfig{
				CheckInterval:      30 * time.Second,
				UnhealthyThreshold: 3,
				Timeout:            10 * time.Second,
				CircuitBreaker: &CircuitBreakerConfig{
					Enabled:          true,
					FailureThreshold: 5,
					Timeout:          0,
				},
			},
			expectError: true,
		},
		{
			name: "circuit breaker disabled ignores invalid values",
			config: MonitorConfig{
				CheckInterval:      30 * time.Second,
				UnhealthyThreshold: 3,
				Timeout:            10 * time.Second,
				CircuitBreaker: &CircuitBreakerConfig{
					Enabled:          false,
					FailureThreshold: 0,
					Timeout:          0,
				},
			},
			expectError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			monitor, err := NewMonitor(mockClient, backends, tt.config)
			if tt.expectError {
				assert.Error(t, err)
				assert.Nil(t, monitor)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, monitor)
			}
		})
	}
}

func TestMonitor_StartStop(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClient := mocks.NewMockBackendClient(ctrl)
	backends := []vmcp.Backend{
		{ID: "backend-1", Name: "Backend 1", BaseURL: "http://localhost:8080", TransportType: "sse"},
	}

	config := MonitorConfig{
		CheckInterval:      100 * time.Millisecond,
		UnhealthyThreshold: 3,
		Timeout:            50 * time.Millisecond,
	}

	// Mock health check calls
	mockClient.EXPECT().
		ListCapabilities(gomock.Any(), gomock.Any()).
		Return(&vmcp.CapabilityList{}, nil).
		AnyTimes()

	monitor, err := NewMonitor(mockClient, backends, config)
	require.NoError(t, err)

	// Start monitor
	ctx := context.Background()
	err = monitor.Start(ctx)
	require.NoError(t, err)

	// Wait for at least one health check to complete
	require.Eventually(t, func() bool {
		return monitor.IsBackendHealthy("backend-1")
	}, 500*time.Millisecond, 10*time.Millisecond, "backend should become healthy")

	// Stop monitor
	err = monitor.Stop()
	require.NoError(t, err)

	// Verify cannot start again without recreating
	err = monitor.Start(ctx)
	assert.Error(t, err)
}

func TestMonitor_StartErrors(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)

	mockClient := mocks.NewMockBackendClient(ctrl)
	backends := []vmcp.Backend{
		{ID: "backend-1", Name: "Backend 1", BaseURL: "http://localhost:8080"},
	}

	config := MonitorConfig{
		CheckInterval:      100 * time.Millisecond,
		UnhealthyThreshold: 3,
		Timeout:            50 * time.Millisecond,
	}

	tests := []struct {
		name      string
		setupFunc func(*Monitor) error
		expectErr bool
	}{
		{
			name: "nil context",
			setupFunc: func(m *Monitor) error {
				return m.Start(nil) //nolint:staticcheck // Testing nil context error handling
			},
			expectErr: true,
		},
		{
			name: "already started",
			setupFunc: func(m *Monitor) error {
				mockClient.EXPECT().
					ListCapabilities(gomock.Any(), gomock.Any()).
					Return(&vmcp.CapabilityList{}, nil).
					AnyTimes()

				ctx := context.Background()
				if err := m.Start(ctx); err != nil {
					return err
				}
				// Try to start again - should return error
				err := m.Start(ctx)
				// Stop the monitor since it was started successfully the first time
				_ = m.Stop()
				return err
			},
			expectErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			monitor, err := NewMonitor(mockClient, backends, config)
			require.NoError(t, err)

			err = tt.setupFunc(monitor)
			if tt.expectErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestMonitor_StopWithoutStart(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClient := mocks.NewMockBackendClient(ctrl)
	backends := []vmcp.Backend{
		{ID: "backend-1", Name: "Backend 1", BaseURL: "http://localhost:8080"},
	}

	config := MonitorConfig{
		CheckInterval:      100 * time.Millisecond,
		UnhealthyThreshold: 3,
		Timeout:            50 * time.Millisecond,
	}

	monitor, err := NewMonitor(mockClient, backends, config)
	require.NoError(t, err)

	// Try to stop without starting
	err = monitor.Stop()
	assert.Error(t, err)
}

func TestMonitor_PeriodicHealthChecks(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClient := mocks.NewMockBackendClient(ctrl)
	backends := []vmcp.Backend{
		{ID: "backend-1", Name: "Backend 1", BaseURL: "http://localhost:8080", TransportType: "sse"},
	}

	config := MonitorConfig{
		CheckInterval:      50 * time.Millisecond,
		UnhealthyThreshold: 2,
		Timeout:            10 * time.Millisecond,
	}

	// Mock health check to fail
	mockClient.EXPECT().
		ListCapabilities(gomock.Any(), gomock.Any()).
		Return(nil, errors.New("backend unavailable")).
		MinTimes(2)

	monitor, err := NewMonitor(mockClient, backends, config)
	require.NoError(t, err)

	ctx := context.Background()
	err = monitor.Start(ctx)
	require.NoError(t, err)
	defer func() {
		_ = monitor.Stop()
	}()

	// Wait for threshold to be exceeded (2 failures)
	require.Eventually(t, func() bool {
		status, err := monitor.GetBackendStatus("backend-1")
		return err == nil && status == vmcp.BackendUnhealthy
	}, 500*time.Millisecond, 10*time.Millisecond, "backend should become unhealthy after threshold")

	state, err := monitor.GetBackendState("backend-1")
	assert.NoError(t, err)
	assert.GreaterOrEqual(t, state.ConsecutiveFailures, 2)
}

func TestMonitor_GetHealthSummary(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClient := mocks.NewMockBackendClient(ctrl)
	backends := []vmcp.Backend{
		{ID: "backend-1", Name: "Backend 1", BaseURL: "http://localhost:8080", TransportType: "sse"},
		{ID: "backend-2", Name: "Backend 2", BaseURL: "http://localhost:8081", TransportType: "sse"},
	}

	config := MonitorConfig{
		CheckInterval:      50 * time.Millisecond,
		UnhealthyThreshold: 1,
		Timeout:            10 * time.Millisecond,
	}

	// Backend 1 succeeds, Backend 2 fails
	mockClient.EXPECT().
		ListCapabilities(gomock.Any(), gomock.Any()).
		DoAndReturn(func(_ context.Context, target *vmcp.BackendTarget) (*vmcp.CapabilityList, error) {
			if target.WorkloadID == "backend-1" {
				return &vmcp.CapabilityList{}, nil
			}
			return nil, errors.New("backend unavailable")
		}).
		AnyTimes()

	monitor, err := NewMonitor(mockClient, backends, config)
	require.NoError(t, err)

	ctx := context.Background()
	err = monitor.Start(ctx)
	require.NoError(t, err)
	defer func() {
		_ = monitor.Stop()
	}()

	// Wait for health checks to complete
	require.Eventually(t, func() bool {
		summary := monitor.GetHealthSummary()
		return summary.Healthy == 1 && summary.Unhealthy == 1
	}, 500*time.Millisecond, 10*time.Millisecond, "summary should show 1 healthy and 1 unhealthy")

	summary := monitor.GetHealthSummary()
	assert.Equal(t, 2, summary.Total)
	assert.Equal(t, 1, summary.Healthy)
	assert.Equal(t, 1, summary.Unhealthy)
}

func TestMonitor_GetBackendStatus(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClient := mocks.NewMockBackendClient(ctrl)
	backends := []vmcp.Backend{
		{ID: "backend-1", Name: "Backend 1", BaseURL: "http://localhost:8080", TransportType: "sse"},
	}

	config := MonitorConfig{
		CheckInterval:      100 * time.Millisecond,
		UnhealthyThreshold: 3,
		Timeout:            50 * time.Millisecond,
	}

	mockClient.EXPECT().
		ListCapabilities(gomock.Any(), gomock.Any()).
		Return(&vmcp.CapabilityList{}, nil).
		AnyTimes()

	monitor, err := NewMonitor(mockClient, backends, config)
	require.NoError(t, err)

	ctx := context.Background()
	err = monitor.Start(ctx)
	require.NoError(t, err)
	defer func() {
		_ = monitor.Stop()
	}()

	// Wait for initial health check to complete
	require.Eventually(t, func() bool {
		status, err := monitor.GetBackendStatus("backend-1")
		return err == nil && status == vmcp.BackendHealthy
	}, 500*time.Millisecond, 10*time.Millisecond, "backend status should be available and healthy")

	// Test getting status for existing backend
	status, err := monitor.GetBackendStatus("backend-1")
	assert.NoError(t, err)
	assert.Equal(t, vmcp.BackendHealthy, status)

	// Test getting status for non-existent backend
	status, err = monitor.GetBackendStatus("nonexistent")
	assert.Error(t, err)
	assert.Equal(t, vmcp.BackendUnknown, status)
}

func TestMonitor_GetBackendState(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClient := mocks.NewMockBackendClient(ctrl)
	backends := []vmcp.Backend{
		{ID: "backend-1", Name: "Backend 1", BaseURL: "http://localhost:8080", TransportType: "sse"},
	}

	config := MonitorConfig{
		CheckInterval:      100 * time.Millisecond,
		UnhealthyThreshold: 3,
		Timeout:            50 * time.Millisecond,
	}

	mockClient.EXPECT().
		ListCapabilities(gomock.Any(), gomock.Any()).
		Return(&vmcp.CapabilityList{}, nil).
		AnyTimes()

	monitor, err := NewMonitor(mockClient, backends, config)
	require.NoError(t, err)

	ctx := context.Background()
	err = monitor.Start(ctx)
	require.NoError(t, err)
	defer func() {
		_ = monitor.Stop()
	}()

	// Wait for initial health check to complete
	require.Eventually(t, func() bool {
		state, err := monitor.GetBackendState("backend-1")
		return err == nil && state != nil && state.Status == vmcp.BackendHealthy
	}, 500*time.Millisecond, 10*time.Millisecond, "backend state should be available and healthy")

	// Test getting state for existing backend
	state, err := monitor.GetBackendState("backend-1")
	assert.NoError(t, err)
	assert.NotNil(t, state)
	assert.Equal(t, vmcp.BackendHealthy, state.Status)

	// Test getting state for non-existent backend
	state, err = monitor.GetBackendState("nonexistent")
	assert.Error(t, err)
	assert.Nil(t, state)
}

func TestMonitor_GetAllBackendStates(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClient := mocks.NewMockBackendClient(ctrl)
	backends := []vmcp.Backend{
		{ID: "backend-1", Name: "Backend 1", BaseURL: "http://localhost:8080", TransportType: "sse"},
		{ID: "backend-2", Name: "Backend 2", BaseURL: "http://localhost:8081", TransportType: "sse"},
	}

	config := MonitorConfig{
		CheckInterval:      100 * time.Millisecond,
		UnhealthyThreshold: 3,
		Timeout:            50 * time.Millisecond,
	}

	mockClient.EXPECT().
		ListCapabilities(gomock.Any(), gomock.Any()).
		Return(&vmcp.CapabilityList{}, nil).
		AnyTimes()

	monitor, err := NewMonitor(mockClient, backends, config)
	require.NoError(t, err)

	ctx := context.Background()
	err = monitor.Start(ctx)
	require.NoError(t, err)
	defer func() {
		_ = monitor.Stop()
	}()

	// Wait for initial health checks to complete for both backends
	require.Eventually(t, func() bool {
		allStates := monitor.GetAllBackendStates()
		return len(allStates) == 2
	}, 500*time.Millisecond, 10*time.Millisecond, "all backend states should be available")

	allStates := monitor.GetAllBackendStates()
	assert.Len(t, allStates, 2)
	assert.Contains(t, allStates, "backend-1")
	assert.Contains(t, allStates, "backend-2")
}

func TestMonitor_ContextCancellation(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClient := mocks.NewMockBackendClient(ctrl)
	backends := []vmcp.Backend{
		{ID: "backend-1", Name: "Backend 1", BaseURL: "http://localhost:8080", TransportType: "sse"},
	}

	config := MonitorConfig{
		CheckInterval:      50 * time.Millisecond,
		UnhealthyThreshold: 3,
		Timeout:            10 * time.Millisecond,
	}

	mockClient.EXPECT().
		ListCapabilities(gomock.Any(), gomock.Any()).
		Return(&vmcp.CapabilityList{}, nil).
		AnyTimes()

	monitor, err := NewMonitor(mockClient, backends, config)
	require.NoError(t, err)

	// Start with cancellable context
	ctx, cancel := context.WithCancel(context.Background())
	err = monitor.Start(ctx)
	require.NoError(t, err)

	// Wait for a few health checks to run
	require.Eventually(t, func() bool {
		return monitor.IsBackendHealthy("backend-1")
	}, 500*time.Millisecond, 10*time.Millisecond, "backend should have completed at least one health check")

	// Cancel context
	cancel()

	// Give goroutines time to observe cancellation
	// Note: We can't easily poll for goroutine completion, so a short sleep is acceptable here
	time.Sleep(100 * time.Millisecond)

	// Monitor should still be running (context cancellation stops checks but doesn't stop the monitor)
	// Stop explicitly
	err = monitor.Stop()
	assert.NoError(t, err)
}

func TestDefaultConfig(t *testing.T) {
	t.Parallel()

	config := DefaultConfig()
	assert.Equal(t, 30*time.Second, config.CheckInterval)
	assert.Equal(t, 3, config.UnhealthyThreshold)
	assert.Equal(t, 10*time.Second, config.Timeout)
	assert.Equal(t, 5*time.Second, config.DegradedThreshold)
}

func TestSummary_String(t *testing.T) {
	t.Parallel()

	summary := Summary{
		Total:           10,
		Healthy:         5,
		Degraded:        1,
		Unhealthy:       2,
		Unknown:         1,
		Unauthenticated: 1,
	}

	str := summary.String()
	assert.Contains(t, str, "total=10")
	assert.Contains(t, str, "healthy=5")
	assert.Contains(t, str, "degraded=1")
	assert.Contains(t, str, "unhealthy=2")
	assert.Contains(t, str, "unknown=1")
	assert.Contains(t, str, "unauthenticated=1")
}

// testContextKey is a custom type for context keys in tests
type testContextKey string

// TestWithHealthCheckMarker tests the WithHealthCheckMarker function
func TestWithHealthCheckMarker(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                  string
		setupCtx              func() context.Context
		expectPanic           bool
		originalAlreadyMarked bool // Set to true for idempotent test case
	}{
		{
			name:                  "marks background context",
			setupCtx:              func() context.Context { return context.Background() },
			expectPanic:           false,
			originalAlreadyMarked: false,
		},
		{
			name:                  "marks TODO context",
			setupCtx:              func() context.Context { return context.TODO() },
			expectPanic:           false,
			originalAlreadyMarked: false,
		},
		{
			name: "marks context with existing values",
			setupCtx: func() context.Context {
				ctx := context.Background()
				ctx = context.WithValue(ctx, testContextKey("custom-key"), "custom-value")
				return ctx
			},
			expectPanic:           false,
			originalAlreadyMarked: false,
		},
		{
			name: "marks already marked context (idempotent)",
			setupCtx: func() context.Context {
				ctx := context.Background()
				return WithHealthCheckMarker(ctx)
			},
			expectPanic:           false,
			originalAlreadyMarked: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if tt.expectPanic {
				assert.Panics(t, func() {
					WithHealthCheckMarker(tt.setupCtx())
				})
				return
			}

			ctx := tt.setupCtx()
			markedCtx := WithHealthCheckMarker(ctx)

			// Verify marked context is not nil
			assert.NotNil(t, markedCtx, "marked context should not be nil")

			// Verify marked context can be checked
			assert.True(t, IsHealthCheck(markedCtx), "marked context should be identified as health check")

			// Verify original context state matches expectations
			if tt.originalAlreadyMarked {
				assert.True(t, IsHealthCheck(ctx), "original context should remain marked")
			} else {
				assert.False(t, IsHealthCheck(ctx), "original context should not be marked")
			}
		})
	}
}

// TestIsHealthCheck tests the IsHealthCheck function
func TestIsHealthCheck(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		setupCtx func() context.Context
		expected bool
	}{
		{
			name:     "returns true for marked context",
			setupCtx: func() context.Context { return WithHealthCheckMarker(context.Background()) },
			expected: true,
		},
		{
			name:     "returns false for unmarked background context",
			setupCtx: func() context.Context { return context.Background() },
			expected: false,
		},
		{
			name:     "returns false for unmarked TODO context",
			setupCtx: func() context.Context { return context.TODO() },
			expected: false,
		},
		{
			name:     "returns false for nil context",
			setupCtx: func() context.Context { return nil },
			expected: false,
		},
		{
			name: "returns false for context with different key",
			setupCtx: func() context.Context {
				return context.WithValue(context.Background(), testContextKey("other-key"), true)
			},
			expected: false,
		},
		{
			name: "returns true when nested in parent context",
			setupCtx: func() context.Context {
				markedCtx := WithHealthCheckMarker(context.Background())
				return context.WithValue(markedCtx, testContextKey("custom-key"), "value")
			},
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx := tt.setupCtx()
			result := IsHealthCheck(ctx)
			assert.Equal(t, tt.expected, result, "IsHealthCheck returned unexpected value")
		})
	}
}

// TestHealthCheckMarker_Integration tests the integration of marker functions
func TestHealthCheckMarker_Integration(t *testing.T) {
	t.Parallel()

	t.Run("marker persists through context chain", func(t *testing.T) {
		t.Parallel()

		// Create base context
		baseCtx := context.Background()
		assert.False(t, IsHealthCheck(baseCtx))

		// Mark as health check
		healthCtx := WithHealthCheckMarker(baseCtx)
		assert.True(t, IsHealthCheck(healthCtx))

		// Add more values to context
		ctx1 := context.WithValue(healthCtx, testContextKey("key1"), "value1")
		assert.True(t, IsHealthCheck(ctx1), "marker should persist through WithValue")

		ctx2 := context.WithValue(ctx1, testContextKey("key2"), "value2")
		assert.True(t, IsHealthCheck(ctx2), "marker should persist through multiple WithValue")
	})

	t.Run("marker persists through context with cancel", func(t *testing.T) {
		t.Parallel()

		healthCtx := WithHealthCheckMarker(context.Background())
		cancelCtx, cancel := context.WithCancel(healthCtx)
		defer cancel()

		assert.True(t, IsHealthCheck(cancelCtx), "marker should persist through WithCancel")
	})

	t.Run("marker persists through context with timeout", func(t *testing.T) {
		t.Parallel()

		healthCtx := WithHealthCheckMarker(context.Background())
		timeoutCtx, cancel := context.WithTimeout(healthCtx, time.Second)
		defer cancel()

		assert.True(t, IsHealthCheck(timeoutCtx), "marker should persist through WithTimeout")
	})

	t.Run("multiple markers don't interfere", func(t *testing.T) {
		t.Parallel()

		// Mark same context twice
		ctx1 := WithHealthCheckMarker(context.Background())
		ctx2 := WithHealthCheckMarker(ctx1)

		assert.True(t, IsHealthCheck(ctx1))
		assert.True(t, IsHealthCheck(ctx2))
	})

	t.Run("marker is request-scoped and doesn't leak", func(t *testing.T) {
		t.Parallel()

		// Create two independent contexts
		baseCtx := context.Background()

		// Mark one but not the other
		markedCtx := WithHealthCheckMarker(baseCtx)
		unmarkedCtx := context.WithValue(baseCtx, testContextKey("some-key"), "some-value")

		// Verify independence
		assert.True(t, IsHealthCheck(markedCtx), "marked context should be health check")
		assert.False(t, IsHealthCheck(unmarkedCtx), "unmarked context should not be health check")
		assert.False(t, IsHealthCheck(baseCtx), "base context should not be health check")
	})
}

func TestMonitor_UpdateBackends(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClient := mocks.NewMockBackendClient(ctrl)

	// Start with one initial backend
	initialBackends := []vmcp.Backend{
		{ID: "backend-1", Name: "Backend 1", BaseURL: "http://localhost:8080", TransportType: "sse"},
	}

	config := MonitorConfig{
		CheckInterval:      50 * time.Millisecond,
		UnhealthyThreshold: 1,
		Timeout:            10 * time.Millisecond,
	}

	// Mock health checks for all backends
	mockClient.EXPECT().
		ListCapabilities(gomock.Any(), gomock.Any()).
		Return(&vmcp.CapabilityList{}, nil).
		AnyTimes()

	monitor, err := NewMonitor(mockClient, initialBackends, config)
	require.NoError(t, err)

	ctx := context.Background()
	err = monitor.Start(ctx)
	require.NoError(t, err)
	defer func() {
		_ = monitor.Stop()
	}()

	// Wait for initial backend to be healthy
	require.Eventually(t, func() bool {
		return monitor.IsBackendHealthy("backend-1")
	}, 500*time.Millisecond, 10*time.Millisecond, "backend-1 should become healthy")

	// Wait for initial health checks to complete
	// This should not block since initial backend already checked
	monitor.WaitForInitialHealthChecks()

	// Now add a new backend dynamically
	// This tests the fix for the WaitGroup bug where dynamic backends
	// would call initialCheckWg.Done() without a corresponding Add()
	updatedBackends := []vmcp.Backend{
		{ID: "backend-1", Name: "Backend 1", BaseURL: "http://localhost:8080", TransportType: "sse"},
		{ID: "backend-2", Name: "Backend 2", BaseURL: "http://localhost:8081", TransportType: "sse"},
	}

	monitor.UpdateBackends(updatedBackends)

	// Wait for new backend to be monitored and become healthy
	// This should not panic (which would happen with the WaitGroup bug)
	require.Eventually(t, func() bool {
		return monitor.IsBackendHealthy("backend-2")
	}, 500*time.Millisecond, 10*time.Millisecond, "backend-2 should become healthy")

	// Verify both backends are now in the summary
	summary := monitor.GetHealthSummary()
	assert.Equal(t, 2, summary.Total, "should have 2 backends")
	assert.Equal(t, 2, summary.Healthy, "both backends should be healthy")

	// Test removing a backend
	reducedBackends := []vmcp.Backend{
		{ID: "backend-2", Name: "Backend 2", BaseURL: "http://localhost:8081", TransportType: "sse"},
	}

	monitor.UpdateBackends(reducedBackends)

	// Wait for backend-1 to be removed from monitoring
	require.Eventually(t, func() bool {
		_, err := monitor.GetBackendState("backend-1")
		return err != nil // Error means state was removed
	}, 500*time.Millisecond, 50*time.Millisecond, "backend-1 state should be removed")

	// Backend-2 should still be healthy
	assert.True(t, monitor.IsBackendHealthy("backend-2"))

	// Verify summary only shows backend-2
	summary = monitor.GetHealthSummary()
	assert.Equal(t, 1, summary.Total, "should have 1 backend after removal")
	assert.Equal(t, 1, summary.Healthy, "backend-2 should be healthy")
}

func TestBackendChanged(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		old      vmcp.Backend
		new      vmcp.Backend
		expected bool
	}{
		{
			name:     "same URL and transport",
			old:      vmcp.Backend{BaseURL: "http://svc:8080", TransportType: "sse"},
			new:      vmcp.Backend{BaseURL: "http://svc:8080", TransportType: "sse"},
			expected: false,
		},
		{
			name:     "different URL",
			old:      vmcp.Backend{BaseURL: "http://old-svc:8080", TransportType: "sse"},
			new:      vmcp.Backend{BaseURL: "http://new-svc:8080", TransportType: "sse"},
			expected: true,
		},
		{
			name:     "different transport",
			old:      vmcp.Backend{BaseURL: "http://svc:8080", TransportType: "sse"},
			new:      vmcp.Backend{BaseURL: "http://svc:8080", TransportType: "streamable-http"},
			expected: true,
		},
		{
			name:     "both different",
			old:      vmcp.Backend{BaseURL: "http://old-svc:8080", TransportType: "sse"},
			new:      vmcp.Backend{BaseURL: "http://new-svc:9090", TransportType: "streamable-http"},
			expected: true,
		},
		{
			name: "auth config added",
			old:  vmcp.Backend{BaseURL: "http://svc:8080", TransportType: "sse"},
			new: vmcp.Backend{BaseURL: "http://svc:8080", TransportType: "sse",
				AuthConfig: &authtypes.BackendAuthStrategy{Type: authtypes.StrategyTypeUpstreamInject}},
			expected: true,
		},
		{
			name: "auth config removed",
			old: vmcp.Backend{BaseURL: "http://svc:8080", TransportType: "sse",
				AuthConfig: &authtypes.BackendAuthStrategy{Type: authtypes.StrategyTypeUpstreamInject}},
			new:      vmcp.Backend{BaseURL: "http://svc:8080", TransportType: "sse"},
			expected: true,
		},
		{
			name: "auth config type changed",
			old: vmcp.Backend{BaseURL: "http://svc:8080", TransportType: "sse",
				AuthConfig: &authtypes.BackendAuthStrategy{Type: authtypes.StrategyTypeUpstreamInject}},
			new: vmcp.Backend{BaseURL: "http://svc:8080", TransportType: "sse",
				AuthConfig: &authtypes.BackendAuthStrategy{Type: authtypes.StrategyTypeTokenExchange}},
			expected: true,
		},
		{
			name:     "list exclusions added",
			old:      vmcp.Backend{BaseURL: "http://svc:8080", TransportType: "sse"},
			new:      vmcp.Backend{BaseURL: "http://svc:8080", TransportType: "sse", ListExclusions: vmcp.ListExclusions{Prompts: true}},
			expected: true,
		},
		{
			name:     "list exclusions equal",
			old:      vmcp.Backend{BaseURL: "http://svc:8080", TransportType: "sse", ListExclusions: vmcp.ListExclusions{Prompts: true}},
			new:      vmcp.Backend{BaseURL: "http://svc:8080", TransportType: "sse", ListExclusions: vmcp.ListExclusions{Prompts: true}},
			expected: false,
		},
		{
			name: "auth config equal",
			old: vmcp.Backend{BaseURL: "http://svc:8080", TransportType: "sse",
				AuthConfig: &authtypes.BackendAuthStrategy{Type: authtypes.StrategyTypeUpstreamInject}},
			new: vmcp.Backend{BaseURL: "http://svc:8080", TransportType: "sse",
				AuthConfig: &authtypes.BackendAuthStrategy{Type: authtypes.StrategyTypeUpstreamInject}},
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			result := backendChanged(tt.old, tt.new)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestMonitor_UpdateBackends_PropertyChange(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClient := mocks.NewMockBackendClient(ctrl)

	// Start with one backend at an old URL
	initialBackends := []vmcp.Backend{
		{ID: "backend-1", Name: "Backend 1", BaseURL: "http://old-url:8080", TransportType: "sse"},
	}

	config := MonitorConfig{
		CheckInterval:      50 * time.Millisecond,
		UnhealthyThreshold: 1,
		Timeout:            10 * time.Millisecond,
	}

	// Mock health checks for all backends (old and new URLs)
	mockClient.EXPECT().
		ListCapabilities(gomock.Any(), gomock.Any()).
		Return(&vmcp.CapabilityList{}, nil).
		AnyTimes()

	monitor, err := NewMonitor(mockClient, initialBackends, config)
	require.NoError(t, err)

	ctx := context.Background()
	err = monitor.Start(ctx)
	require.NoError(t, err)
	defer func() {
		_ = monitor.Stop()
	}()

	// Wait for initial backend to become healthy
	require.Eventually(t, func() bool {
		return monitor.IsBackendHealthy("backend-1")
	}, 500*time.Millisecond, 10*time.Millisecond, "backend-1 should become healthy")

	// Update the same backend with a new URL (simulating operator reconcile
	// setting Status.URL after the Service is created)
	updatedBackends := []vmcp.Backend{
		{ID: "backend-1", Name: "Backend 1", BaseURL: "http://new-url:8080", TransportType: "sse"},
	}

	monitor.UpdateBackends(updatedBackends)

	// The backend should still be monitored and become healthy at the new URL.
	// The old goroutine is cancelled and a new one started with the updated properties.
	require.Eventually(t, func() bool {
		return monitor.IsBackendHealthy("backend-1")
	}, 500*time.Millisecond, 10*time.Millisecond, "backend-1 should remain healthy after URL change")

	// Verify the backend is the only one being monitored
	summary := monitor.GetHealthSummary()
	assert.Equal(t, 1, summary.Total, "should still have exactly 1 backend")
	assert.Equal(t, 1, summary.Healthy, "backend should be healthy")
}

// TestMonitor_UpdateBackends_AuthConfigChange is the regression test for #6509:
// a backend that gains outgoing auth after the monitor started must have its
// check goroutine restarted, so the 401 from its credential-less probe is
// classified against the current auth config (the expected auth challenge,
// healthy) instead of the stale auth-less copy (unauthenticated).
func TestMonitor_UpdateBackends_AuthConfigChange(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)

	mockClient := mocks.NewMockBackendClient(ctrl)

	// The backend enforces auth on its MCP endpoint: every probe fails with an
	// authentication error, because health probes deliberately carry no credentials.
	mockClient.EXPECT().
		ListCapabilities(gomock.Any(), gomock.Any()).
		Return(nil, errors.Join(vmcp.ErrAuthenticationFailed, errors.New("initialize: 401"))).
		AnyTimes()

	initialBackends := []vmcp.Backend{
		{ID: "backend-1", Name: "Backend 1", BaseURL: "http://svc:8080", TransportType: "sse"},
	}

	config := MonitorConfig{
		CheckInterval:      50 * time.Millisecond,
		UnhealthyThreshold: 1,
		Timeout:            10 * time.Millisecond,
	}

	monitor, err := NewMonitor(mockClient, initialBackends, config)
	require.NoError(t, err)

	ctx := context.Background()
	require.NoError(t, monitor.Start(ctx))
	t.Cleanup(func() { _ = monitor.Stop() })

	// Without an auth config the 401 means misconfiguration: unauthenticated.
	require.Eventually(t, func() bool {
		status, ok := monitor.QueryBackendStatus("backend-1")
		return ok && status == vmcp.BackendUnauthenticated
	}, 500*time.Millisecond, 10*time.Millisecond, "backend-1 should be classified unauthenticated while auth-less")

	// The backend gains outgoing auth (e.g. an externalAuthConfigRef reconciled
	// into the registry). URL and transport are unchanged.
	monitor.UpdateBackends([]vmcp.Backend{
		{ID: "backend-1", Name: "Backend 1", BaseURL: "http://svc:8080", TransportType: "sse",
			AuthConfig: &authtypes.BackendAuthStrategy{Type: authtypes.StrategyTypeUpstreamInject}},
	})

	// The restarted check loop probes with the auth-carrying copy: the same 401
	// is now the expected auth challenge and classifies healthy.
	require.Eventually(t, func() bool {
		return monitor.IsBackendHealthy("backend-1")
	}, 500*time.Millisecond, 10*time.Millisecond, "backend-1 should classify healthy once its auth config reaches the check loop")
}

// TestMonitor_ProbeTargetCarriesBackendConfig verifies the health probe targets
// the backend with the same per-backend configuration list and call traffic
// uses, including ListExclusions, so a probe never requests a list kind the
// backend excludes. The probe's own health status starts as unknown.
func TestMonitor_ProbeTargetCarriesBackendConfig(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)

	backend := vmcp.Backend{
		ID:             "backend-1",
		Name:           "Backend 1",
		BaseURL:        "http://svc:8080",
		TransportType:  "streamable-http",
		HealthStatus:   vmcp.BackendHealthy,
		HeaderForward:  &vmcp.HeaderForwardConfig{AddPlaintextHeaders: map[string]string{"X-Tenant": "a"}},
		ListExclusions: vmcp.ListExclusions{Prompts: true, Resources: true, ResourceTemplates: true},
	}

	probed := make(chan *vmcp.BackendTarget, 1)
	mockClient := mocks.NewMockBackendClient(ctrl)
	mockClient.EXPECT().
		ListCapabilities(gomock.Any(), gomock.Any()).
		DoAndReturn(func(_ context.Context, target *vmcp.BackendTarget) (*vmcp.CapabilityList, error) {
			select {
			case probed <- target:
			default:
			}
			return &vmcp.CapabilityList{}, nil
		}).
		AnyTimes()

	monitor, err := NewMonitor(mockClient, []vmcp.Backend{backend}, MonitorConfig{
		CheckInterval:      time.Hour,
		UnhealthyThreshold: 1,
		Timeout:            time.Second,
	})
	require.NoError(t, err)
	require.NoError(t, monitor.Start(context.Background()))
	t.Cleanup(func() { _ = monitor.Stop() })

	select {
	case target := <-probed:
		assert.Equal(t, backend.ListExclusions, target.ListExclusions)
		assert.Equal(t, backend.HeaderForward, target.HeaderForward)
		assert.Equal(t, vmcp.BackendUnknown, target.HealthStatus)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the initial health probe")
	}
}

func TestMonitor_CircuitBreakerDisabled(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)

	mockClient := mocks.NewMockBackendClient(ctrl)
	backends := []vmcp.Backend{
		{
			ID:            "backend-1",
			Name:          "Backend 1",
			BaseURL:       "http://backend1:8080",
			TransportType: "http",
		},
	}

	config := MonitorConfig{
		CheckInterval:      100 * time.Millisecond,
		UnhealthyThreshold: 3,
		Timeout:            5 * time.Second,
		DegradedThreshold:  2 * time.Second,
		CircuitBreaker:     nil, // Disabled
	}

	monitor, err := NewMonitor(mockClient, backends, config)
	require.NoError(t, err)
	require.NotNil(t, monitor)

	// Circuit breaker is disabled (nil config passed to status tracker)

	// Start monitor
	ctx := context.Background()

	// Mock health checks - first one succeeds, rest fail
	mockClient.EXPECT().
		ListCapabilities(gomock.Any(), gomock.Any()).
		Return(&vmcp.CapabilityList{}, nil).
		Times(1)

	mockClient.EXPECT().
		ListCapabilities(gomock.Any(), gomock.Any()).
		Return(nil, errors.New("connection failed")).
		MinTimes(6) // At least 6 failures to satisfy ConsecutiveFailures > 5

	err = monitor.Start(ctx)
	require.NoError(t, err)

	// Wait for multiple health checks
	require.Eventually(t, func() bool {
		state, err := monitor.GetBackendState("backend-1")
		return err == nil && state.ConsecutiveFailures > 5
	}, 2*time.Second, 50*time.Millisecond, "should record multiple failures")

	// Clean up
	err = monitor.Stop()
	require.NoError(t, err)
}

func TestMonitor_CircuitBreakerEnabled(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)

	mockClient := mocks.NewMockBackendClient(ctrl)
	backends := []vmcp.Backend{
		{
			ID:            "backend-1",
			Name:          "Backend 1",
			BaseURL:       "http://backend1:8080",
			TransportType: "http",
		},
	}

	config := MonitorConfig{
		CheckInterval:      100 * time.Millisecond,
		UnhealthyThreshold: 3,
		Timeout:            5 * time.Second,
		DegradedThreshold:  2 * time.Second,
		CircuitBreaker: &CircuitBreakerConfig{
			Enabled:          true,
			FailureThreshold: 3,
			Timeout:          500 * time.Millisecond,
		},
	}

	monitor, err := NewMonitor(mockClient, backends, config)
	require.NoError(t, err)
	require.NotNil(t, monitor)

	// Circuit breaker is enabled (config passed to status tracker)

	ctx := context.Background()

	// Set up all mock expectations BEFORE starting monitor to avoid race conditions
	// First health check (initialization) - succeed
	mockClient.EXPECT().
		ListCapabilities(gomock.Any(), gomock.Any()).
		Return(&vmcp.CapabilityList{}, nil).
		Times(1)

	// Simulate failures to open circuit
	mockClient.EXPECT().
		ListCapabilities(gomock.Any(), gomock.Any()).
		Return(nil, errors.New("connection failed")).
		Times(3)

	err = monitor.Start(ctx)
	require.NoError(t, err)

	// Wait for initial check
	monitor.WaitForInitialHealthChecks()

	// Wait for failures to accumulate and circuit to open
	require.Eventually(t, func() bool {
		return monitor.statusTracker.IsCircuitOpen("backend-1")
	}, 1*time.Second, 50*time.Millisecond, "circuit should open after failures")

	// No more health checks should be attempted while circuit is open
	// (mockClient won't expect any more ListCapabilities calls)

	// Wait some time - no additional calls should be made
	time.Sleep(300 * time.Millisecond)

	// Clean up
	err = monitor.Stop()
	require.NoError(t, err)
}

func TestMonitor_CircuitBreakerRecovery(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)

	mockClient := mocks.NewMockBackendClient(ctrl)
	backends := []vmcp.Backend{
		{
			ID:            "backend-1",
			Name:          "Backend 1",
			BaseURL:       "http://backend1:8080",
			TransportType: "http",
		},
	}

	config := MonitorConfig{
		CheckInterval:      100 * time.Millisecond,
		UnhealthyThreshold: 3,
		Timeout:            5 * time.Second,
		DegradedThreshold:  2 * time.Second,
		CircuitBreaker: &CircuitBreakerConfig{
			Enabled:          true,
			FailureThreshold: 2,
			Timeout:          300 * time.Millisecond,
		},
	}

	monitor, err := NewMonitor(mockClient, backends, config)
	require.NoError(t, err)

	ctx := context.Background()

	// Set up all expected calls upfront to avoid timing issues
	// Initial check - succeed
	mockClient.EXPECT().
		ListCapabilities(gomock.Any(), gomock.Any()).
		Return(&vmcp.CapabilityList{}, nil).
		Times(1)

	// Next 2 checks fail - open circuit
	mockClient.EXPECT().
		ListCapabilities(gomock.Any(), gomock.Any()).
		Return(nil, errors.New("connection failed")).
		Times(2)

	// After circuit opens and timeout expires, recovery attempts succeed
	mockClient.EXPECT().
		ListCapabilities(gomock.Any(), gomock.Any()).
		Return(&vmcp.CapabilityList{}, nil).
		AnyTimes()

	err = monitor.Start(ctx)
	require.NoError(t, err)

	monitor.WaitForInitialHealthChecks()

	// Wait for failures to accumulate and circuit to open
	require.Eventually(t, func() bool {
		return monitor.statusTracker.IsCircuitOpen("backend-1")
	}, 1*time.Second, 50*time.Millisecond, "circuit should open after failures")

	// Circuit should eventually close after successful recovery (with circuit breaker timeout)
	require.Eventually(t, func() bool {
		cbState, exists := monitor.statusTracker.GetCircuitBreakerState("backend-1")
		return exists && cbState == CircuitClosed
	}, 2*time.Second, 50*time.Millisecond, "circuit should close after successful recovery")

	// Clean up
	err = monitor.Stop()
	require.NoError(t, err)
}

func TestMonitor_CircuitBreakerStatusReporting(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)

	mockClient := mocks.NewMockBackendClient(ctrl)
	backends := []vmcp.Backend{
		{
			ID:            "backend-1",
			Name:          "Backend 1",
			BaseURL:       "http://backend1:8080",
			TransportType: "http",
		},
	}

	config := MonitorConfig{
		CheckInterval:      100 * time.Millisecond,
		UnhealthyThreshold: 2,
		Timeout:            5 * time.Second,
		DegradedThreshold:  2 * time.Second,
		CircuitBreaker: &CircuitBreakerConfig{
			Enabled:          true,
			FailureThreshold: 2,
			Timeout:          500 * time.Millisecond,
		},
	}

	monitor, err := NewMonitor(mockClient, backends, config)
	require.NoError(t, err)

	ctx := context.Background()

	// Set up all mock expectations BEFORE starting monitor to avoid race conditions
	// Initial check - succeed
	mockClient.EXPECT().
		ListCapabilities(gomock.Any(), gomock.Any()).
		Return(&vmcp.CapabilityList{}, nil).
		Times(1)

	// Subsequent checks fail - open circuit
	mockClient.EXPECT().
		ListCapabilities(gomock.Any(), gomock.Any()).
		Return(nil, errors.New("connection failed")).
		Times(2)

	err = monitor.Start(ctx)
	require.NoError(t, err)

	monitor.WaitForInitialHealthChecks()

	// Wait for failures and circuit to open
	require.Eventually(t, func() bool {
		return monitor.statusTracker.IsCircuitOpen("backend-1")
	}, 1*time.Second, 50*time.Millisecond, "circuit should open after failures")

	// Build status and verify circuit breaker state is included
	status := monitor.BuildStatus()
	require.NotNil(t, status)
	require.Len(t, status.DiscoveredBackends, 1)

	backend := status.DiscoveredBackends[0]
	assert.Contains(t, backend.Message, "Circuit breaker OPEN", "status message should mention circuit breaker")

	// Clean up
	err = monitor.Stop()
	require.NoError(t, err)
}

// TestConvertToDiscoveredBackends_MCPRevision verifies the negotiated revision is
// surfaced in DiscoveredBackend: Modern, Legacy, and empty-when-unprobed, across
// both the in-list and fallback (not-in-list) construction branches.
func TestConvertToDiscoveredBackends_MCPRevision(t *testing.T) {
	t.Parallel()

	m := &Monitor{backends: []vmcp.Backend{{ID: "modern", Name: "modern-b", BaseURL: "u"}}}
	states := map[string]*State{
		"modern":   {Status: vmcp.BackendHealthy, MCPRevision: "2026-07-28"},
		"legacy":   {Status: vmcp.BackendHealthy, MCPRevision: "2025-11-25"}, // not in backends -> fallback branch
		"unprobed": {Status: vmcp.BackendHealthy},
	}

	byName := make(map[string]string)
	for _, b := range m.convertToDiscoveredBackends(states) {
		byName[b.Name] = b.MCPRevision
	}

	assert.Equal(t, "2026-07-28", byName["modern-b"], "in-list backend surfaces Modern")
	assert.Equal(t, "2025-11-25", byName["legacy"], "fallback backend surfaces Legacy")
	assert.Equal(t, "", byName["unprobed"], "unprobed backend has empty revision")
}

// revClientStub wraps a MockBackendClient (for the health-check ListCapabilities
// calls) and adds the optional CachedRevision accessor the monitor reads.
type revClientStub struct {
	*mocks.MockBackendClient
	rev mcpparser.Revision
}

func (s revClientStub) CachedRevision(string) (mcpparser.Revision, bool) { return s.rev, true }

// TestMonitor_SurfacesMCPRevision verifies the performHealthCheck wiring: the
// NewMonitor revisionReporter type-assertion plus the read-and-RecordRevision
// after a check surface the client's revision in GetState.
func TestMonitor_SurfacesMCPRevision(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)

	mockClient := mocks.NewMockBackendClient(ctrl)
	mockClient.EXPECT().
		ListCapabilities(gomock.Any(), gomock.Any()).
		Return(&vmcp.CapabilityList{}, nil).
		AnyTimes()
	client := revClientStub{MockBackendClient: mockClient, rev: mcpparser.RevisionModern}

	backends := []vmcp.Backend{{ID: "backend-1", Name: "Backend 1", BaseURL: "http://localhost:8080", TransportType: "sse"}}
	monitor, err := NewMonitor(client, backends, MonitorConfig{
		CheckInterval:      100 * time.Millisecond,
		UnhealthyThreshold: 3,
		Timeout:            50 * time.Millisecond,
	})
	require.NoError(t, err)

	require.NoError(t, monitor.Start(context.Background()))
	t.Cleanup(func() { _ = monitor.Stop() })

	require.Eventually(t, func() bool {
		state, err := monitor.GetBackendState("backend-1")
		return err == nil && state != nil && state.MCPRevision == "2026-07-28"
	}, 500*time.Millisecond, 10*time.Millisecond, "the client's negotiated revision must surface in health state")
}
