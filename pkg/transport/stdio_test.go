// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.org/x/exp/jsonrpc2"

	rt "github.com/stacklok/toolhive/pkg/container/runtime"
	"github.com/stacklok/toolhive/pkg/container/runtime/mocks"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

// MockHTTPProxy is a mock implementation of types.Proxy
type MockHTTPProxy struct {
	mock.Mock
}

func (m *MockHTTPProxy) Start(ctx context.Context) error {
	args := m.Called(ctx)
	return args.Error(0)
}

func (m *MockHTTPProxy) Stop(ctx context.Context) error {
	args := m.Called(ctx)
	return args.Error(0)
}

func (m *MockHTTPProxy) GetMessageChannel() chan jsonrpc2.Message {
	args := m.Called()
	return args.Get(0).(chan jsonrpc2.Message)
}

func (m *MockHTTPProxy) ForwardResponseToClients(ctx context.Context, msg jsonrpc2.Message) error {
	args := m.Called(ctx, msg)
	return args.Error(0)
}

func (m *MockHTTPProxy) SendMessageToDestination(msg jsonrpc2.Message) error {
	args := m.Called(msg)
	return args.Error(0)
}

func (m *MockHTTPProxy) IsRunning() (bool, error) {
	args := m.Called()
	return args.Bool(0), args.Error(1)
}

func TestSanitizeJSONString(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		input    []byte
		expected string
	}{
		{
			name:     "valid JSON",
			input:    []byte(`{"jsonrpc": "2.0", "method": "test", "params": {}}`),
			expected: `{"jsonrpc": "2.0", "method": "test", "params": {}}`,
		},
		{
			name: "JSON with replacement character",
			input: []byte(
				`[` +
					`{` +
					string([]byte{0xEF, 0xBF, 0xBD}) + // U+FFFD
					`"jsonrpc": "2.0", "method": "test", "params": {"data": "test"}` +
					string([]byte{0xEF, 0xBF, 0xBD}) + // U+FFFD
					`}` +
					`]`),
			expected: `{"jsonrpc": "2.0", "method": "test", "params": {"data": "test"}}`,
		},
		{
			name:     "JSON with control characters",
			input:    []byte("\x01{\"jsonrpc\": \"2.0\", \"method\": \"test\", \"params\": {\"data\": \"test\"}\x01}"),
			expected: `{"jsonrpc": "2.0", "method": "test", "params": {"data": "test"}}`,
		},
		{
			name:     "empty array",
			input:    []byte(`[]`),
			expected: ``,
		},
		{
			name:     "invalid JSON",
			input:    []byte(`not a json`),
			expected: ``,
		},
		{
			name:     "JSON with extra content",
			input:    []byte(`extra{"jsonrpc": "2.0"}extra`),
			expected: `{"jsonrpc": "2.0"}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fmt.Println(string(tt.input))
			result := sanitizeJSONString(string(tt.input))
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestParseAndForwardJSONRPC(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		input         []byte
		shouldForward bool
	}{
		{
			name:          "valid JSON-RPC",
			input:         []byte(`{"jsonrpc": "2.0", "method": "test", "params": {}}`),
			shouldForward: true,
		},
		{
			name:          "empty array",
			input:         []byte(`[]`),
			shouldForward: false,
		},
		{
			name:          "empty string",
			input:         []byte(``),
			shouldForward: false,
		},
		{
			name: "JSON with replacement character",
			input: []byte(
				`{` +
					`"jsonrpc": "2.0", "method": "test", "params": {"data": "test"}` +
					string([]byte{0xEF, 0xBF, 0xBD}) + // U+FFFD
					`}`),
			shouldForward: true,
		},
		{
			name:          "JSON with control characters",
			input:         []byte("\x01{\"jsonrpc\": \"2.0\", \"method\": \"test\", \"params\": {\"data\": \"test\"}\x01}"),
			shouldForward: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			// Create mock HTTP proxy
			mockProxy := new(MockHTTPProxy)

			// Create transport with mock proxy
			transport := &StdioTransport{
				httpProxy: mockProxy,
			}

			// Set up expectations if the message should be forwarded
			if tt.shouldForward {
				mockProxy.On("ForwardResponseToClients", mock.Anything, mock.Anything).Return(nil)
			}

			// Call the function
			transport.parseAndForwardJSONRPC(context.Background(), string(tt.input))

			// Verify expectations
			mockProxy.AssertExpectations(t)
		})
	}
}

func TestIsSpace(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		input    rune
		expected bool
	}{
		{
			name:     "space character",
			input:    ' ',
			expected: true,
		},
		{
			name:     "newline character",
			input:    '\n',
			expected: true,
		},
		{
			name:     "tab character",
			input:    '\t',
			expected: true,
		},
		{
			name:     "carriage return",
			input:    '\r',
			expected: true,
		},
		{
			name:     "regular character",
			input:    'a',
			expected: false,
		},
		{
			name:     "number",
			input:    '1',
			expected: false,
		},
		{
			name:     "special character",
			input:    '@',
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result := isSpace(tt.input)
			assert.Equal(t, tt.expected, result)
		})
	}
}

// mockReadCloser is a mock implementation of io.ReadCloser for testing
type mockReadCloser struct {
	mu        sync.Mutex
	data      []byte
	readIndex int
	closed    bool
	eofAfter  int // return EOF after this many reads
	readCount int
}

//nolint:unparam // test helper designed to be flexible
func newMockReadCloser(data string) *mockReadCloser {
	return &mockReadCloser{
		data:     []byte(data),
		eofAfter: -1, // Never EOF by default
	}
}

func newMockReadCloserWithEOF(data string) *mockReadCloser {
	return &mockReadCloser{
		data:     []byte(data),
		eofAfter: 1, // Always EOF after first read for these tests
	}
}

func (m *mockReadCloser) Read(p []byte) (n int, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.readCount++
	if m.eofAfter >= 0 && m.readCount > m.eofAfter {
		return 0, io.EOF
	}

	if m.closed {
		return 0, errors.New("read from closed reader")
	}

	if m.readIndex >= len(m.data) {
		// If eofAfter is set, return EOF
		if m.eofAfter >= 0 {
			return 0, io.EOF
		}
		// Otherwise, block until closed
		m.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
		m.mu.Lock()
		return 0, nil
	}

	n = copy(p, m.data[m.readIndex:])
	m.readIndex += n
	return n, nil
}

func (m *mockReadCloser) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	return nil
}

// mockWriteCloser is a mock implementation of io.WriteCloser for testing
type mockWriteCloser struct {
	mu     sync.Mutex
	buffer bytes.Buffer
	closed bool
}

func newMockWriteCloser() *mockWriteCloser {
	return &mockWriteCloser{}
}

func (m *mockWriteCloser) Write(p []byte) (n int, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, errors.New("write to closed writer")
	}
	return m.buffer.Write(p)
}

func (m *mockWriteCloser) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	return nil
}

// testRetryConfig returns a fast retry configuration for testing
func testRetryConfig() *retryConfig {
	return &retryConfig{
		maxRetries:   3,
		initialDelay: 10 * time.Millisecond,
		maxDelay:     50 * time.Millisecond,
	}
}

func TestProcessStdout_EOFWithSuccessfulReattachment(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Create mock deployer
	mockDeployer := mocks.NewMockRuntime(ctrl)

	// Create mock stdout that will return EOF after first read
	mockStdout := newMockReadCloserWithEOF(`{"jsonrpc": "2.0", "method": "test", "params": {}}`)

	// Create new stdio streams for re-attachment
	newStdin := newMockWriteCloser()
	newStdout := newMockReadCloser(`{"jsonrpc": "2.0", "method": "test2", "params": {}}`)

	// Set up expectations
	mockDeployer.EXPECT().
		IsWorkloadRunning(gomock.Any(), "test-container").
		Return(true, nil).
		Times(1)

	mockDeployer.EXPECT().
		AttachToWorkload(gomock.Any(), "test-container").
		Return(newStdin, newStdout, nil).
		Times(1)

	// Create mock HTTP proxy
	mockProxy := new(MockHTTPProxy)
	mockProxy.On("ForwardResponseToClients", mock.Anything, mock.Anything).Return(nil).Maybe()

	// Create transport with fast retry config for testing
	transport := &StdioTransport{
		containerName: "test-container",
		deployer:      mockDeployer,
		httpProxy:     mockProxy,
		stdin:         newMockWriteCloser(),
		shutdownCh:    make(chan struct{}),
		retryConfig:   testRetryConfig(),
	}

	// Run processStdout in a goroutine
	done := make(chan struct{})
	go func() {
		transport.processStdout(ctx, mockStdout)
		close(done)
	}()

	// Wait for completion or timeout
	select {
	case <-done:
		// Success - processStdout returned
	case <-time.After(1 * time.Second):
		t.Fatal("Test timed out waiting for processStdout to complete")
	}

	// Verify that stdin and stdout were updated
	transport.mutex.Lock()
	assert.Equal(t, newStdin, transport.stdin)
	assert.Equal(t, newStdout, transport.stdout)
	transport.mutex.Unlock()
}

func TestProcessStdout_EOFWithDockerUnavailable(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Create mock deployer
	mockDeployer := mocks.NewMockRuntime(ctrl)

	// Create mock stdout that will return EOF
	mockStdout := newMockReadCloserWithEOF(`{"jsonrpc": "2.0", "method": "test", "params": {}}`)

	// Simulate Docker being unavailable on first check, then available
	var callCount int
	var callCountMutex sync.Mutex
	mockDeployer.EXPECT().
		IsWorkloadRunning(gomock.Any(), "test-container").
		DoAndReturn(func(_ context.Context, _ string) (bool, error) {
			callCountMutex.Lock()
			defer callCountMutex.Unlock()
			callCount++
			if callCount == 1 {
				// First call: Docker socket unavailable
				return false, errors.New("EOF")
			}
			// Second call: Docker is back, container is running
			return true, nil
		}).
		MinTimes(2)

	// Create new stdio streams for re-attachment
	newStdin := newMockWriteCloser()
	newStdout := newMockReadCloser(`{"jsonrpc": "2.0", "method": "test2", "params": {}}`)

	mockDeployer.EXPECT().
		AttachToWorkload(gomock.Any(), "test-container").
		Return(newStdin, newStdout, nil).
		Times(1)

	// Create mock HTTP proxy
	mockProxy := new(MockHTTPProxy)
	mockProxy.On("ForwardResponseToClients", mock.Anything, mock.Anything).Return(nil).Maybe()

	// Create transport with fast retry config for testing
	transport := &StdioTransport{
		containerName: "test-container",
		deployer:      mockDeployer,
		httpProxy:     mockProxy,
		stdin:         newMockWriteCloser(),
		shutdownCh:    make(chan struct{}),
		retryConfig:   testRetryConfig(),
	}

	// Run processStdout in a goroutine
	done := make(chan struct{})
	go func() {
		transport.processStdout(ctx, mockStdout)
		close(done)
	}()

	// Wait for completion or timeout
	select {
	case <-done:
		// Success - processStdout returned
	case <-time.After(1 * time.Second):
		t.Fatal("Test timed out waiting for processStdout to handle Docker restart")
	}

	// Verify that stdin and stdout were updated after re-attachment
	transport.mutex.Lock()
	assert.Equal(t, newStdin, transport.stdin)
	assert.Equal(t, newStdout, transport.stdout)
	transport.mutex.Unlock()
}

func TestProcessStdout_EOFWithContainerNotRunning(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	// Create mock deployer
	mockDeployer := mocks.NewMockRuntime(ctrl)

	// Create mock stdout that will return EOF
	mockStdout := newMockReadCloserWithEOF(`{"jsonrpc": "2.0", "method": "test", "params": {}}`)

	// Set up expectations - container is not running
	mockDeployer.EXPECT().
		IsWorkloadRunning(gomock.Any(), "test-container").
		Return(false, nil).
		Times(1)

	// Create mock HTTP proxy
	mockProxy := new(MockHTTPProxy)
	mockProxy.On("ForwardResponseToClients", mock.Anything, mock.Anything).Return(nil).Maybe()

	// Create transport with fast retry config for testing
	transport := &StdioTransport{
		containerName: "test-container",
		deployer:      mockDeployer,
		httpProxy:     mockProxy,
		stdin:         newMockWriteCloser(),
		shutdownCh:    make(chan struct{}),
		retryConfig:   testRetryConfig(),
	}

	// Run processStdout in a goroutine
	done := make(chan struct{})
	go func() {
		transport.processStdout(ctx, mockStdout)
		close(done)
	}()

	// Wait for completion or timeout
	select {
	case <-done:
		// Success - processStdout returned
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Test timed out")
	}
}

func TestProcessStdout_EOFWithFailedReattachment(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	// Use shorter timeout now that we have fast retries
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	// Create mock deployer
	mockDeployer := mocks.NewMockRuntime(ctrl)

	// Create mock stdout that will return EOF
	mockStdout := newMockReadCloserWithEOF(`{"jsonrpc": "2.0", "method": "test", "params": {}}`)

	var retryCount int
	var retryCountMutex sync.Mutex
	// Set up expectations - container is running but re-attachment fails
	mockDeployer.EXPECT().
		IsWorkloadRunning(gomock.Any(), "test-container").
		DoAndReturn(func(_ context.Context, _ string) (bool, error) {
			retryCountMutex.Lock()
			defer retryCountMutex.Unlock()
			retryCount++
			return true, nil
		}).
		AnyTimes()

	mockDeployer.EXPECT().
		AttachToWorkload(gomock.Any(), "test-container").
		Return(nil, nil, errors.New("failed to attach")).
		AnyTimes()

	// Create mock HTTP proxy
	mockProxy := new(MockHTTPProxy)
	mockProxy.On("ForwardResponseToClients", mock.Anything, mock.Anything).Return(nil).Maybe()

	// Create transport with fast retry config for testing
	transport := &StdioTransport{
		containerName: "test-container",
		deployer:      mockDeployer,
		httpProxy:     mockProxy,
		stdin:         newMockWriteCloser(),
		shutdownCh:    make(chan struct{}),
		retryConfig:   testRetryConfig(),
	}

	// Store original stdin/stdout
	originalStdin := transport.stdin

	// Run processStdout in a goroutine
	done := make(chan struct{})
	go func() {
		transport.processStdout(ctx, mockStdout)
		close(done)
	}()

	// Wait for completion
	select {
	case <-done:
		// Success - processStdout returned
	case <-time.After(1 * time.Second):
		t.Fatal("Test timed out waiting for context timeout")
	}

	// Verify that we attempted at least one retry
	assert.GreaterOrEqual(t, retryCount, 1, "Expected at least 1 retry attempt")

	// Verify that stdin/stdout were NOT updated since re-attachment failed
	transport.mutex.Lock()
	assert.Equal(t, originalStdin, transport.stdin)
	transport.mutex.Unlock()
}

func TestProcessStdout_EOFWithReattachmentRetryLogic(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Create mock deployer
	mockDeployer := mocks.NewMockRuntime(ctrl)

	// Create mock stdout that will return EOF
	mockStdout := newMockReadCloserWithEOF(`{"jsonrpc": "2.0", "method": "test", "params": {}}`)

	// Track retry attempts
	var attemptCount int
	var attemptCountMutex sync.Mutex

	// Set up expectations - fail first 2 attempts, succeed on 3rd
	mockDeployer.EXPECT().
		IsWorkloadRunning(gomock.Any(), "test-container").
		DoAndReturn(func(_ context.Context, _ string) (bool, error) {
			attemptCountMutex.Lock()
			defer attemptCountMutex.Unlock()
			attemptCount++
			if attemptCount <= 2 {
				// First 2 attempts: connection refused (Docker restarting)
				return false, errors.New("connection refused")
			}
			// Third attempt: success
			return true, nil
		}).
		MinTimes(3)

	// Create new stdio streams for successful re-attachment
	newStdin := newMockWriteCloser()
	newStdout := newMockReadCloser(`{"jsonrpc": "2.0", "method": "test2", "params": {}}`)

	mockDeployer.EXPECT().
		AttachToWorkload(gomock.Any(), "test-container").
		Return(newStdin, newStdout, nil).
		Times(1)

	// Create mock HTTP proxy
	mockProxy := new(MockHTTPProxy)
	mockProxy.On("ForwardResponseToClients", mock.Anything, mock.Anything).Return(nil).Maybe()

	// Create transport with fast retry config for testing
	transport := &StdioTransport{
		containerName: "test-container",
		deployer:      mockDeployer,
		httpProxy:     mockProxy,
		stdin:         newMockWriteCloser(),
		shutdownCh:    make(chan struct{}),
		retryConfig:   testRetryConfig(),
	}

	// Run processStdout in a goroutine
	done := make(chan struct{})
	go func() {
		transport.processStdout(ctx, mockStdout)
		close(done)
	}()

	// Wait for completion
	select {
	case <-done:
		// Success - processStdout returned after retries
	case <-time.After(1 * time.Second):
		t.Fatal("Test timed out waiting for retry logic to complete")
	}

	// Verify that we had multiple retry attempts
	require.GreaterOrEqual(t, attemptCount, 3, "Expected at least 3 retry attempts")

	// Verify that stdin and stdout were eventually updated
	transport.mutex.Lock()
	assert.Equal(t, newStdin, transport.stdin)
	assert.Equal(t, newStdout, transport.stdout)
	transport.mutex.Unlock()
}

func TestProcessStdout_EOFCheckErrorTypes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		checkError     error
		shouldRetry    bool
		contextTimeout time.Duration
	}{
		{
			name:           "Docker socket EOF error triggers retry",
			checkError:     errors.New("EOF"),
			shouldRetry:    true,
			contextTimeout: 500 * time.Millisecond,
		},
		{
			name:           "Connection refused triggers retry",
			checkError:     errors.New("connection refused"),
			shouldRetry:    true,
			contextTimeout: 500 * time.Millisecond,
		},
		{
			name:           "Other errors still retry",
			checkError:     errors.New("some other error"),
			shouldRetry:    true,
			contextTimeout: 500 * time.Millisecond,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			ctx, cancel := context.WithTimeout(context.Background(), tt.contextTimeout)
			defer cancel()

			// Create mock deployer
			mockDeployer := mocks.NewMockRuntime(ctrl)

			// Create mock stdout that will return EOF
			mockStdout := newMockReadCloserWithEOF(`{"jsonrpc": "2.0", "method": "test"}`)

			// Track how many times IsWorkloadRunning is called
			var callCount int
			var callCountMutex sync.Mutex

			// Set up expectations - allow unlimited calls since we're testing retry behavior
			mockDeployer.EXPECT().
				IsWorkloadRunning(gomock.Any(), "test-container").
				DoAndReturn(func(_ context.Context, _ string) (bool, error) {
					callCountMutex.Lock()
					defer callCountMutex.Unlock()
					callCount++
					return false, tt.checkError
				}).
				AnyTimes()

			// Create mock HTTP proxy
			mockProxy := new(MockHTTPProxy)
			mockProxy.On("ForwardResponseToClients", mock.Anything, mock.Anything).Return(nil).Maybe()

			// Create transport with fast retry config for testing
			transport := &StdioTransport{
				containerName: "test-container",
				deployer:      mockDeployer,
				httpProxy:     mockProxy,
				stdin:         newMockWriteCloser(),
				shutdownCh:    make(chan struct{}),
				retryConfig:   testRetryConfig(),
			}

			// Run processStdout in a goroutine
			done := make(chan struct{})
			go func() {
				transport.processStdout(ctx, mockStdout)
				close(done)
			}()

			// Wait for completion
			select {
			case <-done:
				// Success
			case <-time.After(tt.contextTimeout + 500*time.Millisecond):
				t.Fatal("Test timed out")
			}

			// Verify we got at least one retry attempt
			assert.GreaterOrEqual(t, callCount, 1, "Expected at least 1 retry attempt")
		})
	}
}

func TestConcurrentReattachment(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Create mock deployer
	mockDeployer := mocks.NewMockRuntime(ctrl)

	// Create new stdio streams for re-attachment
	newStdin := newMockWriteCloser()
	newStdout := newMockReadCloser(`{"jsonrpc": "2.0", "method": "test2", "params": {}}`)

	// Track how many times IsWorkloadRunning is called
	var workloadCheckCount int
	workloadCheckMutex := sync.Mutex{}

	// Set up expectations - container is running
	mockDeployer.EXPECT().
		IsWorkloadRunning(gomock.Any(), "test-container").
		DoAndReturn(func(_ context.Context, _ string) (bool, error) {
			workloadCheckMutex.Lock()
			workloadCheckCount++
			workloadCheckMutex.Unlock()
			return true, nil
		}).
		AnyTimes()

	// Track how many times AttachToWorkload is called
	var attachCount int
	attachMutex := sync.Mutex{}

	mockDeployer.EXPECT().
		AttachToWorkload(gomock.Any(), "test-container").
		DoAndReturn(func(_ context.Context, _ string) (io.WriteCloser, io.ReadCloser, error) {
			attachMutex.Lock()
			attachCount++
			count := attachCount
			attachMutex.Unlock()

			// Only succeed on the first call, fail subsequent concurrent calls
			if count == 1 {
				return newStdin, newStdout, nil
			}
			return nil, nil, errors.New("concurrent attachment in progress")
		}).
		AnyTimes()

	// Create mock HTTP proxy
	mockProxy := new(MockHTTPProxy)
	mockProxy.On("ForwardResponseToClients", mock.Anything, mock.Anything).Return(nil).Maybe()

	// Create transport with fast retry config for testing
	transport := &StdioTransport{
		containerName: "test-container",
		deployer:      mockDeployer,
		httpProxy:     mockProxy,
		stdin:         newMockWriteCloser(),
		shutdownCh:    make(chan struct{}),
		retryConfig:   testRetryConfig(),
	}

	// Run processStdout in multiple goroutines to simulate concurrent re-attachment attempts
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			// Each goroutine creates its own mock stdout that returns EOF
			localStdout := newMockReadCloserWithEOF(fmt.Sprintf(`{"jsonrpc": "2.0", "method": "test%d", "params": {}}`, index))
			transport.processStdout(ctx, localStdout)
		}(i)
	}

	// Wait for all goroutines to complete
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	// Wait for completion or timeout
	select {
	case <-done:
		// Success - all processStdout goroutines returned
	case <-time.After(2 * time.Second):
		t.Fatal("Test timed out waiting for concurrent re-attachment attempts")
	}

	// Verify that stdin and stdout were updated
	transport.mutex.Lock()
	finalStdin := transport.stdin
	finalStdout := transport.stdout
	transport.mutex.Unlock()

	// Check that the transport was updated (at least one re-attachment succeeded)
	assert.NotNil(t, finalStdin)
	assert.NotNil(t, finalStdout)

	// Verify that multiple checks were made but only one successful attachment
	workloadCheckMutex.Lock()
	assert.GreaterOrEqual(t, workloadCheckCount, 1, "Expected at least 1 workload check")
	workloadCheckMutex.Unlock()

	attachMutex.Lock()
	// We expect at least one successful attachment
	assert.GreaterOrEqual(t, attachCount, 1, "Expected at least 1 attachment attempt")
	attachMutex.Unlock()
}

func TestStdinRaceCondition(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Create mock deployer
	mockDeployer := mocks.NewMockRuntime(ctrl)

	// Create initial stdin/stdout
	initialStdin := newMockWriteCloser()
	mockStdout := newMockReadCloserWithEOF(`{"jsonrpc": "2.0", "method": "test", "params": {}}`)

	// Create new stdio streams for re-attachment
	newStdin := newMockWriteCloser()
	newStdout := newMockReadCloser(`{"jsonrpc": "2.0", "method": "test2", "params": {}}`)

	// Set up expectations
	mockDeployer.EXPECT().
		IsWorkloadRunning(gomock.Any(), "test-container").
		Return(true, nil).
		AnyTimes()

	var attachCalled bool
	var attachMutex sync.Mutex
	mockDeployer.EXPECT().
		AttachToWorkload(gomock.Any(), "test-container").
		DoAndReturn(func(_ context.Context, _ string) (io.WriteCloser, io.ReadCloser, error) {
			attachMutex.Lock()
			defer attachMutex.Unlock()
			if attachCalled {
				return nil, nil, errors.New("already attached")
			}
			attachCalled = true
			// Add a small delay to increase chance of race condition
			time.Sleep(10 * time.Millisecond)
			return newStdin, newStdout, nil
		}).
		AnyTimes()

	// Create mock HTTP proxy with message channel
	mockProxy := new(MockHTTPProxy)
	mockProxy.On("ForwardResponseToClients", mock.Anything, mock.Anything).Return(nil).Maybe()

	messageCh := make(chan jsonrpc2.Message, 10)
	mockProxy.On("GetMessageChannel").Return(messageCh)

	// Create transport with fast retry config for testing
	transport := &StdioTransport{
		containerName: "test-container",
		deployer:      mockDeployer,
		httpProxy:     mockProxy,
		stdin:         initialStdin,
		shutdownCh:    make(chan struct{}),
		retryConfig:   testRetryConfig(),
	}

	// Start processMessages which will handle incoming messages
	go transport.processMessages(ctx, initialStdin, mockStdout)

	// Start processStdout which will trigger re-attachment
	go transport.processStdout(ctx, mockStdout)

	// Send messages concurrently while re-attachment is happening
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			// Create a test message
			msg, err := jsonrpc2.NewCall(jsonrpc2.StringID(fmt.Sprintf("msg-%d", index)), "test.method", nil)
			if err != nil {
				return
			}
			select {
			case messageCh <- msg:
				// Message sent successfully
			case <-ctx.Done():
				// Context cancelled
			case <-time.After(100 * time.Millisecond):
				// Timeout
			}
		}(i)
	}

	// Wait for all messages to be sent
	wg.Wait()

	// Give some time for re-attachment to complete
	time.Sleep(200 * time.Millisecond)

	// Verify that stdin was updated safely
	transport.mutex.Lock()
	finalStdin := transport.stdin
	transport.mutex.Unlock()

	// The stdin should have been updated to the new one after re-attachment
	// We can't directly compare pointers, but we can verify it's not nil
	assert.NotNil(t, finalStdin, "stdin should not be nil after re-attachment")

	// Clean up
	cancel()
}

// TestStdioTransport_ShouldRestart tests the ShouldRestart logic
func TestStdioTransport_ShouldRestart(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		exitError      error
		expectedResult bool
	}{
		{
			name:           "container exited - should restart",
			exitError:      fmt.Errorf("container exited unexpectedly"),
			expectedResult: true,
		},
		{
			name:           "container removed - should not restart",
			exitError:      rt.NewContainerError(rt.ErrContainerRemoved, "test", "Container removed"),
			expectedResult: false,
		},
		{
			name:           "no error - should not restart",
			exitError:      nil,
			expectedResult: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			transport := &StdioTransport{
				containerName:    "test-container",
				containerExitErr: tt.exitError,
			}

			result := transport.ShouldRestart()
			assert.Equal(t, tt.expectedResult, result)
		})
	}
}

// TestNewStdioTransport_PreservesAuthInfoHandler verifies that SetAuthInfoHandler
// stores the handler on the struct (no networking required).
func TestNewStdioTransport_PreservesAuthInfoHandler(t *testing.T) {
	t.Parallel()

	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	tr := NewStdioTransport("localhost", 8080, nil, false, false, nil)
	tr.SetAuthInfoHandler(handler)

	// authInfoHandler is unexported but accessible within the same package.
	require.NotNil(t, tr.authInfoHandler)
}

// TestNewStdioTransport_PreservesPrefixHandlers verifies that SetPrefixHandlers
// stores the map on the struct (no networking required).
func TestNewStdioTransport_PreservesPrefixHandlers(t *testing.T) {
	t.Parallel()

	handlers := map[string]http.Handler{
		"/oauth/token": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	}

	tr := NewStdioTransport("localhost", 8080, nil, false, false, nil)
	tr.SetPrefixHandlers(handlers)

	require.Len(t, tr.prefixHandlers, 1)
	require.Contains(t, tr.prefixHandlers, "/oauth/token")
}

func TestFactory_Create_PreservesAuthFields(t *testing.T) {
	t.Parallel()

	sentinel := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	prefixHandlers := map[string]http.Handler{
		"/oauth/token": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	}

	tests := []struct {
		name  string
		cfg   types.Config
		check func(t *testing.T, tr types.Transport)
	}{
		{
			name: "stdio/authInfoHandler",
			cfg: types.Config{
				Type:            types.TransportTypeStdio,
				Host:            "localhost",
				ProxyPort:       8080,
				AuthInfoHandler: sentinel,
			},
			check: func(t *testing.T, tr types.Transport) {
				t.Helper()
				stdio, ok := tr.(*StdioTransport)
				require.True(t, ok, "expected *StdioTransport")
				require.NotNil(t, stdio.authInfoHandler)
			},
		},
		{
			name: "stdio/prefixHandlers",
			cfg: types.Config{
				Type:           types.TransportTypeStdio,
				Host:           "localhost",
				ProxyPort:      8080,
				PrefixHandlers: prefixHandlers,
			},
			check: func(t *testing.T, tr types.Transport) {
				t.Helper()
				stdio, ok := tr.(*StdioTransport)
				require.True(t, ok, "expected *StdioTransport")
				require.Len(t, stdio.prefixHandlers, 1)
				require.Contains(t, stdio.prefixHandlers, "/oauth/token")
			},
		},
		{
			name: "sse/authInfoHandler",
			cfg: types.Config{
				Type:            types.TransportTypeSSE,
				Host:            "localhost",
				ProxyPort:       8080,
				AuthInfoHandler: sentinel,
			},
			check: func(t *testing.T, tr types.Transport) {
				t.Helper()
				ht, ok := tr.(*HTTPTransport)
				require.True(t, ok, "expected *HTTPTransport")
				require.NotNil(t, ht.authInfoHandler)
			},
		},
		{
			name: "sse/prefixHandlers",
			cfg: types.Config{
				Type:           types.TransportTypeSSE,
				Host:           "localhost",
				ProxyPort:      8080,
				PrefixHandlers: prefixHandlers,
			},
			check: func(t *testing.T, tr types.Transport) {
				t.Helper()
				ht, ok := tr.(*HTTPTransport)
				require.True(t, ok, "expected *HTTPTransport")
				require.Len(t, ht.prefixHandlers, 1)
				require.Contains(t, ht.prefixHandlers, "/oauth/token")
			},
		},
		{
			name: "streamable-http/authInfoHandler",
			cfg: types.Config{
				Type:            types.TransportTypeStreamableHTTP,
				Host:            "localhost",
				ProxyPort:       8080,
				AuthInfoHandler: sentinel,
			},
			check: func(t *testing.T, tr types.Transport) {
				t.Helper()
				ht, ok := tr.(*HTTPTransport)
				require.True(t, ok, "expected *HTTPTransport")
				require.NotNil(t, ht.authInfoHandler)
			},
		},
		{
			name: "streamable-http/prefixHandlers",
			cfg: types.Config{
				Type:           types.TransportTypeStreamableHTTP,
				Host:           "localhost",
				ProxyPort:      8080,
				PrefixHandlers: prefixHandlers,
			},
			check: func(t *testing.T, tr types.Transport) {
				t.Helper()
				ht, ok := tr.(*HTTPTransport)
				require.True(t, ok, "expected *HTTPTransport")
				require.Len(t, ht.prefixHandlers, 1)
				require.Contains(t, ht.prefixHandlers, "/oauth/token")
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			factory := NewFactory()
			tr, err := factory.Create(tt.cfg)
			require.NoError(t, err)
			tt.check(t, tr)
		})
	}
}

func TestFactory_Create_PreservesReadTimeout(t *testing.T) {
	t.Parallel()

	const readTimeout = 45 * time.Second
	tests := []struct {
		name          string
		transportType types.TransportType
		check         func(t *testing.T, tr types.Transport)
	}{
		{
			name:          "stdio",
			transportType: types.TransportTypeStdio,
			check: func(t *testing.T, tr types.Transport) {
				t.Helper()
				stdio, ok := tr.(*StdioTransport)
				require.True(t, ok, "expected *StdioTransport")
				assert.Equal(t, readTimeout, stdio.readTimeout)
			},
		},
		{
			name:          "direct SSE",
			transportType: types.TransportTypeSSE,
			check: func(t *testing.T, tr types.Transport) {
				t.Helper()
				httpTransport, ok := tr.(*HTTPTransport)
				require.True(t, ok, "expected *HTTPTransport")
				assert.Equal(t, readTimeout, httpTransport.readTimeout)
			},
		},
		{
			name:          "direct streamable HTTP",
			transportType: types.TransportTypeStreamableHTTP,
			check: func(t *testing.T, tr types.Transport) {
				t.Helper()
				httpTransport, ok := tr.(*HTTPTransport)
				require.True(t, ok, "expected *HTTPTransport")
				assert.Equal(t, readTimeout, httpTransport.readTimeout)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			factory := NewFactory()
			tr, err := factory.Create(types.Config{
				Type:        tt.transportType,
				Host:        "localhost",
				ProxyPort:   8080,
				ReadTimeout: readTimeout,
			})
			require.NoError(t, err)
			tt.check(t, tr)
		})
	}
}

func TestFactory_Create_RejectsNegativeReadTimeout(t *testing.T) {
	t.Parallel()

	transport, err := NewFactory().Create(types.Config{
		Type:        types.TransportTypeStdio,
		ReadTimeout: -time.Second,
	})

	require.Error(t, err)
	assert.Nil(t, transport)
	assert.EqualError(t, err, "read timeout must be non-negative, got -1s")
}

func TestAttemptReattachment_ReattachNotSupported(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	mockDeployer := mocks.NewMockRuntime(ctrl)

	gomock.InOrder(
		mockDeployer.EXPECT().
			IsWorkloadRunning(gomock.Any(), "apple-container").
			Return(true, nil).
			Times(1),
		mockDeployer.EXPECT().
			AttachToWorkload(gomock.Any(), "apple-container").
			Return(nil, nil, rt.NewContainerError(
				rt.ErrReattachNotSupported,
				"apple-container",
				"re-attaching stdio is not supported",
			)).
			Times(1),
		mockDeployer.EXPECT().
			IsWorkloadRunning(gomock.Any(), "apple-container").
			Return(true, nil).
			Times(1),
		mockDeployer.EXPECT().
			StopWorkload(gomock.Any(), "apple-container").
			Return(nil).
			Times(1),
	)

	transport := &StdioTransport{
		containerName: "apple-container",
		deployer:      mockDeployer,
		shutdownCh:    make(chan struct{}),
		retryConfig:   testRetryConfig(),
	}

	transport.processStdout(context.Background(), newMockReadCloserWithEOF(""))

	running, err := transport.IsRunning()
	require.NoError(t, err)
	assert.False(t, running, "transport must stop after unrecoverable stdio EOF")
	assert.True(t, transport.ShouldRestart(), "unrecoverable stdio EOF must trigger runner restart")
}

type channelProxyStub struct {
	types.Proxy
	msgCh chan jsonrpc2.Message
}

func (p *channelProxyStub) GetMessageChannel() chan jsonrpc2.Message {
	return p.msgCh
}

func (*channelProxyStub) Stop(_ context.Context) error {
	return nil
}

func TestProcessMessages_ConcurrentEOFRecoveryAndShutdownDoesNotPanic(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	mockDeployer := mocks.NewMockRuntime(ctrl)
	mockDeployer.EXPECT().IsWorkloadRunning(gomock.Any(), "apple-container").Return(true, nil).AnyTimes()
	mockDeployer.EXPECT().AttachToWorkload(gomock.Any(), "apple-container").Return(
		nil, nil, rt.NewContainerError(rt.ErrReattachNotSupported, "apple-container", "no reattach"),
	).AnyTimes()
	mockDeployer.EXPECT().StopWorkload(gomock.Any(), "apple-container").Return(nil).AnyTimes()

	msgCh := make(chan jsonrpc2.Message, 32)
	stdin := newMockWriteCloser()
	stdout := newMockReadCloserWithEOF("")
	transport := &StdioTransport{
		containerName: "apple-container",
		deployer:      mockDeployer,
		httpProxy:     &channelProxyStub{msgCh: msgCh},
		stdin:         stdin,
		stdout:        stdout,
		shutdownCh:    make(chan struct{}),
		retryConfig:   testRetryConfig(),
	}

	req, err := jsonrpc2.NewCall(jsonrpc2.Int64ID(1), "tools/list", nil)
	require.NoError(t, err)

	// Send messages concurrently while processStdout hits EOF and triggers Stop()
	// (which nils t.stdin under t.mutex). processMessages must exit cleanly
	// without panicking on a nil stdin writer.
	done := make(chan struct{})
	go func() {
		defer close(done)
		transport.processMessages(context.Background(), stdin, stdout)
	}()

	for range 20 {
		select {
		case msgCh <- req:
		case <-done:
		}
	}

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for processMessages to exit after unrecoverable EOF")
	}

	assert.True(t, transport.ShouldRestart())
	assert.Error(t, transport.sendMessageToContainer(context.Background(), nil, req))
}

func TestAttemptReattachment_IntentionalShutdownDuringAttachDoesNotRestart(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	mockDeployer := mocks.NewMockRuntime(ctrl)

	attachStarted := make(chan struct{})
	releaseAttach := make(chan struct{})

	// First IsWorkloadRunning call comes from attemptReattachment, second from Stop.
	gomock.InOrder(
		mockDeployer.EXPECT().IsWorkloadRunning(gomock.Any(), "apple-container").Return(true, nil),
		mockDeployer.EXPECT().IsWorkloadRunning(gomock.Any(), "apple-container").Return(false, nil),
	)
	mockDeployer.EXPECT().AttachToWorkload(gomock.Any(), "apple-container").DoAndReturn(
		func(_ context.Context, _ string) (io.WriteCloser, io.ReadCloser, error) {
			close(attachStarted)
			<-releaseAttach
			return nil, nil, rt.NewContainerError(rt.ErrReattachNotSupported, "apple-container", "no reattach")
		},
	)

	transport := &StdioTransport{
		containerName: "apple-container",
		deployer:      mockDeployer,
		shutdownCh:    make(chan struct{}),
		retryConfig:   testRetryConfig(),
	}

	done := make(chan bool, 1)
	go func() {
		done <- transport.attemptReattachment(context.Background(), newMockReadCloserWithEOF(""))
	}()

	select {
	case <-attachStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for AttachToWorkload to start")
	}

	// Trigger intentional shutdown while AttachToWorkload is still in flight.
	require.NoError(t, transport.Stop(context.Background()))
	close(releaseAttach)

	select {
	case reattached := <-done:
		assert.False(t, reattached)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for attemptReattachment to finish")
	}

	assert.False(t, transport.ShouldRestart(), "intentional shutdown must not be converted into a restartable failure")
}
