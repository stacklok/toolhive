// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package launch runs an AI tool as a child process routed through a private
// LLM gateway proxy ("thv llm run"). It serves tools that read their gateway
// settings only from the process environment, so "thv llm setup" has no file
// to patch for them (llmgateway.ModeLaunch).
package launch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"syscall"

	"github.com/stacklok/toolhive/pkg/llm"
	"github.com/stacklok/toolhive/pkg/llm/proxy"
	"github.com/stacklok/toolhive/pkg/llmgateway"
)

// Resolver resolves the launch spec of a launch-mode client.
// *client.ClientManager satisfies it.
type Resolver interface {
	// ResolveLLMLaunch accepts a client ID or binary name and the proxy base
	// URL, and returns the binary, env, and args to start the client with.
	ResolveLLMLaunch(name, proxyBaseURL string) (llmgateway.LaunchSpec, error)
}

// Options configures Run.
type Options struct {
	// Client is the client ID (e.g. "antigravity") or binary name (e.g. "agy").
	Client string
	// Args are passed to the client after the spec's own launch args.
	Args []string
	// Config is the validated LLM gateway configuration.
	Config *llm.Config
	// Login is called once before the child starts, so an interactive OIDC
	// login happens before the tool takes over the terminal. Its token is
	// discarded; the point is to leave a cached credential for Session.
	Login proxy.TokenSource
	// Session serves the proxy's token requests while the child runs. Use a
	// non-interactive source so a refresh never opens a browser mid-session.
	Session proxy.TokenSource
	// Resolver resolves Client to its launch spec.
	Resolver Resolver
	// Stdin, Stdout, and Stderr are inherited by the child.
	Stdin          io.Reader
	Stdout, Stderr io.Writer
}

// ExitError reports that the child exited unsuccessfully. Code is its exit
// status, or 128+N when it was killed by signal N, so the caller can exit with
// the same status.
type ExitError struct {
	Binary string
	Code   int
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("%s exited with status %d", e.Binary, e.Code)
}

// Run starts a localhost proxy on an ephemeral port, then runs the client as a
// child process with the gateway settings in its environment and arguments,
// and stops the proxy when the child exits. It returns *ExitError when the
// child exits non-zero.
//
// The proxy outlives cancellation of ctx: ctx only bounds the pre-start login.
// thv cancels its root context on SIGINT, but Ctrl+C in a terminal also
// reaches the child (same foreground process group), and an interactive tool
// typically handles it without exiting — so the proxy must keep serving.
// While the child runs, SIGINT is absorbed and SIGTERM is forwarded to the
// child; Run returns once the child exits. A SIGINT sent to thv alone (not via
// the terminal) is therefore not delivered to the child.
func Run(ctx context.Context, opts Options) error {
	if opts.Config == nil || opts.Login == nil || opts.Session == nil || opts.Resolver == nil {
		return errors.New("launch: Config, Login, Session, and Resolver are required")
	}

	p, err := proxy.New(opts.Config, opts.Session,
		proxy.WithListenPort(0), proxy.WithTLSSkipVerify(opts.Config.TLSSkipVerify))
	if err != nil {
		return err
	}
	proxyCtx, stopProxy := context.WithCancel(context.WithoutCancel(ctx))
	proxyStopped := make(chan struct{})
	var proxyErr error // written before proxyStopped is closed
	go func() {
		proxyErr = p.Start(proxyCtx)
		close(proxyStopped)
	}()
	defer func() {
		stopProxy()
		<-proxyStopped
	}()

	spec, err := opts.Resolver.ResolveLLMLaunch(opts.Client, fmt.Sprintf("http://%s/v1", p.Addr()))
	if err != nil {
		return err
	}
	path, err := exec.LookPath(spec.Binary)
	if err != nil {
		return fmt.Errorf("%s (%s) was not found on PATH: %w", spec.Binary, spec.Client, err)
	}

	if _, err := opts.Login.Token(ctx); err != nil {
		return fmt.Errorf("LLM gateway login failed: %s", llm.SanitizeTokenError(err))
	}

	// #nosec G204 -- path is the resolved binary of a known client; args are the user's own
	child := exec.Command(path, slices.Concat(spec.Args, opts.Args)...)
	// Later entries win in exec's env handling, so the launch values override
	// any the user already exported.
	child.Env = append(os.Environ(), spec.Env...)
	child.Stdin, child.Stdout, child.Stderr = opts.Stdin, opts.Stdout, opts.Stderr

	err = runChild(child, spec.Binary, proxyStopped)
	if errors.Is(err, errProxyStopped) {
		return fmt.Errorf("LLM proxy stopped while %s was running: %w", spec.Binary, errors.Join(err, proxyErr))
	}
	return err
}

// errProxyStopped reports that the proxy stopped before the child exited.
var errProxyStopped = errors.New("proxy stopped")

// runChild starts child and waits for it, absorbing SIGINT and forwarding
// SIGTERM. If proxyStopped closes first, the child can no longer reach the
// gateway, so it is killed and errProxyStopped is returned.
func runChild(child *exec.Cmd, binary string, proxyStopped <-chan struct{}) error {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	if err := child.Start(); err != nil {
		return fmt.Errorf("starting %s: %w", binary, err)
	}
	waitDone := make(chan error, 1)
	go func() { waitDone <- child.Wait() }()

	for {
		select {
		case err := <-waitDone:
			return exitError(binary, err)
		case sig := <-sigCh:
			// SIGINT from the terminal already reached the child through the
			// foreground process group; forwarding it would deliver it twice.
			if sig == syscall.SIGTERM {
				_ = child.Process.Signal(sig) // best effort: the child may have just exited
			}
		case <-proxyStopped:
			_ = child.Process.Kill() // best effort: the child may have just exited
			// Killed on purpose, so its exit status is meaningless; log it only.
			if err := <-waitDone; err != nil {
				slog.Debug("child exited after the LLM proxy stopped", "binary", binary, "error", err)
			}
			return errProxyStopped
		}
	}
}

// exitError converts the child's Wait error into an *ExitError carrying its
// exit status, or returns nil on success.
func exitError(binary string, err error) error {
	if err == nil {
		return nil
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return fmt.Errorf("waiting for %s: %w", binary, err)
	}
	code := ee.ExitCode()
	if code < 0 {
		code = 1
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			code = 128 + int(ws.Signal())
		}
	}
	return &ExitError{Binary: binary, Code: code}
}
