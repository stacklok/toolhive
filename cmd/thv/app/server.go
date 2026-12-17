// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	s "github.com/stacklok/toolhive/pkg/api"
	"github.com/stacklok/toolhive/pkg/auth"
	sentrypkg "github.com/stacklok/toolhive/pkg/sentry"
	"github.com/stacklok/toolhive/pkg/telemetry"
)

var (
	host                   string
	port                   int
	serveAllowedOrigins    []string
	enableDocs             bool
	socketPath             string
	sentryDSN              string
	sentryEnvironment      string
	sentryTracesSampleRate float64
)

// ApplyServerExtensions is an optional hook called with the ServerBuilder just
// before the server is created. Enterprise builds use this to inject middleware
// and mount additional routes without modifying this file.
var ApplyServerExtensions func(*s.ServerBuilder)

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the ToolHive API server",
	Long:  `Starts the ToolHive API server and listen for HTTP requests.`,
	RunE: func(cmd *cobra.Command, _ []string) error {
		// Ensure server is shutdown gracefully on Ctrl+C or SIGTERM.
		ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer cancel()

		// Get debug mode flag
		debugMode, _ := cmd.Flags().GetBool("debug")

		// Resolve Sentry DSN from flag then env var to avoid exposing secrets in
		// process listings (ps aux / /proc/<pid>/cmdline).
		dsn := sentryDSN
		if dsn == "" {
			dsn = os.Getenv("SENTRY_DSN")
		}
		env := sentryEnvironment
		if env == "" {
			env = os.Getenv("SENTRY_ENVIRONMENT")
		}

		// Initialize Sentry for error reporting and trace export. This must happen
		// before telemetry.NewServeProvider so its trace exporter is registered.
		sentryCfg := sentrypkg.Config{
			DSN:              dsn,
			Environment:      env,
			TracesSampleRate: sentryTracesSampleRate,
			Debug:            debugMode,
		}
		if err := sentrypkg.Init(sentryCfg); err != nil {
			return fmt.Errorf("failed to initialize sentry: %w", err)
		}
		defer sentrypkg.Close()

		// Initialize OTEL provider from global config (thv config otel set-endpoint).
		// When Sentry is initialized, its trace exporter is added as a span processor,
		// so spans reach both the configured OTLP backend and Sentry.
		otelProvider, otelEnabled, err := telemetry.NewServeProvider(ctx)
		if err != nil {
			return err
		}

		// Shutdown ordering is intentionally LIFO via defer:
		//   1. OTEL provider shuts down first, flushing the Sentry trace exporter.
		//   2. Sentry client closes second, after trace export has completed.
		// Using defer instead of a goroutine makes the ordering deterministic.
		if otelProvider != nil {
			defer func() {
				shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer shutdownCancel()
				if err := otelProvider.Shutdown(shutdownCtx); err != nil {
					slog.Warn("telemetry shutdown error", "error", err)
				}
			}()
		}
		// If socket path is provided, use it; otherwise use host:port
		address := fmt.Sprintf("%s:%d", host, port)
		isUnixSocket := false
		if socketPath != "" {
			address = socketPath
			isUnixSocket = true
		}

		// Get OIDC configuration if enabled
		var oidcConfig *auth.TokenValidatorConfig
		if IsOIDCEnabled(cmd) {
			// Get OIDC flag values
			issuer := GetStringFlagOrEmpty(cmd, "oidc-issuer")
			audience := GetStringFlagOrEmpty(cmd, "oidc-audience")
			jwksURL := GetStringFlagOrEmpty(cmd, "oidc-jwks-url")
			introspectionURL := GetStringFlagOrEmpty(cmd, "oidc-introspection-url")
			clientID := GetStringFlagOrEmpty(cmd, "oidc-client-id")
			clientSecret := GetStringFlagOrEmpty(cmd, "oidc-client-secret")

			oidcConfig = &auth.TokenValidatorConfig{
				Issuer:           issuer,
				Audience:         audience,
				JWKSURL:          jwksURL,
				IntrospectionURL: introspectionURL,
				ClientID:         clientID,
				ClientSecret:     clientSecret,
			}
		}

		// Use ServerBuilder directly to set otelEnabled without adding it as a
		// positional parameter on the Serve() convenience function.
		nonce, err := s.GenerateNonce()
		if err != nil {
			return err
		}
		keySigningCapability, err := s.GenerateKeySigningCapability()
		if err != nil {
			return err
		}
		builder := s.NewServerBuilder().
			WithAddress(address).
			WithUnixSocket(isUnixSocket).
			WithDebugMode(debugMode).
			WithDocs(enableDocs).
			WithNonce(nonce).
			WithKeySigningCapability(keySigningCapability).
			WithOIDCConfig(oidcConfig).
			WithAllowedOrigins(serveAllowedOrigins).
			WithOtelEnabled(otelEnabled).
			WithUsageInventory(true)

		if ApplyServerExtensions != nil {
			ApplyServerExtensions(builder)
		}

		server, err := s.NewServer(ctx, builder)
		if err != nil {
			return err
		}
		return server.Start(ctx)
	},
}

func init() {
	serveCmd.Flags().StringVar(&host, "host", "127.0.0.1", "Host address to bind the server to")
	serveCmd.Flags().IntVar(&port, "port", 8080, "Port to bind the server to")
	serveCmd.Flags().StringArrayVar(&serveAllowedOrigins, "allowed-origins", nil,
		"Exact-match allowlist for the HTTP Origin header (repeatable), each entry scheme://host[:port]; "+
			"replaces the loopback defaults a loopback bind derives, so re-add http://localhost:PORT if you use "+
			"/api/doc. Without it, non-loopback binds reject every browser request that carries an Origin. "+
			"The host name of each entry is also accepted in the Host header, which is how a client reaching "+
			"the API by another DNS name or a non-loopback IP address is admitted. Example: https://toolhive.example.com")
	serveCmd.Flags().BoolVar(&enableDocs, "openapi", false,
		"Enable OpenAPI documentation endpoints (/api/openapi.json and /api/doc)")
	serveCmd.Flags().StringVar(&socketPath, "socket", "",
		`UNIX socket path or, on Windows, a named pipe (\\.\pipe\<name>) to bind the `+
			"server to (overrides host and port if provided)")

	// Add Sentry flags. The DSN and environment also fall back to the SENTRY_DSN
	// and SENTRY_ENVIRONMENT environment variables respectively, which is the
	// preferred way to supply credentials (avoids exposing the DSN in ps output).
	serveCmd.Flags().StringVar(&sentryDSN, "sentry-dsn", "",
		"Sentry DSN for error tracking and distributed tracing (falls back to SENTRY_DSN env var)")
	serveCmd.Flags().StringVar(&sentryEnvironment, "sentry-environment", "",
		"Sentry environment name, e.g. production or development (falls back to SENTRY_ENVIRONMENT env var)")
	serveCmd.Flags().Float64Var(&sentryTracesSampleRate, "sentry-traces-sample-rate", 1.0,
		"Sentry traces sample rate (0.0-1.0) for performance monitoring")

	// Add OIDC validation flags
	AddOIDCFlags(serveCmd)
}
