package main

import (
	"context"
	"errors"
	"flag"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/MSAdministrator/opencti-enrichment/internal/client"
	conf "github.com/MSAdministrator/opencti-enrichment/internal/config"
	_logger "github.com/MSAdministrator/opencti-enrichment/internal/logger"
	"github.com/MSAdministrator/opencti-enrichment/internal/server"
)

func main() {
	var logger = _logger.NewLogger(_logger.Info)
	// Load configuration from environment variables (with built-in defaults).
	config, err := conf.New()
	if err != nil {
		logger.Fatal("error loading configuration: %v", err)
	}
	var logLevel string

	// Command-line switches override the environment-loaded values: each flag
	// uses the current config value as its default, so precedence is
	// flag > environment variable > built-in default.
	flag.IntVar(
		&config.ListeningPort,
		"port",
		config.ListeningPort,
		"Port to listen on",
	)
	flag.StringVar(
		&logLevel,
		"log-level",
		"info",
		"Logging level",
	)
	flag.StringVar(
		&config.OpenCTI.URL,
		"opencti-url",
		config.OpenCTI.URL,
		"OpenCTI API URL Path",
	)
	flag.StringVar(
		&config.OpenCTI.APIToken,
		"opencti-api-token",
		config.OpenCTI.APIToken,
		"OpenCTI API Token",
	)
	flag.DurationVar(
		&config.OpenCTI.Timeout,
		"opencti-timeout-duration",
		config.OpenCTI.Timeout,
		"Number of seconds duration",
	)
	flag.StringVar(
		&config.ExpectedHost,
		"expected-host",
		config.ExpectedHost,
		"Expected Host header to enforce (empty disables the check)",
	)

	flag.Parse()

	logger.Info("starting %s running version %s on port %d", conf.AppName, conf.Version, config.ListeningPort)

	// Get opencti client
	client := client.New(config)

	// Create service passing the config and our client
	server, err := server.New(config, client)
	if err != nil {
		logger.Fatal("error creating server %v", err)
	}

	// Run the server in the background so we can wait for shutdown signals.
	serverErr := make(chan error, 1)
	go func() {
		if err := server.Server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErr <- err
		}
	}()

	// Wait for either a fatal server error or a termination signal.
	shutdown := make(chan os.Signal, 1)
	signal.Notify(shutdown, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-serverErr:
		logger.Fatal("failed to start server: %v", err)
	case sig := <-shutdown:
		logger.Info("received signal %s, shutting down", sig)
	}

	// Give in-flight requests time to complete before exiting.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Server.Shutdown(ctx); err != nil {
		logger.Error("graceful shutdown failed: %v", err)
	}

	logger.Info("Stopping " + conf.AppName + " version " + conf.Version)
}
