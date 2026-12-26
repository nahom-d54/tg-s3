// Command server runs the S3 gateway and management API in one process.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/nahom-d54/tg-s3/internal/app"
	"github.com/nahom-d54/tg-s3/internal/config"
	"github.com/nahom-d54/tg-s3/internal/management"
	"github.com/nahom-d54/tg-s3/internal/observability"
	"github.com/nahom-d54/tg-s3/internal/s3"
	"github.com/nahom-d54/tg-s3/internal/version"
)

func main() {
	if err := run(); err != nil {
		slog.Error("fatal", "error", err.Error())
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if err := cfg.ValidateServer(); err != nil {
		return err
	}
	logger := observability.NewLogger(cfg.LogLevel, cfg.LogFormat)
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	comps, err := app.Build(ctx, cfg, logger)
	if err != nil {
		return err
	}
	defer func() {
		if err := comps.Close(); err != nil {
			logger.Warn("close components", "error", err.Error())
		}
	}()

	s3Server := &s3.Server{
		Core:              comps.Core,
		Auth:              comps.Auth,
		Region:            cfg.S3Region,
		VirtualHostDomain: cfg.S3VirtualHostDomain,
		PublicEndpoint:    cfg.PublicS3Endpoint,
		Logger:            logger.With("service", "s3"),
		Metrics:           comps.Metrics,
	}
	s3Handler := http.Handler(s3Server)
	if cfg.RequestTimeout > 0 {
		s3Handler = requestTimeoutMiddleware(s3Handler, cfg.RequestTimeout)
	}
	s3HTTP := &http.Server{
		Addr:              cfg.S3Addr,
		Handler:           s3Handler,
		ReadHeaderTimeout: cfg.HTTPReadHeaderTimeout,
		IdleTimeout:       cfg.HTTPIdleTimeout,
	}

	mgmtServer := &management.Server{
		Pool:                comps.Pool,
		Core:                comps.Core,
		Auth:                comps.Auth,
		Jobs:                comps.Queue,
		Telegram:            comps.Telegram,
		AdminToken:          cfg.ManagementAdminToken,
		PublicS3Endpoint:    cfg.PublicS3Endpoint,
		Region:              cfg.S3Region,
		BackendName:         comps.Backend.Name(),
		EncryptionEnabled:   cfg.StorageEncryptionEnabled,
		EncryptionAlgorithm: cfg.StorageEncryptionAlgorithm,
		EncryptionKeyID:     comps.Keyring.KeyID(),
		Logger:              logger.With("service", "management"),
		Metrics:             comps.Metrics,
		Version:             version.Version,
	}
	mgmtHTTP := &http.Server{
		Addr:              cfg.ManagementAddr,
		Handler:           mgmtServer.Handler(),
		ReadHeaderTimeout: cfg.HTTPReadHeaderTimeout,
		IdleTimeout:       cfg.HTTPIdleTimeout,
	}

	logger.Info("tg-s3 server starting",
		"version", version.Version,
		"s3_addr", cfg.S3Addr,
		"management_addr", cfg.ManagementAddr,
		"public_s3_endpoint", cfg.PublicS3Endpoint,
		"storage_backend", comps.Backend.Name(),
		"storage_encryption_enabled", cfg.StorageEncryptionEnabled,
		"storage_encryption_algorithm", cfg.StorageEncryptionAlgorithm,
		"storage_encryption_key_id", comps.Keyring.KeyID(),
		"secrets_key_fallback", cfg.SecretsKeyFallback,
		"region", cfg.S3Region,
		"chunk_size_bytes", cfg.ChunkSize)
	if !cfg.StorageEncryptionEnabled {
		logger.Warn("object data encryption is DISABLED: new object contents will be stored unencrypted in the backend")
	}

	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		logger.Info("S3 gateway listening", "addr", cfg.S3Addr)
		if err := s3HTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	go func() {
		defer wg.Done()
		logger.Info("management API listening", "addr", cfg.ManagementAddr)
		if err := mgmtHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	var runErr error
	select {
	case <-ctx.Done():
		logger.Info("shutdown signal received")
	case runErr = <-errCh:
		logger.Error("http server failed", "error", runErr.Error())
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	var shutdownWG sync.WaitGroup
	shutdownWG.Add(2)
	go func() {
		defer shutdownWG.Done()
		if err := s3HTTP.Shutdown(shutdownCtx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
			logger.Warn("S3 shutdown", "error", err.Error())
		}
	}()
	go func() {
		defer shutdownWG.Done()
		if err := mgmtHTTP.Shutdown(shutdownCtx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
			logger.Warn("management shutdown", "error", err.Error())
		}
	}()
	shutdownWG.Wait()
	wg.Wait()
	logger.Info("tg-s3 server stopped")
	return runErr
}

func requestTimeoutMiddleware(next http.Handler, timeout time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
