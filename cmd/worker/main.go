// Command worker runs the background job and maintenance worker.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/nahom-d54/tg-s3/internal/app"
	"github.com/nahom-d54/tg-s3/internal/config"
	"github.com/nahom-d54/tg-s3/internal/observability"
	"github.com/nahom-d54/tg-s3/internal/worker"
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
	if err := cfg.ValidateWorker(); err != nil {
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

	logger.Info("tg-s3 worker starting",
		"storage_backend", comps.Backend.Name(),
		"concurrency", cfg.WorkerConcurrency,
		"poll_interval", cfg.WorkerPollInterval.String(),
		"lease_duration", cfg.JobLeaseDuration.String(),
		"expire_sweep_interval", cfg.ExpireSweepInterval.String(),
		"reconcile_interval", cfg.ReconcileInterval.String())

	w := worker.NewWorker(worker.WorkerOptions{
		Queue:             comps.Queue,
		Core:              comps.Core,
		Logger:            logger,
		Concurrency:       cfg.WorkerConcurrency,
		PollInterval:      cfg.WorkerPollInterval,
		LeaseDuration:     cfg.JobLeaseDuration,
		ExpireSweep:       cfg.ExpireSweepInterval,
		ReconcileInterval: cfg.ReconcileInterval,
		Metrics:           comps.Metrics,
	})
	return w.Run(ctx)
}
