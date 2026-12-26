// Package app wires configuration, database, storage backends, and services.
package app

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/nahom-d54/tg-s3/internal/auth"
	"github.com/nahom-d54/tg-s3/internal/config"
	"github.com/nahom-d54/tg-s3/internal/database"
	"github.com/nahom-d54/tg-s3/internal/jobs"
	"github.com/nahom-d54/tg-s3/internal/observability"
	"github.com/nahom-d54/tg-s3/internal/security"
	"github.com/nahom-d54/tg-s3/internal/storage/backend"
	"github.com/nahom-d54/tg-s3/internal/storage/backend/filesystem"
	"github.com/nahom-d54/tg-s3/internal/storage/backend/telegram"
	"github.com/nahom-d54/tg-s3/internal/storage/core"
	"github.com/nahom-d54/tg-s3/internal/storage/encryption"
)

// Components holds wired runtime dependencies.
type Components struct {
	Config   *config.Config
	Pool     *pgxpool.Pool
	Secrets  *security.SecretBox
	Keyring  *encryption.Keyring
	Backend  backend.Backend
	Telegram *telegram.Manager
	Queue    *jobs.Queue
	Core     *core.Service
	Auth     *auth.Service
	Metrics  *observability.Metrics
	Logger   *slog.Logger
}

// Build constructs runtime components and verifies the database schema is current.
func Build(ctx context.Context, cfg *config.Config, logger *slog.Logger) (*Components, error) {
	if logger == nil {
		logger = slog.Default()
	}
	secrets, err := security.NewSecretBox(cfg.SecretsEncryptionKey)
	if err != nil {
		return nil, fmt.Errorf("initialize secrets encryption: %w", err)
	}
	keyring, err := encryption.NewKeyring(encryption.Options{
		Enabled:      cfg.StorageEncryptionEnabled,
		Algorithm:    cfg.StorageEncryptionAlgorithm,
		Key:          cfg.StorageEncryptionKey,
		PreviousKeys: cfg.StorageEncryptionPreviousKeys,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize storage encryption: %w", err)
	}
	pool, err := database.Open(ctx, cfg.DatabaseURL, cfg.DBMaxConns)
	if err != nil {
		return nil, err
	}
	cleanupPool := true
	defer func() {
		if cleanupPool {
			pool.Close()
		}
	}()

	_, pending, err := database.MigrationStatus(ctx, pool)
	if err != nil {
		return nil, fmt.Errorf("check database migrations: %w", err)
	}
	if len(pending) > 0 {
		return nil, fmt.Errorf("database schema is not up to date (%d pending migration(s)); run tg-s3-migrate up", len(pending))
	}

	var b backend.Backend
	var tgManager *telegram.Manager
	switch cfg.StorageBackend {
	case config.StorageBackendTelegram:
		tgManager = telegram.NewManager(telegram.ManagerOptions{
			Pool:            pool,
			Secrets:         secrets,
			APIID:           cfg.TelegramAPIID,
			APIHash:         cfg.TelegramAPIHash,
			UploadThreads:   cfg.TelegramUploadThreads,
			DownloadThreads: cfg.TelegramDownloadThreads,
			Logger:          logger,
		})
		adapter := telegram.NewAdapter(tgManager, cfg.TelegramMaxConcurrentTransfers, logger)
		if err := tgManager.Start(ctx); err != nil {
			_ = tgManager.Close()
			return nil, fmt.Errorf("start telegram accounts: %w", err)
		}
		b = adapter
	case config.StorageBackendFilesystem:
		fs, err := filesystem.New(cfg.FilesystemDir)
		if err != nil {
			return nil, err
		}
		b = fs
	default:
		return nil, fmt.Errorf("unsupported STORAGE_BACKEND %q", cfg.StorageBackend)
	}
	cleanupBackend := true
	defer func() {
		if cleanupBackend && b != nil {
			_ = b.Close()
		}
	}()

	queue := jobs.NewQueue(pool)
	coreSvc, err := core.NewService(core.Options{
		DB:                  pool,
		Backend:             b,
		Keyring:             keyring,
		Jobs:                queue,
		Logger:              logger,
		ChunkSize:           cfg.ChunkSize,
		MinPartSize:         cfg.MinPartSize,
		MaxPartSize:         cfg.MaxPartSize,
		MaxObjectSize:       cfg.MaxObjectSize,
		MaxParts:            cfg.MaxParts,
		MaxKeys:             cfg.MaxKeys,
		BackendMaxAttempts:  cfg.BackendMaxAttempts,
		BackendRetryBase:    cfg.BackendRetryBase,
		UploadSessionTTL:    cfg.UploadSessionTTL,
		StagingDir:          cfg.StagingDir,
		StagingMaxBytes:     cfg.StagingMaxBytes,
		MaxConcurrentChunks: cfg.MaxConcurrentChunks,
	})
	if err != nil {
		return nil, err
	}
	authSvc := auth.NewService(pool, secrets)
	metrics := observability.NewMetrics()

	cleanupPool = false
	cleanupBackend = false
	return &Components{
		Config:   cfg,
		Pool:     pool,
		Secrets:  secrets,
		Keyring:  keyring,
		Backend:  b,
		Telegram: tgManager,
		Queue:    queue,
		Core:     coreSvc,
		Auth:     authSvc,
		Metrics:  metrics,
		Logger:   logger,
	}, nil
}

// Close releases backend and database resources.
func (c *Components) Close() error {
	var firstErr error
	if c.Backend != nil {
		if err := c.Backend.Close(); err != nil {
			firstErr = err
		}
	}
	if c.Pool != nil {
		c.Pool.Close()
	}
	return firstErr
}
