// Package core implements the storage engine: object lifecycle, chunking,
// optional envelope encryption, manifests, multipart uploads, cleanup, and
// reconciliation. It is independent of the S3 HTTP layer and of Telegram.
package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/nahom-d54/tg-s3/internal/jobs"
	"github.com/nahom-d54/tg-s3/internal/storage/backend"
	"github.com/nahom-d54/tg-s3/internal/storage/chunking"
	"github.com/nahom-d54/tg-s3/internal/storage/encryption"
)

// Sentinel errors mapped to S3 error responses by the gateway.
var (
	ErrBucketNotFound       = errors.New("bucket not found")
	ErrBucketAlreadyExists  = errors.New("bucket already exists")
	ErrBucketNotEmpty       = errors.New("bucket not empty")
	ErrObjectNotFound       = errors.New("object not found")
	ErrNoSuchUpload         = errors.New("multipart upload not found")
	ErrInvalidPart          = errors.New("invalid multipart part")
	ErrEntityTooLarge       = errors.New("entity too large")
	ErrEntityTooSmall       = errors.New("entity too small")
	ErrBadDigest            = errors.New("content-md5 mismatch")
	ErrIncompleteBody       = errors.New("incomplete body")
	ErrPreconditionFailed   = errors.New("precondition failed")
	ErrUploadsPaused        = errors.New("new uploads are paused")
	ErrStagingFull          = errors.New("staging capacity exhausted")
	ErrInvalidContinuation  = errors.New("invalid continuation token")
	ErrInvalidArgument      = errors.New("invalid argument")
	ErrChunkCorrupt         = errors.New("stored chunk failed integrity verification")
	ErrEncryptionKeyMissing = encryption.ErrKeyUnavailable
)

// BucketExistsError wraps ErrBucketAlreadyExists with ownership information.
type BucketExistsError struct {
	OwnedByYou bool
}

func (e *BucketExistsError) Error() string {
	if e.OwnedByYou {
		return "bucket already owned by you"
	}
	return "bucket already exists"
}

func (e *BucketExistsError) Unwrap() error { return ErrBucketAlreadyExists }

// EntityTooSmallError describes a multipart part below the configured minimum.
type EntityTooSmallError struct {
	PartNumber int
	Size       int64
	MinSize    int64
}

func (e *EntityTooSmallError) Error() string {
	return fmt.Sprintf("part %d is %d bytes; non-final parts must be at least %d bytes", e.PartNumber, e.Size, e.MinSize)
}

func (e *EntityTooSmallError) Unwrap() error { return ErrEntityTooSmall }

// InvalidPartError describes a mismatch during CompleteMultipartUpload.
type InvalidPartError struct {
	PartNumber int
	Reason     string
}

func (e *InvalidPartError) Error() string {
	if e.PartNumber > 0 {
		return fmt.Sprintf("invalid part %d: %s", e.PartNumber, e.Reason)
	}
	return "invalid part: " + e.Reason
}

func (e *InvalidPartError) Unwrap() error { return ErrInvalidPart }

// Options configures a storage Service.
type Options struct {
	DB                  *pgxpool.Pool
	Backend             backend.Backend
	Keyring             *encryption.Keyring
	Jobs                jobs.Enqueuer
	Logger              *slog.Logger
	ChunkSize           int64
	MinPartSize         int64
	MaxPartSize         int64
	MaxObjectSize       int64
	MaxParts            int
	MaxKeys             int
	BackendMaxAttempts  int
	BackendRetryBase    time.Duration
	UploadSessionTTL    time.Duration
	StagingDir          string
	StagingMaxBytes     int64
	MaxConcurrentChunks int
}

// Service is the storage core.
type Service struct {
	DB                 *pgxpool.Pool
	Backend            backend.Backend
	BackendName        string
	Keyring            *encryption.Keyring
	Jobs               jobs.Enqueuer
	Logger             *slog.Logger
	ChunkSize          int64
	MinPartSize        int64
	MaxPartSize        int64
	MaxObjectSize      int64
	MaxParts           int
	MaxKeys            int
	BackendMaxAttempts int
	BackendRetryBase   time.Duration
	UploadSessionTTL   time.Duration
	StagingDir         string
	StagingMaxBytes    int64

	chunkSem   chan struct{}
	stagingMu  sync.Mutex
	stagingUse int64
	now        func() time.Time
}

// NewService validates options and creates the storage core.
func NewService(opts Options) (*Service, error) {
	if opts.DB == nil {
		return nil, errors.New("storage core: database pool is required")
	}
	if opts.Backend == nil {
		return nil, errors.New("storage core: backend is required")
	}
	if opts.Keyring == nil {
		return nil, errors.New("storage core: keyring is required")
	}
	if opts.Jobs == nil {
		return nil, errors.New("storage core: job enqueuer is required")
	}
	if opts.ChunkSize <= 0 {
		return nil, errors.New("storage core: chunk size must be positive")
	}
	if opts.MaxObjectSize < opts.ChunkSize {
		return nil, errors.New("storage core: max object size must be at least chunk size")
	}
	if opts.MinPartSize < 0 {
		return nil, errors.New("storage core: min part size must not be negative")
	}
	if opts.MaxParts < 1 || opts.MaxParts > 10000 {
		return nil, errors.New("storage core: max parts must be in [1,10000]")
	}
	if opts.BackendMaxAttempts < 1 {
		opts.BackendMaxAttempts = 3
	}
	if opts.BackendRetryBase <= 0 {
		opts.BackendRetryBase = 500 * time.Millisecond
	}
	if opts.UploadSessionTTL <= 0 {
		opts.UploadSessionTTL = 7 * 24 * time.Hour
	}
	if opts.MaxKeys <= 0 {
		opts.MaxKeys = 1000
	}
	if opts.MaxConcurrentChunks < 1 {
		opts.MaxConcurrentChunks = 4
	}
	if opts.StagingMaxBytes <= 0 {
		opts.StagingMaxBytes = 2 << 30
	}
	if opts.StagingDir == "" {
		return nil, errors.New("storage core: staging directory is required")
	}
	if err := os.MkdirAll(opts.StagingDir, 0o700); err != nil {
		return nil, fmt.Errorf("create staging directory: %w", err)
	}
	if opts.MaxPartSize <= 0 {
		opts.MaxPartSize = opts.MaxObjectSize
	}
	if opts.MaxPartSize > opts.MaxObjectSize {
		opts.MaxPartSize = opts.MaxObjectSize
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		DB:                 opts.DB,
		Backend:            opts.Backend,
		BackendName:        opts.Backend.Name(),
		Keyring:            opts.Keyring,
		Jobs:               opts.Jobs,
		Logger:             logger.With("component", "storage-core"),
		ChunkSize:          opts.ChunkSize,
		MinPartSize:        opts.MinPartSize,
		MaxPartSize:        opts.MaxPartSize,
		MaxObjectSize:      opts.MaxObjectSize,
		MaxParts:           opts.MaxParts,
		MaxKeys:            opts.MaxKeys,
		BackendMaxAttempts: opts.BackendMaxAttempts,
		BackendRetryBase:   opts.BackendRetryBase,
		UploadSessionTTL:   opts.UploadSessionTTL,
		StagingDir:         opts.StagingDir,
		StagingMaxBytes:    opts.StagingMaxBytes,
		chunkSem:           make(chan struct{}, opts.MaxConcurrentChunks),
		now:                func() time.Time { return time.Now().UTC() },
	}, nil
}

type q interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func truncateError(err error, max int) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if len(msg) > max {
		msg = msg[:max]
	}
	return msg
}

// StagingBytesInUse reports bytes currently reserved in the staging directory.
func (s *Service) StagingBytesInUse() int64 {
	s.stagingMu.Lock()
	defer s.stagingMu.Unlock()
	return s.stagingUse
}

func (s *Service) reserveStaging(n int64) error {
	if n < 0 {
		n = 0
	}
	s.stagingMu.Lock()
	defer s.stagingMu.Unlock()
	if s.stagingUse+n > s.StagingMaxBytes {
		return ErrStagingFull
	}
	s.stagingUse += n
	return nil
}

func (s *Service) releaseStaging(n int64) {
	s.stagingMu.Lock()
	defer s.stagingMu.Unlock()
	s.stagingUse -= n
	if s.stagingUse < 0 {
		s.stagingUse = 0
	}
}

// UploadsPaused reports whether an administrator has paused new uploads.
func (s *Service) UploadsPaused(ctx context.Context) (bool, error) {
	var paused bool
	err := s.DB.QueryRow(ctx, `
		SELECT COALESCE((SELECT value = 'true'::jsonb FROM system_settings WHERE key = 'uploads_paused'), false)`).Scan(&paused)
	if err != nil {
		return false, fmt.Errorf("read upload pause setting: %w", err)
	}
	return paused, nil
}

// SetUploadsPaused updates the administrator upload pause setting.
func (s *Service) SetUploadsPaused(ctx context.Context, paused bool, actor string) error {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `
		INSERT INTO system_settings (key, value, updated_at)
		VALUES ('uploads_paused', to_jsonb($1::boolean), now())
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, paused); err != nil {
		return err
	}
	if err := s.recordAuditTx(ctx, tx, actor, "system.uploads_paused", "system", "uploads_paused", map[string]any{"paused": paused}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// RecordAudit writes an audit event outside any transaction.
func (s *Service) RecordAudit(ctx context.Context, actor, action, resourceType, resourceID string, metadata map[string]any) error {
	if metadata == nil {
		metadata = map[string]any{}
	}
	raw, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	_, err = s.DB.Exec(ctx, `
		INSERT INTO audit_events (actor, action, resource_type, resource_id, metadata)
		VALUES ($1, $2, $3, $4, $5::jsonb)`, actor, action, resourceType, resourceID, string(raw))
	return err
}

func (s *Service) recordAuditTx(ctx context.Context, tx pgx.Tx, actor, action, resourceType, resourceID string, metadata map[string]any) error {
	if metadata == nil {
		metadata = map[string]any{}
	}
	raw, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO audit_events (actor, action, resource_type, resource_id, metadata)
		VALUES ($1, $2, $3, $4, $5::jsonb)`, actor, action, resourceType, resourceID, string(raw))
	return err
}

// AuditEvent is a persisted audit event.
type AuditEvent struct {
	ID           int64           `json:"id"`
	Actor        string          `json:"actor"`
	Action       string          `json:"action"`
	ResourceType string          `json:"resource_type"`
	ResourceID   string          `json:"resource_id"`
	Metadata     json.RawMessage `json:"metadata"`
	CreatedAt    time.Time       `json:"created_at"`
}

// ListAuditEvents returns recent audit events.
func (s *Service) ListAuditEvents(ctx context.Context, limit int) ([]AuditEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.DB.Query(ctx, `
		SELECT id, actor, action, resource_type, resource_id, metadata, created_at
		FROM audit_events ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEvent
	for rows.Next() {
		var e AuditEvent
		if err := rows.Scan(&e.ID, &e.Actor, &e.Action, &e.ResourceType, &e.ResourceID, &e.Metadata, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func escapeLike(s string) string {
	out := make([]byte, 0, len(s)+8)
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\', '%', '_':
			out = append(out, '\\')
		}
		out = append(out, s[i])
	}
	return string(out)
}

func validateObjectKey(key string) error {
	if key == "" {
		return fmt.Errorf("%w: object key must not be empty", ErrInvalidArgument)
	}
	if len(key) > 1024 {
		return fmt.Errorf("%w: object key exceeds 1024 bytes", ErrInvalidArgument)
	}
	for i := 0; i < len(key); i++ {
		if key[i] == 0 {
			return fmt.Errorf("%w: object key must not contain NUL", ErrInvalidArgument)
		}
	}
	return nil
}

// Upload helper: seal, stage to disk, and upload one chunk with retries.

type storedChunk struct {
	BackendObjectRef  string
	TelegramMessageID *int64
	StoredSize        int64
	Checksum          string
	Nonce             []byte
	AAD               []byte
}

func (s *Service) uploadChunk(
	ctx context.Context,
	idempotencyKey string,
	name string,
	channel StorageChannel,
	oc *encryption.ObjectCrypto,
	aad []byte,
	plaintext []byte,
	onRetry func(attempt int, err error),
) (storedChunk, error) {
	select {
	case s.chunkSem <- struct{}{}:
		defer func() { <-s.chunkSem }()
	case <-ctx.Done():
		return storedChunk{}, ctx.Err()
	}

	digest := sha256Hex(plaintext)
	ciphertext, nonce, err := oc.Seal(plaintext, aad)
	if err != nil {
		return storedChunk{}, err
	}
	if err := s.reserveStaging(int64(len(ciphertext))); err != nil {
		return storedChunk{}, err
	}
	defer s.releaseStaging(int64(len(ciphertext)))

	tmp, err := os.CreateTemp(s.StagingDir, "chunk-*.tmp")
	if err != nil {
		return storedChunk{}, fmt.Errorf("create staging file: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}()
	if _, err := tmp.Write(ciphertext); err != nil {
		return storedChunk{}, fmt.Errorf("write staging file: %w", err)
	}
	if _, err := tmp.Seek(0, 0); err != nil {
		return storedChunk{}, err
	}

	backendChannel := channel.asBackendChannel()
	var lastErr error
	for attempt := 1; attempt <= s.BackendMaxAttempts; attempt++ {
		if attempt > 1 {
			if onRetry != nil {
				onRetry(attempt-1, lastErr)
			}
			if err := sleepWithContext(ctx, s.retryDelay(attempt-2)); err != nil {
				return storedChunk{}, err
			}
			if _, err := tmp.Seek(0, 0); err != nil {
				return storedChunk{}, err
			}
		}
		res, err := s.Backend.PutObject(ctx, backend.PutInput{
			Channel:        backendChannel,
			Name:           name,
			Size:           int64(len(ciphertext)),
			Body:           tmp,
			IdempotencyKey: idempotencyKey,
		})
		if err == nil {
			if res.Size != int64(len(ciphertext)) {
				return storedChunk{}, fmt.Errorf("backend stored %d bytes for a %d byte chunk", res.Size, len(ciphertext))
			}
			var telegramID *int64
			if res.TelegramMessageID > 0 {
				id := res.TelegramMessageID
				telegramID = &id
			}
			var storedAAD []byte
			if oc.Encrypted() {
				storedAAD = aad
			} else {
				nonce = nil
			}
			return storedChunk{
				BackendObjectRef:  res.Object,
				TelegramMessageID: telegramID,
				StoredSize:        res.Size,
				Checksum:          digest,
				Nonce:             nonce,
				AAD:               storedAAD,
			}, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return storedChunk{}, ctx.Err()
		}
		if errors.Is(err, backend.ErrChannelNotFound) {
			return storedChunk{}, err
		}
		s.Logger.Warn("backend chunk upload attempt failed",
			"attempt", attempt,
			"max_attempts", s.BackendMaxAttempts,
			"error", truncateError(err, 300))
	}
	return storedChunk{}, lastErr
}

func (s *Service) retryDelay(retryIndex int) time.Duration {
	if retryIndex < 0 {
		retryIndex = 0
	}
	d := s.BackendRetryBase << retryIndex
	if max := 10 * time.Second; d > max {
		d = max
	}
	return d
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// uploadAndRecord drives chunking.Read for PutObject/UploadPart.
type chunkProcessor func(ctx context.Context, chunkIndex int, data []byte) error

func processBody(ctx context.Context, reader interface{ Read([]byte) (int, error) }, chunkSize int64, fn chunkProcessor) (int64, int, error) {
	return chunking.Read(reader, chunkSize, func(index int, data []byte) error {
		return fn(ctx, index, data)
	})
}
