package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/nahom-d54/tg-s3/internal/storage/backend"
)

var errNoBucketChannel = errors.New("bucket has no storage channel binding")

// CreateBucket creates a new active bucket.
func (s *Service) CreateBucket(ctx context.Context, ownerID *uuid.UUID, name, region string) (Bucket, error) {
	if name == "" {
		return Bucket{}, fmt.Errorf("%w: bucket name is required", ErrInvalidArgument)
	}
	if region == "" {
		region = "us-east-1"
	}
	var owner any
	if ownerID != nil {
		owner = *ownerID
	}
	row := s.DB.QueryRow(ctx, `
		INSERT INTO buckets (owner_user_id, name, region)
		VALUES ($1, $2, $3)
		RETURNING `+bucketColumns, owner, name, region)
	b, err := scanBucket(row)
	if err != nil {
		if isUniqueViolation(err) {
			// Determine whether the caller already owns the active bucket.
			var existingOwner string
			_ = s.DB.QueryRow(ctx, `
				SELECT COALESCE(owner_user_id::text, '') FROM buckets
				WHERE lower(name) = lower($1) AND status <> 'deleted'`, name).Scan(&existingOwner)
			owned := ownerID != nil && existingOwner == ownerID.String()
			return Bucket{}, &BucketExistsError{OwnedByYou: owned}
		}
		return Bucket{}, fmt.Errorf("create bucket: %w", err)
	}
	return b, nil
}

// GetBucket resolves an active bucket by name (case-insensitive as bucket names are lowercase).
func (s *Service) GetBucket(ctx context.Context, name string) (Bucket, error) {
	row := s.DB.QueryRow(ctx, `SELECT `+bucketColumns+` FROM buckets WHERE lower(name) = lower($1) AND status = 'active'`, name)
	return scanBucket(row)
}

// ListBuckets lists active buckets. When ownerID is nil all buckets are returned.
func (s *Service) ListBuckets(ctx context.Context, ownerID *uuid.UUID) ([]Bucket, error) {
	var owner any
	if ownerID != nil {
		owner = *ownerID
	}
	rows, err := s.DB.Query(ctx, `
		SELECT `+bucketColumns+` FROM buckets
		WHERE status = 'active' AND ($1::uuid IS NULL OR owner_user_id = $1)
		ORDER BY name`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Bucket
	for rows.Next() {
		b, err := scanBucket(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// DeleteBucket deletes an empty bucket (soft delete preserves historical object rows).
func (s *Service) DeleteBucket(ctx context.Context, name string) error {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	var bucketID uuid.UUID
	var status string
	err = tx.QueryRow(ctx, `SELECT id, status FROM buckets WHERE lower(name) = lower($1) AND status = 'active' FOR UPDATE`, name).Scan(&bucketID, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrBucketNotFound
	}
	if err != nil {
		return err
	}
	var hasObjects, hasUploads bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM objects
			WHERE bucket_id = $1 AND status IN ('INITIATED','RECEIVING','RETRYING','UPLOADING','VERIFYING','COMMITTING','AVAILABLE','DEGRADED')
		)`, bucketID).Scan(&hasObjects); err != nil {
		return err
	}
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM upload_sessions WHERE bucket_id = $1 AND status = 'ACTIVE')`, bucketID).Scan(&hasUploads); err != nil {
		return err
	}
	if hasObjects || hasUploads {
		return ErrBucketNotEmpty
	}
	if _, err := tx.Exec(ctx, `
		UPDATE buckets SET status = 'deleted', deleted_at = now(), updated_at = now() WHERE id = $1`, bucketID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// getBucketChannel returns the primary channel binding for a bucket.
func (s *Service) getBucketChannel(ctx context.Context, q q, bucketID uuid.UUID) (StorageChannel, error) {
	row := q.QueryRow(ctx, `
		SELECT `+storageChannelColumns+`
		FROM bucket_storage_bindings b
		JOIN storage_channels sc ON sc.id = b.storage_channel_id
		WHERE b.bucket_id = $1 AND b.binding_role = 'primary'`, bucketID)
	ch, err := scanStorageChannel(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return StorageChannel{}, errNoBucketChannel
	}
	if err != nil {
		return StorageChannel{}, err
	}
	return ch, nil
}

// ensureBucketChannel returns the bucket's channel, provisioning it lazily under
// a PostgreSQL advisory lock to avoid duplicate channels across processes.
func (s *Service) ensureBucketChannel(ctx context.Context, bucket Bucket) (StorageChannel, error) {
	ch, err := s.getBucketChannel(ctx, s.DB, bucket.ID)
	if err == nil {
		return s.validateBucketChannel(bucket, ch)
	}
	if !errors.Is(err, errNoBucketChannel) {
		return StorageChannel{}, err
	}

	conn, err := s.DB.Acquire(ctx)
	if err != nil {
		return StorageChannel{}, err
	}
	defer conn.Release()

	lockKey := "tg-s3:bucket-channel:" + bucket.ID.String()
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(hashtextextended($1, 0))`, lockKey); err != nil {
		return StorageChannel{}, fmt.Errorf("acquire channel provisioning lock: %w", err)
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = conn.Exec(unlockCtx, `SELECT pg_advisory_unlock(hashtextextended($1, 0))`, lockKey)
	}()

	ch, err = s.getBucketChannel(ctx, s.DB, bucket.ID)
	if err == nil {
		return s.validateBucketChannel(bucket, ch)
	}
	if !errors.Is(err, errNoBucketChannel) {
		return StorageChannel{}, err
	}

	provisioned, err := s.Backend.ProvisionChannel(ctx, bucket.ID.String(), bucket.Name)
	if err != nil {
		return StorageChannel{}, fmt.Errorf("provision storage channel: %w", err)
	}
	metaRaw, err := marshalJSONOrEmpty(provisioned.Metadata)
	if err != nil {
		return StorageChannel{}, err
	}
	var account any
	if provisioned.AccountRef != "" {
		account = provisioned.AccountRef
	}
	var channelID uuid.UUID
	err = s.DB.QueryRow(ctx, `
		INSERT INTO storage_channels (backend, backend_ref, backend_account_ref, metadata, purpose, status)
		VALUES ($1, $2, $3, $4::jsonb, 'bucket', 'active')
		ON CONFLICT (backend, backend_ref) DO UPDATE
		SET backend_account_ref = EXCLUDED.backend_account_ref,
		    metadata = EXCLUDED.metadata,
		    updated_at = now()
		RETURNING id`, s.BackendName, provisioned.Ref, account, metaRaw).Scan(&channelID)
	if err != nil {
		return StorageChannel{}, fmt.Errorf("register storage channel: %w", err)
	}
	if _, err := s.DB.Exec(ctx, `
		INSERT INTO bucket_storage_bindings (bucket_id, storage_channel_id, binding_role)
		VALUES ($1, $2, 'primary')
		ON CONFLICT (bucket_id, binding_role) DO NOTHING`, bucket.ID, channelID); err != nil {
		return StorageChannel{}, fmt.Errorf("bind storage channel: %w", err)
	}
	row := s.DB.QueryRow(ctx, `SELECT `+storageChannelColumns+` FROM storage_channels sc WHERE sc.id = $1`, channelID)
	ch, err = scanStorageChannel(row)
	if err != nil {
		return StorageChannel{}, err
	}
	return s.validateBucketChannel(bucket, ch)
}

func (s *Service) validateBucketChannel(bucket Bucket, ch StorageChannel) (StorageChannel, error) {
	if ch.Backend != s.BackendName {
		return StorageChannel{}, fmt.Errorf("bucket %q is bound to storage backend %q, but server backend is %q", bucket.Name, ch.Backend, s.BackendName)
	}
	if ch.Status == "disabled" {
		return StorageChannel{}, fmt.Errorf("storage channel for bucket %q is disabled", bucket.Name)
	}
	return ch, nil
}

func (s *Service) channelByID(ctx context.Context, id uuid.UUID) (StorageChannel, error) {
	row := s.DB.QueryRow(ctx, `SELECT `+storageChannelColumns+` FROM storage_channels sc WHERE sc.id = $1`, id)
	return scanStorageChannel(row)
}

// ListChannels returns all registered storage channels.
func (s *Service) ListChannels(ctx context.Context) ([]StorageChannel, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+storageChannelColumns+` FROM storage_channels sc ORDER BY sc.created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StorageChannel
	for rows.Next() {
		ch, err := scanStorageChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ch)
	}
	return out, rows.Err()
}

// CheckChannelByID verifies a storage channel with the backend and records lookup status.
func (s *Service) CheckChannelByID(ctx context.Context, channelID uuid.UUID) error {
	ch, err := s.channelByID(ctx, channelID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	checkErr := s.Backend.CheckChannel(ctx, ch.asBackendChannel())
	status := "active"
	lastErr := ""
	if checkErr != nil {
		status = "error"
		if errors.Is(checkErr, backend.ErrChannelNotFound) {
			status = "missing"
		}
		lastErr = truncateError(checkErr, 500)
	}
	_, err = s.DB.Exec(ctx, `
		UPDATE storage_channels
		SET status = $2, last_error = NULLIF($3, ''), last_health_check_at = now(), updated_at = now()
		WHERE id = $1`, channelID, status, lastErr)
	return err
}

// MarshalLocators encodes chunk locators for job payloads.
func MarshalLocators(locators []ChunkLocator) json.RawMessage {
	raw, _ := json.Marshal(struct {
		Chunks []ChunkLocator `json:"chunks"`
	}{Chunks: locators})
	return raw
}
