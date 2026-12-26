package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/nahom-d54/tg-s3/internal/jobs"
	"github.com/nahom-d54/tg-s3/internal/storage/backend"
	"github.com/nahom-d54/tg-s3/internal/storage/manifest"
)

// VerifyResult describes the outcome of reconciling one object with the backend.
type VerifyResult struct {
	ObjectID       uuid.UUID `json:"object_id"`
	Bucket         string    `json:"bucket,omitempty"`
	Key            string    `json:"key,omitempty"`
	PreviousStatus string    `json:"previous_status,omitempty"`
	Healthy        bool      `json:"healthy"`
	Skipped        bool      `json:"skipped,omitempty"`
	Error          string    `json:"error,omitempty"`
	VerifiedAt     time.Time `json:"verified_at"`
}

// VerifyObjectPayload is the job payload for TypeVerifyObject.
type VerifyObjectPayload struct {
	ObjectID string `json:"object_id"`
}

// VerifyObject fetches every chunk of an object from its backend, verifies
// sizes, checksums, and decryption, and marks the object DEGRADED on any
// mismatch or missing data. It never silently reports damaged objects healthy.
func (s *Service) VerifyObject(ctx context.Context, objectID uuid.UUID) (VerifyResult, error) {
	obj, err := s.loadObjectByID(ctx, s.DB, objectID, true)
	if errors.Is(err, ErrObjectNotFound) {
		return VerifyResult{ObjectID: objectID, Skipped: true, Healthy: true, VerifiedAt: time.Now().UTC()}, nil
	}
	if err != nil {
		return VerifyResult{}, err
	}
	result := VerifyResult{
		ObjectID:       obj.ID,
		Bucket:         obj.BucketName,
		Key:            obj.Key,
		PreviousStatus: obj.Status,
		VerifiedAt:     time.Now().UTC(),
	}
	if obj.Status != "AVAILABLE" && obj.Status != "DEGRADED" {
		result.Skipped = true
		result.Healthy = true
		return result, nil
	}

	verifyErr := s.verifyObjectContent(ctx, obj)
	if verifyErr != nil {
		result.Healthy = false
		result.Error = truncateError(verifyErr, 1000)
		if _, err := s.DB.Exec(ctx, `
			UPDATE objects SET status = 'DEGRADED', last_error = $2, updated_at = now()
			WHERE id = $1 AND status IN ('AVAILABLE', 'DEGRADED')`, obj.ID, result.Error); err != nil {
			return result, err
		}
		if err := s.RecordAudit(ctx, "reconciler", "object.degraded", "object", obj.ID.String(), map[string]any{
			"bucket": obj.BucketName, "key": obj.Key, "error": result.Error,
		}); err != nil {
			s.Logger.Warn("record audit event failed", "error", err.Error())
		}
		return result, nil
	}

	result.Healthy = true
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return result, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `
		UPDATE objects SET status = 'AVAILABLE', last_error = NULL, updated_at = now()
		WHERE id = $1 AND status IN ('AVAILABLE', 'DEGRADED')`, obj.ID); err != nil {
		return result, err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE object_chunks SET status = 'VERIFIED', updated_at = now()
		WHERE object_id = $1 AND status = 'STORED'`, obj.ID); err != nil {
		return result, err
	}
	if err := tx.Commit(ctx); err != nil {
		return result, err
	}
	if obj.Status == "DEGRADED" {
		_ = s.RecordAudit(ctx, "reconciler", "object.recovered", "object", obj.ID.String(), map[string]any{
			"bucket": obj.BucketName, "key": obj.Key,
		})
	}
	return result, nil
}

func (s *Service) verifyObjectContent(ctx context.Context, obj Object) error {
	oc, err := s.Keyring.ObjectCryptoFromMetadata(obj.Encryption)
	if err != nil {
		return fmt.Errorf("encryption key unavailable: %w", err)
	}
	wholeHasher := sha256.New()
	manifestHasher := sha256.New()
	var total int64
	for i, chunk := range obj.Chunks {
		if chunk.ChunkIndex != i {
			return fmt.Errorf("chunk sequence broken at position %d (chunk index %d)", i, chunk.ChunkIndex)
		}
		if chunk.ByteOffset != total {
			return fmt.Errorf("chunk %d offset %d does not match expected %d", chunk.ChunkIndex, chunk.ByteOffset, total)
		}
		if chunk.BackendName != s.BackendName {
			return fmt.Errorf("chunk %d stored in backend %q, server backend is %q", chunk.ChunkIndex, chunk.BackendName, s.BackendName)
		}
		rc, err := s.Backend.GetObject(ctx, chunk.backendReference(), backend.GetOptions{Offset: 0, Length: chunk.StoredSize})
		if err != nil {
			return fmt.Errorf("fetch chunk %d: %w", chunk.ChunkIndex, err)
		}
		stored, readErr := io.ReadAll(rc)
		closeErr := rc.Close()
		if readErr != nil {
			return fmt.Errorf("read chunk %d: %w", chunk.ChunkIndex, readErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close chunk %d: %w", chunk.ChunkIndex, closeErr)
		}
		if int64(len(stored)) != chunk.StoredSize {
			return fmt.Errorf("%w: chunk %d stored size %d, expected %d", ErrChunkCorrupt, chunk.ChunkIndex, len(stored), chunk.StoredSize)
		}
		plaintext, err := oc.Open(stored, chunk.EncryptionNonce, chunk.EncryptionAAD)
		if err != nil {
			return fmt.Errorf("%w: chunk %d decrypt: %v", ErrChunkCorrupt, chunk.ChunkIndex, err)
		}
		if int64(len(plaintext)) != chunk.PlaintextSize {
			return fmt.Errorf("%w: chunk %d plaintext size %d, expected %d", ErrChunkCorrupt, chunk.ChunkIndex, len(plaintext), chunk.PlaintextSize)
		}
		if sha256Hex(plaintext) != chunk.Checksum {
			return fmt.Errorf("%w: chunk %d checksum mismatch", ErrChunkCorrupt, chunk.ChunkIndex)
		}
		wholeHasher.Write(plaintext)
		digest, err := hex.DecodeString(chunk.Checksum)
		if err != nil || len(digest) != sha256.Size {
			return fmt.Errorf("%w: chunk %d has malformed checksum", ErrChunkCorrupt, chunk.ChunkIndex)
		}
		manifestHasher.Write(digest)
		total += int64(len(plaintext))
	}
	if total != obj.Size {
		return fmt.Errorf("%w: object size %d, manifest says %d", ErrChunkCorrupt, total, obj.Size)
	}
	switch obj.ChecksumAlgorithm {
	case "sha256":
		got := hex.EncodeToString(wholeHasher.Sum(nil))
		if got != obj.Checksum {
			return fmt.Errorf("%w: object checksum mismatch", ErrChunkCorrupt)
		}
	case "sha256-chunked":
		got := hex.EncodeToString(manifestHasher.Sum(nil))
		if got != obj.Checksum {
			return fmt.Errorf("%w: object manifest checksum mismatch", ErrChunkCorrupt)
		}
	default:
		return fmt.Errorf("unsupported object checksum algorithm %q", obj.ChecksumAlgorithm)
	}
	return nil
}

// ReconcileBucketPayload is the job payload for TypeReconcileBucket.
type ReconcileBucketPayload struct {
	Bucket string `json:"bucket"`
}

// ReconcileBucket enqueues verification jobs for every live object in a bucket.
func (s *Service) ReconcileBucket(ctx context.Context, bucketName string) (int, error) {
	bucket, err := s.GetBucket(ctx, bucketName)
	if err != nil {
		return 0, err
	}
	rows, err := s.DB.Query(ctx, `
		SELECT id FROM objects
		WHERE bucket_id = $1 AND status IN ('AVAILABLE', 'DEGRADED')
		ORDER BY object_key`, bucket.ID)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return 0, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, id := range ids {
		payload := VerifyObjectPayload{ObjectID: id.String()}
		if err := s.Jobs.Enqueue(ctx, jobs.TypeVerifyObject, payload, "verify_object:"+id.String(), 3); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}

// EnqueueReconcileAll enqueues reconciliation for every active bucket and channel.
func (s *Service) EnqueueReconcileAll(ctx context.Context) (int, error) {
	count := 0
	rows, err := s.DB.Query(ctx, `SELECT name FROM buckets WHERE status = 'active' ORDER BY name`)
	if err != nil {
		return 0, err
	}
	var buckets []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return 0, err
		}
		buckets = append(buckets, name)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	for _, bucket := range buckets {
		if err := s.Jobs.Enqueue(ctx, jobs.TypeReconcileBucket, ReconcileBucketPayload{Bucket: bucket},
			"reconcile_bucket:"+bucket, 3); err != nil {
			return count, err
		}
		count++
	}
	chanRows, err := s.DB.Query(ctx, `SELECT id FROM storage_channels WHERE status = 'active'`)
	if err != nil {
		return count, err
	}
	var ids []uuid.UUID
	for chanRows.Next() {
		var id uuid.UUID
		if err := chanRows.Scan(&id); err != nil {
			chanRows.Close()
			return count, err
		}
		ids = append(ids, id)
	}
	if err := chanRows.Err(); err != nil {
		chanRows.Close()
		return count, err
	}
	chanRows.Close()
	for _, id := range ids {
		payload := CheckChannelPayload{ChannelID: id.String()}
		if err := s.Jobs.Enqueue(ctx, jobs.TypeCheckChannel, payload, "check_channel:"+id.String(), 3); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

// CheckChannelPayload is the job payload for TypeCheckChannel.
type CheckChannelPayload struct {
	ChannelID string `json:"channel_id"`
}

// ExportManifests returns versioned manifests for backup and recovery.
func (s *Service) ExportManifests(ctx context.Context, bucketName string) ([]manifest.Manifest, error) {
	return manifest.Load(ctx, s.DB, bucketName)
}

// ObjectByID loads a single object with chunks for management inspection.
func (s *Service) ObjectByID(ctx context.Context, id uuid.UUID) (Object, error) {
	return s.loadObjectByID(ctx, s.DB, id, true)
}

// Stats are operational counters exposed by the management API.
type Stats struct {
	Buckets          int64 `json:"buckets"`
	Objects          int64 `json:"objects"`
	ObjectsDegraded  int64 `json:"objects_degraded"`
	UploadsActive    int64 `json:"uploads_active"`
	StorageChannels  int64 `json:"storage_channels"`
	ChannelsMissing  int64 `json:"channels_missing"`
	LogicalBytes     int64 `json:"logical_bytes"`
	EstimatedBackend int64 `json:"estimated_backend_bytes"`
	Chunks           int64 `json:"chunks"`
	StagingBytes     int64 `json:"staging_bytes_in_use"`
}

// GetStats collects current storage counters.
func (s *Service) GetStats(ctx context.Context) (Stats, error) {
	st := Stats{StagingBytes: s.StagingBytesInUse()}
	if err := s.DB.QueryRow(ctx, `SELECT count(*) FROM buckets WHERE status = 'active'`).Scan(&st.Buckets); err != nil {
		return st, err
	}
	if err := s.DB.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE status = 'AVAILABLE'),
		       count(*) FILTER (WHERE status = 'DEGRADED'),
		       COALESCE(SUM(size) FILTER (WHERE status IN ('AVAILABLE', 'DEGRADED')), 0)
		FROM objects`).Scan(&st.Objects, &st.ObjectsDegraded, &st.LogicalBytes); err != nil {
		return st, err
	}
	if err := s.DB.QueryRow(ctx, `SELECT count(*) FROM upload_sessions WHERE status = 'ACTIVE'`).Scan(&st.UploadsActive); err != nil {
		return st, err
	}
	if err := s.DB.QueryRow(ctx, `
		SELECT count(*), count(*) FILTER (WHERE status IN ('missing', 'error'))
		FROM storage_channels`).Scan(&st.StorageChannels, &st.ChannelsMissing); err != nil {
		return st, err
	}
	if err := s.DB.QueryRow(ctx, `
		SELECT count(*), COALESCE(SUM(c.stored_size), 0)
		FROM object_chunks c
		JOIN objects o ON o.id = c.object_id
		WHERE o.status IN ('AVAILABLE', 'DEGRADED')`).Scan(&st.Chunks, &st.EstimatedBackend); err != nil {
		return st, err
	}
	return st, nil
}

var _ = pgx.ErrNoRows
