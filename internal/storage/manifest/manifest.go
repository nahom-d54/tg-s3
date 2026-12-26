// Package manifest defines the documented, versioned object manifest format
// used for backup, inspection, and independent recovery of object metadata.
package manifest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/nahom-d54/tg-s3/internal/storage/encryption"
)

// CurrentVersion is the manifest format version.
const CurrentVersion = 1

// Manifest is the authoritative mapping from a logical object to its physical
// backend chunks. It intentionally excludes credentials and session material.
type Manifest struct {
	ManifestVersion   int                 `json:"manifest_version"`
	ExportedAt        time.Time           `json:"exported_at"`
	ObjectID          string              `json:"object_id"`
	BucketID          string              `json:"bucket_id"`
	Bucket            string              `json:"bucket"`
	Key               string              `json:"object_key"`
	Generation        int64               `json:"generation"`
	Size              int64               `json:"size"`
	ContentType       string              `json:"content_type"`
	ETag              string              `json:"etag"`
	ChecksumAlgorithm string              `json:"checksum_algorithm"`
	Checksum          string              `json:"checksum"`
	Status            string              `json:"status"`
	Encryption        encryption.Metadata `json:"encryption"`
	UserMetadata      map[string]string   `json:"user_metadata,omitempty"`
	CreatedAt         time.Time           `json:"created_at"`
	UpdatedAt         time.Time           `json:"updated_at"`
	Chunks            []Chunk             `json:"chunks"`
}

// Chunk describes one physical chunk and how to locate/decrypt it.
type Chunk struct {
	ChunkIndex        int               `json:"chunk_index"`
	ByteOffset        int64             `json:"byte_offset"`
	PlaintextSize     int64             `json:"plaintext_size"`
	StoredSize        int64             `json:"stored_size"`
	Checksum          string            `json:"checksum_sha256"`
	Backend           string            `json:"backend"`
	ChannelRef        string            `json:"channel_ref"`
	ChannelAccountRef string            `json:"channel_account_ref,omitempty"`
	ChannelMetadata   map[string]string `json:"channel_metadata,omitempty"`
	BackendObjectRef  string            `json:"backend_object_ref"`
	TelegramMessageID *int64            `json:"telegram_message_id,omitempty"`
	EncryptionNonce   []byte            `json:"encryption_nonce,omitempty"`
	EncryptionAAD     []byte            `json:"encryption_aad,omitempty"`
	ChunkStatus       string            `json:"chunk_status"`
}

// Load reads live manifests (AVAILABLE or DEGRADED objects), optionally
// filtered by bucket name.
func Load(ctx context.Context, pool *pgxpool.Pool, bucketName string) ([]Manifest, error) {
	query := `
		SELECT o.id, o.bucket_id, b.name, o.object_key, o.generation, o.size, o.content_type,
		       o.etag, o.checksum_algorithm, o.checksum, o.encryption_metadata, o.user_metadata,
		       o.status, o.created_at, o.updated_at
		FROM objects o
		JOIN buckets b ON b.id = o.bucket_id
		WHERE o.status IN ('AVAILABLE', 'DEGRADED')`
	args := []any{}
	if bucketName != "" {
		query += ` AND lower(b.name) = lower($1)`
		args = append(args, bucketName)
	}
	query += ` ORDER BY b.name, o.object_key, o.generation`

	rows, err := pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	now := time.Now().UTC()
	var out []Manifest
	for rows.Next() {
		var m Manifest
		var encRaw, userMetaRaw []byte
		if err := rows.Scan(&m.ObjectID, &m.BucketID, &m.Bucket, &m.Key, &m.Generation, &m.Size,
			&m.ContentType, &m.ETag, &m.ChecksumAlgorithm, &m.Checksum, &encRaw, &userMetaRaw,
			&m.Status, &m.CreatedAt, &m.UpdatedAt); err != nil {
			return nil, err
		}
		m.ManifestVersion = CurrentVersion
		m.ExportedAt = now
		enc, err := encryption.UnmarshalMetadata(encRaw)
		if err != nil {
			return nil, fmt.Errorf("object %s: %w", m.ObjectID, err)
		}
		m.Encryption = enc
		if len(userMetaRaw) > 0 {
			if err := json.Unmarshal(userMetaRaw, &m.UserMetadata); err != nil {
				return nil, fmt.Errorf("object %s user metadata: %w", m.ObjectID, err)
			}
		}
		chunks, err := loadChunks(ctx, pool, m.ObjectID)
		if err != nil {
			return nil, err
		}
		m.Chunks = chunks
		out = append(out, m)
	}
	return out, rows.Err()
}

func loadChunks(ctx context.Context, pool *pgxpool.Pool, objectID string) ([]Chunk, error) {
	rows, err := pool.Query(ctx, `
		SELECT c.chunk_index, c.byte_offset, c.plaintext_size, c.stored_size, c.checksum,
		       sc.backend, sc.backend_ref, COALESCE(sc.backend_account_ref, ''), sc.metadata,
		       c.backend_object_ref, c.telegram_message_id, c.encryption_nonce, c.encryption_aad, c.status
		FROM object_chunks c
		JOIN storage_channels sc ON sc.id = c.storage_channel_id
		WHERE c.object_id = $1
		ORDER BY c.chunk_index`, objectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var chunks []Chunk
	for rows.Next() {
		var c Chunk
		var metaRaw []byte
		if err := rows.Scan(&c.ChunkIndex, &c.ByteOffset, &c.PlaintextSize, &c.StoredSize, &c.Checksum,
			&c.Backend, &c.ChannelRef, &c.ChannelAccountRef, &metaRaw, &c.BackendObjectRef,
			&c.TelegramMessageID, &c.EncryptionNonce, &c.EncryptionAAD, &c.ChunkStatus); err != nil {
			return nil, err
		}
		if len(metaRaw) > 0 {
			if err := json.Unmarshal(metaRaw, &c.ChannelMetadata); err != nil {
				return nil, fmt.Errorf("channel metadata: %w", err)
			}
		}
		chunks = append(chunks, c)
	}
	return chunks, rows.Err()
}

// WriteJSONL writes one manifest JSON document per line.
func WriteJSONL(w io.Writer, manifests []Manifest) error {
	enc := json.NewEncoder(w)
	for _, m := range manifests {
		if err := enc.Encode(m); err != nil {
			return err
		}
	}
	return nil
}
