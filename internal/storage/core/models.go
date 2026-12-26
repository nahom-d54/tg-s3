package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/nahom-d54/tg-s3/internal/storage/backend"
	"github.com/nahom-d54/tg-s3/internal/storage/encryption"
)

// Bucket is a logical S3 bucket.
type Bucket struct {
	ID          uuid.UUID  `json:"id"`
	OwnerUserID *uuid.UUID `json:"owner_user_id,omitempty"`
	Name        string     `json:"name"`
	Region      string     `json:"region"`
	Status      string     `json:"status"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// StorageChannel is a physical storage container registered in the database.
type StorageChannel struct {
	ID                uuid.UUID         `json:"id"`
	Backend           string            `json:"backend"`
	BackendRef        string            `json:"backend_ref"`
	BackendAccountRef string            `json:"backend_account_ref,omitempty"`
	Metadata          map[string]string `json:"metadata,omitempty"`
	Purpose           string            `json:"purpose"`
	Status            string            `json:"status"`
	CreatedAt         time.Time         `json:"created_at"`
	UpdatedAt         time.Time         `json:"updated_at"`
	LastHealthCheckAt *time.Time        `json:"last_health_check_at,omitempty"`
	LastError         string            `json:"last_error,omitempty"`
}

func (c StorageChannel) asBackendChannel() backend.Channel {
	meta := make(map[string]string, len(c.Metadata))
	for k, v := range c.Metadata {
		meta[k] = v
	}
	return backend.Channel{
		Ref:        c.BackendRef,
		AccountRef: c.BackendAccountRef,
		Metadata:   meta,
	}
}

// Chunk is one stored application-level chunk joined with its channel info.
type Chunk struct {
	ID                uuid.UUID `json:"id"`
	ObjectID          uuid.UUID `json:"-"`
	ChunkIndex        int       `json:"chunk_index"`
	ByteOffset        int64     `json:"byte_offset"`
	PlaintextSize     int64     `json:"plaintext_size"`
	StoredSize        int64     `json:"stored_size"`
	Checksum          string    `json:"checksum"`
	StorageChannelID  uuid.UUID `json:"storage_channel_id"`
	BackendObjectRef  string    `json:"backend_object_ref"`
	TelegramMessageID *int64    `json:"telegram_message_id,omitempty"`
	EncryptionNonce   []byte    `json:"encryption_nonce,omitempty"`
	EncryptionAAD     []byte    `json:"encryption_aad,omitempty"`
	Status            string    `json:"status"`

	BackendName       string            `json:"backend"`
	ChannelRef        string            `json:"channel_ref"`
	ChannelAccountRef string            `json:"channel_account_ref,omitempty"`
	ChannelMetadata   map[string]string `json:"channel_metadata,omitempty"`
}

func (c Chunk) backendReference() backend.Reference {
	return backend.Reference{
		Channel:    c.ChannelRef,
		AccountRef: c.ChannelAccountRef,
		Metadata:   c.ChannelMetadata,
		Object:     c.BackendObjectRef,
		Size:       c.StoredSize,
	}
}

// ChunkLocator is a self-contained backend locator used by cleanup jobs.
type ChunkLocator struct {
	Backend           string            `json:"backend"`
	ChannelRef        string            `json:"channel_ref"`
	ChannelAccountRef string            `json:"channel_account_ref,omitempty"`
	ChannelMetadata   map[string]string `json:"channel_metadata,omitempty"`
	BackendObjectRef  string            `json:"backend_object_ref"`
	StoredSize        int64             `json:"stored_size,omitempty"`
}

func (c Chunk) locator() ChunkLocator {
	return ChunkLocator{
		Backend:           c.BackendName,
		ChannelRef:        c.ChannelRef,
		ChannelAccountRef: c.ChannelAccountRef,
		ChannelMetadata:   c.ChannelMetadata,
		BackendObjectRef:  c.BackendObjectRef,
		StoredSize:        c.StoredSize,
	}
}

// Object is a committed or in-progress logical object and its manifest chunks.
type Object struct {
	ID                uuid.UUID           `json:"id"`
	BucketID          uuid.UUID           `json:"bucket_id"`
	BucketName        string              `json:"bucket"`
	Key               string              `json:"object_key"`
	Generation        int64               `json:"generation"`
	Size              int64               `json:"size"`
	ContentType       string              `json:"content_type"`
	ETag              string              `json:"etag"`
	ChecksumAlgorithm string              `json:"checksum_algorithm"`
	Checksum          string              `json:"checksum"`
	Encryption        encryption.Metadata `json:"encryption"`
	UserMetadata      map[string]string   `json:"user_metadata,omitempty"`
	Status            string              `json:"status"`
	LastError         string              `json:"last_error,omitempty"`
	CreatedAt         time.Time           `json:"created_at"`
	UpdatedAt         time.Time           `json:"updated_at"`
	Chunks            []Chunk             `json:"chunks,omitempty"`
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func metadataMap(raw []byte) (map[string]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func marshalJSONOrEmpty(v any) (string, error) {
	if v == nil {
		return "{}", nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	if len(raw) == 0 || string(raw) == "null" {
		return "{}", nil
	}
	return string(raw), nil
}

const bucketColumns = `id, COALESCE(owner_user_id::text, ''), name, region, status, created_at, updated_at`

func scanBucket(row pgx.Row) (Bucket, error) {
	var b Bucket
	var owner string
	err := row.Scan(&b.ID, &owner, &b.Name, &b.Region, &b.Status, &b.CreatedAt, &b.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Bucket{}, ErrBucketNotFound
	}
	if err != nil {
		return Bucket{}, err
	}
	if owner != "" {
		id, err := uuid.Parse(owner)
		if err != nil {
			return Bucket{}, fmt.Errorf("invalid owner uuid %q: %w", owner, err)
		}
		b.OwnerUserID = &id
	}
	return b, nil
}

const storageChannelColumns = `sc.id, sc.backend, sc.backend_ref, COALESCE(sc.backend_account_ref, ''),
	sc.metadata, sc.purpose, sc.status, sc.created_at, sc.updated_at, sc.last_health_check_at,
	COALESCE(sc.last_error, '')`

func scanStorageChannel(row pgx.Row) (StorageChannel, error) {
	var c StorageChannel
	var metaRaw []byte
	err := row.Scan(&c.ID, &c.Backend, &c.BackendRef, &c.BackendAccountRef, &metaRaw, &c.Purpose,
		&c.Status, &c.CreatedAt, &c.UpdatedAt, &c.LastHealthCheckAt, &c.LastError)
	if err != nil {
		return StorageChannel{}, err
	}
	if len(metaRaw) > 0 {
		if err := json.Unmarshal(metaRaw, &c.Metadata); err != nil {
			return StorageChannel{}, fmt.Errorf("storage channel metadata: %w", err)
		}
	}
	return c, nil
}

const objectColumns = `o.id, o.bucket_id, b.name, o.object_key, o.generation, o.size, o.content_type,
	o.etag, o.checksum_algorithm, o.checksum, o.encryption_metadata, o.user_metadata, o.status,
	COALESCE(o.last_error, ''), o.created_at, o.updated_at`

func scanObject(row pgx.Row) (Object, error) {
	var o Object
	var encRaw, userRaw []byte
	err := row.Scan(&o.ID, &o.BucketID, &o.BucketName, &o.Key, &o.Generation, &o.Size, &o.ContentType,
		&o.ETag, &o.ChecksumAlgorithm, &o.Checksum, &encRaw, &userRaw, &o.Status, &o.LastError,
		&o.CreatedAt, &o.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Object{}, ErrObjectNotFound
	}
	if err != nil {
		return Object{}, err
	}
	enc, err := encryption.UnmarshalMetadata(encRaw)
	if err != nil {
		return Object{}, fmt.Errorf("object encryption metadata: %w", err)
	}
	o.Encryption = enc
	if len(userRaw) > 0 {
		if err := json.Unmarshal(userRaw, &o.UserMetadata); err != nil {
			return Object{}, fmt.Errorf("object user metadata: %w", err)
		}
	}
	return o, nil
}

const chunkSelect = `SELECT c.id, c.object_id, c.chunk_index, c.byte_offset, c.plaintext_size, c.stored_size,
	c.checksum, c.storage_channel_id, c.backend_object_ref, c.telegram_message_id, c.encryption_nonce,
	c.encryption_aad, c.status, sc.backend, sc.backend_ref, COALESCE(sc.backend_account_ref, ''), sc.metadata
	FROM object_chunks c
	JOIN storage_channels sc ON sc.id = c.storage_channel_id`

func loadChunks(ctx context.Context, q q, objectID uuid.UUID) ([]Chunk, error) {
	rows, err := q.Query(ctx, chunkSelect+` WHERE c.object_id = $1 ORDER BY c.chunk_index`, objectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var chunks []Chunk
	for rows.Next() {
		var c Chunk
		var metaRaw []byte
		if err := rows.Scan(&c.ID, &c.ObjectID, &c.ChunkIndex, &c.ByteOffset, &c.PlaintextSize,
			&c.StoredSize, &c.Checksum, &c.StorageChannelID, &c.BackendObjectRef, &c.TelegramMessageID,
			&c.EncryptionNonce, &c.EncryptionAAD, &c.Status, &c.BackendName, &c.ChannelRef,
			&c.ChannelAccountRef, &metaRaw); err != nil {
			return nil, err
		}
		if len(metaRaw) > 0 {
			if err := json.Unmarshal(metaRaw, &c.ChannelMetadata); err != nil {
				return nil, fmt.Errorf("chunk channel metadata: %w", err)
			}
		}
		chunks = append(chunks, c)
	}
	return chunks, rows.Err()
}
