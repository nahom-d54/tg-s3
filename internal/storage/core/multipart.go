package core

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/nahom-d54/tg-s3/internal/jobs"
	"github.com/nahom-d54/tg-s3/internal/security"
	"github.com/nahom-d54/tg-s3/internal/storage/encryption"
)

// UploadSession is an active or finished S3 multipart upload session.
type UploadSession struct {
	ID           uuid.UUID           `json:"id"`
	BucketID     uuid.UUID           `json:"bucket_id"`
	BucketName   string              `json:"bucket"`
	Key          string              `json:"object_key"`
	UploadID     string              `json:"upload_id"`
	ContentType  string              `json:"content_type"`
	UserMetadata map[string]string   `json:"user_metadata,omitempty"`
	Encryption   encryption.Metadata `json:"encryption"`
	ExpectedSize int64               `json:"expected_size"`
	ReceivedSize int64               `json:"received_size"`
	Status       string              `json:"status"`
	ExpiresAt    time.Time           `json:"expires_at"`
	CreatedAt    time.Time           `json:"created_at"`
	UpdatedAt    time.Time           `json:"updated_at"`
}

// UploadPart is a completed uploaded part.
type UploadPart struct {
	ID                uuid.UUID `json:"id"`
	PartNumber        int       `json:"part_number"`
	Size              int64     `json:"size"`
	ETag              string    `json:"etag"`
	ChecksumAlgorithm string    `json:"checksum_algorithm"`
	Checksum          string    `json:"checksum"`
	Status            string    `json:"status"`
	LastModified      time.Time `json:"last_modified"`
}

// CompletedPart is one entry in a CompleteMultipartUpload request.
type CompletedPart struct {
	PartNumber int
	ETag       string
}

// MultipartUploadSummary is one entry for ListMultipartUploads.
type MultipartUploadSummary struct {
	Key       string    `json:"key"`
	UploadID  string    `json:"upload_id"`
	Initiated time.Time `json:"initiated"`
}

// CreateMultipartUpload creates a multipart upload session.
func (s *Service) CreateMultipartUpload(ctx context.Context, bucketName, key, contentType string, metadata map[string]string) (UploadSession, error) {
	if err := validateObjectKey(key); err != nil {
		return UploadSession{}, err
	}
	paused, err := s.UploadsPaused(ctx)
	if err != nil {
		return UploadSession{}, err
	}
	if paused {
		return UploadSession{}, ErrUploadsPaused
	}
	bucket, err := s.GetBucket(ctx, bucketName)
	if err != nil {
		return UploadSession{}, err
	}
	if _, err := s.ensureBucketChannel(ctx, bucket); err != nil {
		return UploadSession{}, err
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	if metadata == nil {
		metadata = map[string]string{}
	}
	oc, err := s.Keyring.NewObjectCrypto()
	if err != nil {
		return UploadSession{}, err
	}
	encMeta, err := json.Marshal(oc.Meta)
	if err != nil {
		return UploadSession{}, err
	}
	userMetaRaw, err := marshalJSONOrEmpty(metadata)
	if err != nil {
		return UploadSession{}, err
	}
	uploadID, err := security.GenerateToken(24)
	if err != nil {
		return UploadSession{}, err
	}
	expiresAt := time.Now().UTC().Add(s.UploadSessionTTL)
	id := uuid.New()
	row := s.DB.QueryRow(ctx, `
		INSERT INTO upload_sessions (
			id, bucket_id, object_key, s3_upload_id, content_type, user_metadata,
			encryption_metadata, status, expires_at
		) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, 'ACTIVE', $8)
		RETURNING id, bucket_id, $9::text, object_key, s3_upload_id, content_type, user_metadata,
		          encryption_metadata, expected_size, received_size, status, expires_at, created_at, updated_at`,
		id, bucket.ID, key, uploadID, contentType, userMetaRaw, string(encMeta), expiresAt, bucketName)
	sess, err := scanUploadSession(row)
	if err != nil {
		return UploadSession{}, fmt.Errorf("create multipart upload: %w", err)
	}
	return sess, nil
}

func scanUploadSession(row pgx.Row) (UploadSession, error) {
	var sess UploadSession
	var userRaw, encRaw []byte
	err := row.Scan(&sess.ID, &sess.BucketID, &sess.BucketName, &sess.Key, &sess.UploadID,
		&sess.ContentType, &userRaw, &encRaw, &sess.ExpectedSize, &sess.ReceivedSize, &sess.Status,
		&sess.ExpiresAt, &sess.CreatedAt, &sess.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return UploadSession{}, ErrNoSuchUpload
	}
	if err != nil {
		return UploadSession{}, err
	}
	if len(userRaw) > 0 {
		if err := json.Unmarshal(userRaw, &sess.UserMetadata); err != nil {
			return UploadSession{}, fmt.Errorf("session user metadata: %w", err)
		}
	}
	meta, err := encryption.UnmarshalMetadata(encRaw)
	if err != nil {
		return UploadSession{}, fmt.Errorf("session encryption metadata: %w", err)
	}
	sess.Encryption = meta
	return sess, nil
}

const sessionSelect = `SELECT s.id, s.bucket_id, b.name, s.object_key, s.s3_upload_id, s.content_type,
	s.user_metadata, s.encryption_metadata, s.expected_size, s.received_size, s.status, s.expires_at,
	s.created_at, s.updated_at
	FROM upload_sessions s JOIN buckets b ON b.id = s.bucket_id `

func (s *Service) loadSessionByUploadID(ctx context.Context, q q, uploadID string, forUpdate bool) (UploadSession, error) {
	lock := ""
	if forUpdate {
		lock = " FOR UPDATE OF s"
	}
	return scanUploadSession(q.QueryRow(ctx, sessionSelect+`WHERE s.s3_upload_id = $1`+lock, uploadID))
}

func (s *Service) expireSession(sessionID uuid.UUID) {
	bg, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tag, err := s.DB.Exec(bg, `
		UPDATE upload_sessions SET status = 'EXPIRED', updated_at = now()
		WHERE id = $1 AND status = 'ACTIVE'`, sessionID)
	if err != nil || tag.RowsAffected() == 0 {
		return
	}
	payload := struct {
		UploadSessionID string `json:"upload_session_id"`
	}{UploadSessionID: sessionID.String()}
	_ = s.Jobs.Enqueue(bg, jobs.TypeCleanupUploadSession, payload, "cleanup_upload_session:"+sessionID.String(), 5)
}

type pendingPartChunk struct {
	ChunkIndex        int
	ByteOffset        int64
	PlaintextSize     int64
	StoredSize        int64
	Checksum          string
	StorageChannelID  uuid.UUID
	BackendObjectRef  string
	TelegramMessageID *int64
	Nonce             []byte
	AAD               []byte
	Channel           StorageChannel
}

func (p pendingPartChunk) locator(backendName string) ChunkLocator {
	return ChunkLocator{
		Backend:           backendName,
		ChannelRef:        p.Channel.BackendRef,
		ChannelAccountRef: p.Channel.BackendAccountRef,
		ChannelMetadata:   p.Channel.Metadata,
		BackendObjectRef:  p.BackendObjectRef,
		StoredSize:        p.StoredSize,
	}
}

// UploadPart streams, chunks, encrypts, uploads, and records one multipart part.
func (s *Service) UploadPart(ctx context.Context, bucketName, key, uploadID string, partNumber int, body io.Reader, contentLength int64, contentMD5 []byte) (UploadPart, error) {
	if partNumber < 1 || partNumber > s.MaxParts || partNumber > 10000 {
		return UploadPart{}, fmt.Errorf("%w: part number %d out of range", ErrInvalidArgument, partNumber)
	}
	if contentLength > s.MaxPartSize || contentLength > s.MaxObjectSize {
		return UploadPart{}, ErrEntityTooLarge
	}
	bucket, err := s.GetBucket(ctx, bucketName)
	if err != nil {
		return UploadPart{}, err
	}
	sess, err := s.loadSessionByUploadID(ctx, s.DB, uploadID, false)
	if err != nil {
		return UploadPart{}, err
	}
	if sess.BucketID != bucket.ID || sess.Key != key {
		return UploadPart{}, ErrNoSuchUpload
	}
	if sess.Status != "ACTIVE" {
		return UploadPart{}, ErrNoSuchUpload
	}
	if time.Now().UTC().After(sess.ExpiresAt) {
		s.expireSession(sess.ID)
		return UploadPart{}, ErrNoSuchUpload
	}
	channel, err := s.ensureBucketChannel(ctx, bucket)
	if err != nil {
		return UploadPart{}, err
	}
	oc, err := s.Keyring.ObjectCryptoFromMetadata(sess.Encryption)
	if err != nil {
		return UploadPart{}, fmt.Errorf("open upload session encryption: %w", err)
	}

	md5Hash := md5.New()
	shaHash := sha256.New()
	var chunks []pendingPartChunk
	var total int64
	cleanupUploaded := func() {
		if len(chunks) == 0 {
			return
		}
		locators := make([]ChunkLocator, 0, len(chunks))
		for _, c := range chunks {
			locators = append(locators, c.locator(s.BackendName))
		}
		payload := struct {
			Chunks []ChunkLocator `json:"chunks"`
		}{Chunks: locators}
		bg, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = s.Jobs.Enqueue(bg, jobs.TypeDeleteChunkRefs, payload,
			fmt.Sprintf("delete_chunk_refs:upload:%s:%d:%s", sess.ID, partNumber, uuid.NewString()), 5)
	}

	_, _, procErr := processBody(ctx, body, s.ChunkSize, func(ctx context.Context, idx int, data []byte) error {
		if total+int64(len(data)) > s.MaxPartSize || total+int64(len(data)) > s.MaxObjectSize {
			return ErrEntityTooLarge
		}
		md5Hash.Write(data)
		shaHash.Write(data)
		chunkDigest := sha256Hex(data)
		aad := partChunkAAD(sess.ID, partNumber, idx)
		stored, err := s.uploadChunk(
			ctx,
			fmt.Sprintf("upload:%s:part:%d:chunk:%d:%s", sess.ID, partNumber, idx, chunkDigest[:16]),
			fmt.Sprintf("part-%05d-%04d", partNumber, idx),
			channel,
			oc,
			aad,
			data,
			func(attempt int, err error) {
				s.Logger.Warn("retrying part chunk upload",
					"upload_id", sess.ID.String(), "part_number", partNumber, "chunk_index", idx,
					"attempt", attempt, "error", truncateError(err, 200))
			},
		)
		if err != nil {
			return err
		}
		chunks = append(chunks, pendingPartChunk{
			ChunkIndex:        idx,
			ByteOffset:        total,
			PlaintextSize:     int64(len(data)),
			StoredSize:        stored.StoredSize,
			Checksum:          stored.Checksum,
			StorageChannelID:  channel.ID,
			BackendObjectRef:  stored.BackendObjectRef,
			TelegramMessageID: stored.TelegramMessageID,
			Nonce:             stored.Nonce,
			AAD:               stored.AAD,
			Channel:           channel,
		})
		total += int64(len(data))
		return nil
	})
	if procErr != nil {
		cleanupUploaded()
		return UploadPart{}, procErr
	}
	if contentLength >= 0 && total != contentLength {
		cleanupUploaded()
		return UploadPart{}, fmt.Errorf("%w: part size %d does not match content-length %d", ErrIncompleteBody, total, contentLength)
	}
	md5Sum := md5Hash.Sum(nil)
	if len(contentMD5) > 0 && !equalBytes(contentMD5, md5Sum) {
		cleanupUploaded()
		return UploadPart{}, ErrBadDigest
	}
	etag := hex.EncodeToString(md5Sum)
	shaHex := hex.EncodeToString(shaHash.Sum(nil))

	partID := uuid.New()
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		cleanupUploaded()
		return UploadPart{}, err
	}
	defer tx.Rollback(ctx)

	var sessStatus string
	var expiresAt time.Time
	if err := tx.QueryRow(ctx, `SELECT status, expires_at FROM upload_sessions WHERE id = $1 FOR UPDATE`, sess.ID).Scan(&sessStatus, &expiresAt); err != nil {
		cleanupUploaded()
		return UploadPart{}, err
	}
	if sessStatus != "ACTIVE" {
		cleanupUploaded()
		return UploadPart{}, ErrNoSuchUpload
	}
	if time.Now().UTC().After(expiresAt) {
		_ = tx.Rollback(ctx)
		s.expireSession(sess.ID)
		cleanupUploaded()
		return UploadPart{}, ErrNoSuchUpload
	}

	// Replace any previous upload of this part number and schedule cleanup of its chunks.
	var oldPartID uuid.UUID
	err = tx.QueryRow(ctx, `
		SELECT id FROM upload_parts WHERE upload_session_id = $1 AND part_number = $2 FOR UPDATE`,
		sess.ID, partNumber).Scan(&oldPartID)
	existed := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		cleanupUploaded()
		return UploadPart{}, err
	}
	if existed {
		oldLocators, err := loadPartLocators(ctx, tx, oldPartID)
		if err != nil {
			cleanupUploaded()
			return UploadPart{}, err
		}
		if len(oldLocators) > 0 {
			payload := struct {
				Chunks []ChunkLocator `json:"chunks"`
			}{Chunks: oldLocators}
			if err := s.Jobs.EnqueueTx(ctx, tx, jobs.TypeDeleteChunkRefs, payload,
				fmt.Sprintf("delete_chunk_refs:upload:%s:part:%d:%s", sess.ID, partNumber, uuid.NewString()), 5); err != nil {
				cleanupUploaded()
				return UploadPart{}, err
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM upload_parts WHERE id = $1`, oldPartID); err != nil {
			cleanupUploaded()
			return UploadPart{}, err
		}
	}

	var otherSize int64
	if err := tx.QueryRow(ctx, `
		SELECT COALESCE(SUM(size), 0) FROM upload_parts WHERE upload_session_id = $1`, sess.ID).Scan(&otherSize); err != nil {
		cleanupUploaded()
		return UploadPart{}, err
	}
	if otherSize+total > s.MaxObjectSize {
		cleanupUploaded()
		return UploadPart{}, ErrEntityTooLarge
	}

	var createdAt, updatedAt time.Time
	if err := tx.QueryRow(ctx, `
		INSERT INTO upload_parts (id, upload_session_id, part_number, size, etag, checksum_algorithm, checksum, status)
		VALUES ($1, $2, $3, $4, $5, 'sha256', $6, 'COMPLETED')
		RETURNING created_at, updated_at`,
		partID, sess.ID, partNumber, total, etag, shaHex).Scan(&createdAt, &updatedAt); err != nil {
		cleanupUploaded()
		return UploadPart{}, err
	}
	for _, ch := range chunks {
		if _, err := tx.Exec(ctx, `
			INSERT INTO upload_part_chunks (
				upload_part_id, chunk_index, byte_offset, plaintext_size, stored_size, checksum,
				storage_channel_id, backend_object_ref, telegram_message_id, encryption_nonce,
				encryption_aad, status
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'STORED')`,
			partID, ch.ChunkIndex, ch.ByteOffset, ch.PlaintextSize, ch.StoredSize, ch.Checksum,
			ch.StorageChannelID, ch.BackendObjectRef, ch.TelegramMessageID, ch.Nonce, ch.AAD); err != nil {
			cleanupUploaded()
			return UploadPart{}, err
		}
	}
	if _, err := tx.Exec(ctx, `
		UPDATE upload_sessions SET received_size = $2, updated_at = now() WHERE id = $1`,
		sess.ID, otherSize+total); err != nil {
		cleanupUploaded()
		return UploadPart{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		cleanupUploaded()
		return UploadPart{}, err
	}
	return UploadPart{
		ID:                partID,
		PartNumber:        partNumber,
		Size:              total,
		ETag:              etag,
		ChecksumAlgorithm: "sha256",
		Checksum:          shaHex,
		Status:            "COMPLETED",
		LastModified:      updatedAt,
	}, nil
}

func loadPartLocators(ctx context.Context, q q, partID uuid.UUID) ([]ChunkLocator, error) {
	rows, err := q.Query(ctx, `
		SELECT sc.backend, sc.backend_ref, COALESCE(sc.backend_account_ref, ''), sc.metadata,
		       c.backend_object_ref, c.stored_size
		FROM upload_part_chunks c
		JOIN storage_channels sc ON sc.id = c.storage_channel_id
		WHERE c.upload_part_id = $1
		ORDER BY c.chunk_index`, partID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ChunkLocator
	for rows.Next() {
		var l ChunkLocator
		var metaRaw []byte
		if err := rows.Scan(&l.Backend, &l.ChannelRef, &l.ChannelAccountRef, &metaRaw, &l.BackendObjectRef, &l.StoredSize); err != nil {
			return nil, err
		}
		if len(metaRaw) > 0 {
			if err := json.Unmarshal(metaRaw, &l.ChannelMetadata); err != nil {
				return nil, err
			}
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// CompleteMultipartUpload validates uploaded parts and atomically commits an
// object manifest that references the already-stored chunks.
func (s *Service) CompleteMultipartUpload(ctx context.Context, bucketName, key, uploadID string, requested []CompletedPart) (Object, error) {
	if len(requested) == 0 {
		return Object{}, &InvalidPartError{Reason: "at least one part is required"}
	}
	if len(requested) > s.MaxParts {
		return Object{}, &InvalidPartError{Reason: "too many parts"}
	}
	for i := 1; i < len(requested); i++ {
		if requested[i].PartNumber <= requested[i-1].PartNumber {
			return Object{}, &InvalidPartError{PartNumber: requested[i].PartNumber, Reason: "parts must be listed in ascending order"}
		}
	}
	bucket, err := s.GetBucket(ctx, bucketName)
	if err != nil {
		return Object{}, err
	}
	sess, err := s.loadSessionByUploadID(ctx, s.DB, uploadID, false)
	if err != nil {
		return Object{}, err
	}
	if sess.BucketID != bucket.ID || sess.Key != key {
		return Object{}, ErrNoSuchUpload
	}
	if sess.Status != "ACTIVE" {
		return Object{}, ErrNoSuchUpload
	}

	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return Object{}, err
	}
	defer tx.Rollback(ctx)

	commitLock := "tg-s3:obj-commit:" + bucket.ID.String() + ":" + key
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, commitLock); err != nil {
		return Object{}, err
	}
	genLock := "tg-s3:obj-gen:" + bucket.ID.String() + ":" + key
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, genLock); err != nil {
		return Object{}, err
	}

	var sessStatus string
	var expiresAt time.Time
	if err := tx.QueryRow(ctx, `SELECT status, expires_at FROM upload_sessions WHERE id = $1 FOR UPDATE`, sess.ID).Scan(&sessStatus, &expiresAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Object{}, ErrNoSuchUpload
		}
		return Object{}, err
	}
	if sessStatus != "ACTIVE" {
		return Object{}, ErrNoSuchUpload
	}
	if time.Now().UTC().After(expiresAt) {
		_ = tx.Rollback(ctx)
		s.expireSession(sess.ID)
		return Object{}, ErrNoSuchUpload
	}

	type partData struct {
		UploadPart
		Chunks []Chunk
	}
	parts := map[int]*partData{}
	partRows, err := tx.Query(ctx, `
		SELECT id, part_number, size, etag, checksum_algorithm, checksum, status, updated_at
		FROM upload_parts WHERE upload_session_id = $1 ORDER BY part_number`, sess.ID)
	if err != nil {
		return Object{}, err
	}
	for partRows.Next() {
		var p partData
		if err := partRows.Scan(&p.ID, &p.PartNumber, &p.Size, &p.ETag, &p.ChecksumAlgorithm, &p.Checksum, &p.Status, &p.LastModified); err != nil {
			partRows.Close()
			return Object{}, err
		}
		parts[p.PartNumber] = &p
	}
	if err := partRows.Err(); err != nil {
		partRows.Close()
		return Object{}, err
	}
	partRows.Close()

	chunkRows, err := tx.Query(ctx, `
		SELECT p.part_number, c.chunk_index, c.byte_offset, c.plaintext_size, c.stored_size, c.checksum,
		       c.storage_channel_id, c.backend_object_ref, c.telegram_message_id, c.encryption_nonce,
		       c.encryption_aad, c.status, sc.backend, sc.backend_ref, COALESCE(sc.backend_account_ref, ''), sc.metadata
		FROM upload_part_chunks c
		JOIN upload_parts p ON p.id = c.upload_part_id
		JOIN storage_channels sc ON sc.id = c.storage_channel_id
		WHERE p.upload_session_id = $1
		ORDER BY p.part_number, c.chunk_index`, sess.ID)
	if err != nil {
		return Object{}, err
	}
	for chunkRows.Next() {
		var partNumber int
		var c Chunk
		var metaRaw []byte
		if err := chunkRows.Scan(&partNumber, &c.ChunkIndex, &c.ByteOffset, &c.PlaintextSize, &c.StoredSize,
			&c.Checksum, &c.StorageChannelID, &c.BackendObjectRef, &c.TelegramMessageID, &c.EncryptionNonce,
			&c.EncryptionAAD, &c.Status, &c.BackendName, &c.ChannelRef, &c.ChannelAccountRef, &metaRaw); err != nil {
			chunkRows.Close()
			return Object{}, err
		}
		if len(metaRaw) > 0 {
			if err := json.Unmarshal(metaRaw, &c.ChannelMetadata); err != nil {
				chunkRows.Close()
				return Object{}, err
			}
		}
		p := parts[partNumber]
		if p == nil {
			continue
		}
		p.Chunks = append(p.Chunks, c)
	}
	if err := chunkRows.Err(); err != nil {
		chunkRows.Close()
		return Object{}, err
	}
	chunkRows.Close()

	selected := map[int]bool{}
	newObjectID := uuid.New()
	var finalChunks []Chunk
	var totalSize int64
	etagHasher := md5.New()
	manifestChecksum := sha256.New()
	for i, req := range requested {
		if _, ok := parts[req.PartNumber]; !ok {
			return Object{}, &InvalidPartError{PartNumber: req.PartNumber, Reason: "part has not been uploaded"}
		}
		p := parts[req.PartNumber]
		if normalizeETag(req.ETag) != normalizeETag(p.ETag) || normalizeETag(req.ETag) == "" {
			return Object{}, &InvalidPartError{PartNumber: req.PartNumber, Reason: "etag does not match uploaded part"}
		}
		if i < len(requested)-1 && p.Size < s.MinPartSize {
			return Object{}, &EntityTooSmallError{PartNumber: p.PartNumber, Size: p.Size, MinSize: s.MinPartSize}
		}
		partMD5, err := hex.DecodeString(normalizeETag(p.ETag))
		if err != nil || len(partMD5) != md5.Size {
			return Object{}, fmt.Errorf("part %d has invalid stored etag", p.PartNumber)
		}
		etagHasher.Write(partMD5)
		var chunkPlain int64
		for _, c := range p.Chunks {
			c.ObjectID = newObjectID
			c.ChunkIndex = len(finalChunks)
			c.ByteOffset = totalSize + chunkPlain
			finalChunks = append(finalChunks, c)
			chunkPlain += c.PlaintextSize
			digest, err := hex.DecodeString(c.Checksum)
			if err != nil || len(digest) != sha256.Size {
				return Object{}, fmt.Errorf("part %d chunk has invalid checksum", p.PartNumber)
			}
			manifestChecksum.Write(digest)
		}
		if chunkPlain != p.Size {
			return Object{}, fmt.Errorf("part %d chunk sizes sum to %d, expected %d", p.PartNumber, chunkPlain, p.Size)
		}
		totalSize += p.Size
		if totalSize > s.MaxObjectSize {
			return Object{}, ErrEntityTooLarge
		}
		selected[req.PartNumber] = true
	}
	n := len(requested)
	finalETag := hex.EncodeToString(etagHasher.Sum(nil)) + fmt.Sprintf("-%d", n)
	compositeChecksum := hex.EncodeToString(manifestChecksum.Sum(nil))

	// Parts that were uploaded but not listed are discarded during completion.
	var unselectedLocators []ChunkLocator
	for number, p := range parts {
		if selected[number] {
			continue
		}
		for _, c := range p.Chunks {
			unselectedLocators = append(unselectedLocators, c.locator())
		}
	}
	if len(unselectedLocators) > 0 {
		payload := struct {
			Chunks []ChunkLocator `json:"chunks"`
		}{Chunks: unselectedLocators}
		if err := s.Jobs.EnqueueTx(ctx, tx, jobs.TypeDeleteChunkRefs, payload,
			fmt.Sprintf("delete_chunk_refs:upload:%s:unselected:%s", sess.ID, uuid.NewString()), 5); err != nil {
			return Object{}, err
		}
	}

	var generation int64
	if err := tx.QueryRow(ctx, `
		SELECT COALESCE(MAX(generation), 0) + 1 FROM objects
		WHERE bucket_id = $1 AND object_key = $2`, bucket.ID, key).Scan(&generation); err != nil {
		return Object{}, err
	}
	encMetaRaw, err := json.Marshal(sess.Encryption)
	if err != nil {
		return Object{}, err
	}
	userMetaRaw, err := marshalJSONOrEmpty(sess.UserMetadata)
	if err != nil {
		return Object{}, err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO objects (
			id, bucket_id, object_key, generation, size, content_type, etag,
			checksum_algorithm, checksum, encryption_metadata, user_metadata, status
		) VALUES ($1, $2, $3, $4, $5, $6, $7, 'sha256-chunked', $8, $9::jsonb, $10::jsonb, 'COMMITTING')`,
		newObjectID, bucket.ID, key, generation, totalSize, sess.ContentType, finalETag,
		compositeChecksum, string(encMetaRaw), userMetaRaw); err != nil {
		return Object{}, err
	}

	var liveID uuid.UUID
	err = tx.QueryRow(ctx, `
		SELECT id FROM objects
		WHERE bucket_id = $1 AND object_key = $2 AND status IN ('AVAILABLE', 'DEGRADED')
		  AND id <> $3
		FOR UPDATE`, bucket.ID, key, newObjectID).Scan(&liveID)
	liveExists := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Object{}, err
	}
	if liveExists {
		if _, err := tx.Exec(ctx, `
			UPDATE objects SET status = 'SUPERSEDED', deleted_at = now(), updated_at = now() WHERE id = $1`, liveID); err != nil {
			return Object{}, err
		}
		if err := s.enqueueDeleteObjectTx(ctx, tx, liveID); err != nil {
			return Object{}, err
		}
	}
	if _, err := tx.Exec(ctx, `
		UPDATE objects SET status = 'AVAILABLE', last_error = NULL, updated_at = now() WHERE id = $1`, newObjectID); err != nil {
		return Object{}, err
	}
	for _, c := range finalChunks {
		if _, err := tx.Exec(ctx, `
			INSERT INTO object_chunks (
				object_id, chunk_index, byte_offset, plaintext_size, stored_size, checksum,
				storage_channel_id, backend_object_ref, telegram_message_id, encryption_nonce,
				encryption_aad, status
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'STORED')`,
			newObjectID, c.ChunkIndex, c.ByteOffset, c.PlaintextSize, c.StoredSize, c.Checksum,
			c.StorageChannelID, c.BackendObjectRef, c.TelegramMessageID, c.EncryptionNonce,
			c.EncryptionAAD); err != nil {
			return Object{}, err
		}
	}
	if _, err := tx.Exec(ctx, `
		UPDATE upload_sessions
		SET status = 'COMPLETED', completed_at = now(), received_size = $2, updated_at = now()
		WHERE id = $1`, sess.ID, totalSize); err != nil {
		return Object{}, err
	}
	// All part chunks now belong to the object manifest; remove staging rows.
	if _, err := tx.Exec(ctx, `DELETE FROM upload_parts WHERE upload_session_id = $1`, sess.ID); err != nil {
		return Object{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Object{}, err
	}
	return s.loadObjectByID(ctx, s.DB, newObjectID, true)
}

// AbortMultipartUpload aborts an active session and schedules chunk cleanup.
func (s *Service) AbortMultipartUpload(ctx context.Context, bucketName, key, uploadID string) error {
	bucket, err := s.GetBucket(ctx, bucketName)
	if err != nil {
		return err
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var sessionID uuid.UUID
	var status string
	var storedKey string
	err = tx.QueryRow(ctx, `
		SELECT id, status, object_key FROM upload_sessions
		WHERE s3_upload_id = $1 AND bucket_id = $2 FOR UPDATE`, uploadID, bucket.ID).Scan(&sessionID, &status, &storedKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNoSuchUpload
	}
	if err != nil {
		return err
	}
	if storedKey != key || status != "ACTIVE" {
		return ErrNoSuchUpload
	}
	if _, err := tx.Exec(ctx, `
		UPDATE upload_sessions SET status = 'ABORTED', updated_at = now() WHERE id = $1`, sessionID); err != nil {
		return err
	}
	payload := struct {
		UploadSessionID string `json:"upload_session_id"`
	}{UploadSessionID: sessionID.String()}
	if err := s.Jobs.EnqueueTx(ctx, tx, jobs.TypeCleanupUploadSession, payload,
		"cleanup_upload_session:"+sessionID.String(), 5); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ListParts lists uploaded parts for an active multipart upload.
func (s *Service) ListParts(ctx context.Context, bucketName, key, uploadID string, partNumberMarker, maxParts int) ([]UploadPart, bool, int, error) {
	bucket, err := s.GetBucket(ctx, bucketName)
	if err != nil {
		return nil, false, 0, err
	}
	sess, err := s.loadSessionByUploadID(ctx, s.DB, uploadID, false)
	if err != nil {
		return nil, false, 0, err
	}
	if sess.BucketID != bucket.ID || sess.Key != key || sess.Status != "ACTIVE" || time.Now().UTC().After(sess.ExpiresAt) {
		return nil, false, 0, ErrNoSuchUpload
	}
	if maxParts <= 0 || maxParts > 1000 {
		maxParts = 1000
	}
	rows, err := s.DB.Query(ctx, `
		SELECT id, part_number, size, etag, checksum_algorithm, checksum, status, updated_at
		FROM upload_parts
		WHERE upload_session_id = $1 AND part_number > $2
		ORDER BY part_number
		LIMIT $3`, sess.ID, partNumberMarker, maxParts+1)
	if err != nil {
		return nil, false, 0, err
	}
	defer rows.Close()
	var parts []UploadPart
	for rows.Next() {
		var p UploadPart
		if err := rows.Scan(&p.ID, &p.PartNumber, &p.Size, &p.ETag, &p.ChecksumAlgorithm, &p.Checksum, &p.Status, &p.LastModified); err != nil {
			return nil, false, 0, err
		}
		parts = append(parts, p)
	}
	if err := rows.Err(); err != nil {
		return nil, false, 0, err
	}
	truncated := len(parts) > maxParts
	nextMarker := 0
	if truncated {
		parts = parts[:maxParts]
		nextMarker = parts[len(parts)-1].PartNumber
	}
	return parts, truncated, nextMarker, nil
}

// ListMultipartUploads lists active upload sessions in a bucket.
func (s *Service) ListMultipartUploads(ctx context.Context, bucketName, prefix, keyMarker, uploadIDMarker string, maxUploads int) ([]MultipartUploadSummary, bool, string, string, error) {
	bucket, err := s.GetBucket(ctx, bucketName)
	if err != nil {
		return nil, false, "", "", err
	}
	if maxUploads <= 0 || maxUploads > 1000 {
		maxUploads = 1000
	}
	pattern := escapeLike(prefix) + "%"
	rows, err := s.DB.Query(ctx, `
		SELECT object_key, s3_upload_id, created_at
		FROM upload_sessions
		WHERE bucket_id = $1 AND status = 'ACTIVE' AND expires_at > now()
		  AND object_key LIKE $2 ESCAPE '\'
		  AND ($3 = '' OR object_key COLLATE "C" > $3 OR (object_key = $3 AND s3_upload_id > $4))
		ORDER BY object_key COLLATE "C", s3_upload_id
		LIMIT $5`, bucket.ID, pattern, keyMarker, uploadIDMarker, maxUploads+1)
	if err != nil {
		return nil, false, "", "", err
	}
	defer rows.Close()
	var out []MultipartUploadSummary
	for rows.Next() {
		var u MultipartUploadSummary
		if err := rows.Scan(&u.Key, &u.UploadID, &u.Initiated); err != nil {
			return nil, false, "", "", err
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, false, "", "", err
	}
	truncated := len(out) > maxUploads
	nextKey, nextUploadID := "", ""
	if truncated {
		out = out[:maxUploads]
		last := out[len(out)-1]
		nextKey, nextUploadID = last.Key, last.UploadID
	}
	return out, truncated, nextKey, nextUploadID, nil
}

// ExpireUploadSessions marks stale active sessions expired and enqueues cleanup.
func (s *Service) ExpireUploadSessions(ctx context.Context) (int, error) {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `
		UPDATE upload_sessions
		SET status = 'EXPIRED', updated_at = now()
		WHERE status = 'ACTIVE' AND expires_at < now()
		RETURNING id`)
	if err != nil {
		return 0, err
	}
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	for _, id := range ids {
		payload := struct {
			UploadSessionID string `json:"upload_session_id"`
		}{UploadSessionID: id.String()}
		if err := s.Jobs.EnqueueTx(ctx, tx, jobs.TypeCleanupUploadSession, payload,
			"cleanup_upload_session:"+id.String(), 5); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return len(ids), nil
}
