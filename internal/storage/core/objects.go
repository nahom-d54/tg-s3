package core

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/nahom-d54/tg-s3/internal/jobs"
	"github.com/nahom-d54/tg-s3/internal/storage/backend"
)

// PutInput describes a single-request PutObject upload.
type PutInput struct {
	BucketName      string
	Key             string
	Body            io.Reader
	ContentLength   int64
	ContentType     string
	UserMetadata    map[string]string
	ContentMD5      []byte
	IfNoneMatchStar bool
	IfMatch         string
}

// PutObject streams, chunks, encrypts (when enabled), uploads, verifies, and
// atomically commits an object. Failed replacements never disturb the
// previously available object.
func (s *Service) PutObject(ctx context.Context, in PutInput) (Object, error) {
	if err := validateObjectKey(in.Key); err != nil {
		return Object{}, err
	}
	if in.ContentLength > s.MaxObjectSize {
		return Object{}, ErrEntityTooLarge
	}
	paused, err := s.UploadsPaused(ctx)
	if err != nil {
		return Object{}, err
	}
	if paused {
		return Object{}, ErrUploadsPaused
	}
	bucket, err := s.GetBucket(ctx, in.BucketName)
	if err != nil {
		return Object{}, err
	}
	contentType := in.ContentType
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	if in.UserMetadata == nil {
		in.UserMetadata = map[string]string{}
	}

	// Early conditional check to avoid uploading bytes we already know will be rejected.
	if err := s.checkPutConditions(ctx, s.DB, bucket.ID, in.Key, in); err != nil {
		return Object{}, err
	}

	channel, err := s.ensureBucketChannel(ctx, bucket)
	if err != nil {
		return Object{}, err
	}
	oc, err := s.Keyring.NewObjectCrypto()
	if err != nil {
		return Object{}, err
	}
	encMetaRaw, err := marshalEncryptionMetadata(oc.Meta)
	if err != nil {
		return Object{}, err
	}
	userMetaRaw, err := marshalJSONOrEmpty(in.UserMetadata)
	if err != nil {
		return Object{}, err
	}

	objectID, _, err := s.reserveObject(ctx, bucket.ID, in.Key, contentType, encMetaRaw, userMetaRaw)
	if err != nil {
		return Object{}, err
	}

	// From this point on, any failure must clean up the partial object.
	abortAwareFail := func(cause error) {
		status := "FAILED"
		if ctx.Err() != nil {
			status = "ABORTED"
		}
		s.abandonObject(objectID, status, cause)
	}

	_ = s.setObjectStatus(ctx, objectID, "RECEIVING", "")
	md5Hash := md5.New()
	shaHash := sha256.New()
	var total int64
	chunkIndex := 0
	_, _, procErr := processBody(ctx, in.Body, s.ChunkSize, func(ctx context.Context, idx int, data []byte) error {
		if total+int64(len(data)) > s.MaxObjectSize {
			return ErrEntityTooLarge
		}
		if idx == 0 {
			if err := s.setObjectStatus(ctx, objectID, "UPLOADING", ""); err != nil {
				return err
			}
		}
		md5Hash.Write(data)
		shaHash.Write(data)
		aad := objectChunkAAD(objectID, idx)
		stored, err := s.uploadChunk(
			ctx,
			fmt.Sprintf("object:%s:chunk:%d", objectID, idx),
			fmt.Sprintf("chunk-%04d", idx),
			channel,
			oc,
			aad,
			data,
			func(attempt int, err error) {
				s.Logger.Warn("retrying chunk upload",
					"object_id", objectID.String(), "chunk_index", idx, "attempt", attempt,
					"error", truncateError(err, 200))
				if err := s.setObjectStatus(ctx, objectID, "RETRYING", truncateError(err, 500)); err != nil {
					s.Logger.Warn("update object retry status failed", "error", err.Error())
				}
				if err := s.setObjectStatus(ctx, objectID, "UPLOADING", ""); err != nil {
					s.Logger.Warn("update object upload status failed", "error", err.Error())
				}
			},
		)
		if err != nil {
			return err
		}
		if _, err := s.DB.Exec(ctx, `
			INSERT INTO object_chunks (
				object_id, chunk_index, byte_offset, plaintext_size, stored_size, checksum,
				storage_channel_id, backend_object_ref, telegram_message_id, encryption_nonce,
				encryption_aad, status
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'STORED')`,
			objectID, idx, total, len(data), stored.StoredSize, stored.Checksum, channel.ID,
			stored.BackendObjectRef, stored.TelegramMessageID, stored.Nonce, stored.AAD); err != nil {
			// Do not leak the uploaded chunk when the manifest row cannot be written.
			locator := ChunkLocator{
				Backend:           s.BackendName,
				ChannelRef:        channel.BackendRef,
				ChannelAccountRef: channel.BackendAccountRef,
				ChannelMetadata:   channel.Metadata,
				BackendObjectRef:  stored.BackendObjectRef,
				StoredSize:        stored.StoredSize,
			}
			_ = s.Jobs.Enqueue(context.Background(), jobs.TypeDeleteChunkRefs,
				struct {
					Chunks []ChunkLocator `json:"chunks"`
				}{Chunks: []ChunkLocator{locator}},
				fmt.Sprintf("delete_chunk_refs:%s:%d", objectID, idx), 5)
			return fmt.Errorf("persist chunk metadata: %w", err)
		}
		total += int64(len(data))
		chunkIndex++
		return nil
	})
	if procErr != nil {
		abortAwareFail(procErr)
		if errors.Is(procErr, ErrEntityTooLarge) || errors.Is(procErr, ErrStagingFull) {
			return Object{}, procErr
		}
		return Object{}, procErr
	}
	if in.ContentLength >= 0 && total != in.ContentLength {
		err := fmt.Errorf("%w: body size %d does not match content-length %d", ErrIncompleteBody, total, in.ContentLength)
		abortAwareFail(err)
		return Object{}, err
	}
	md5Sum := md5Hash.Sum(nil)
	if len(in.ContentMD5) > 0 && !equalBytes(in.ContentMD5, md5Sum) {
		abortAwareFail(ErrBadDigest)
		return Object{}, ErrBadDigest
	}
	if chunkIndex == 0 {
		_ = s.setObjectStatus(ctx, objectID, "UPLOADING", "")
	}

	etag := hex.EncodeToString(md5Sum)
	shaHex := hex.EncodeToString(shaHash.Sum(nil))

	if err := s.setObjectStatus(ctx, objectID, "VERIFYING", ""); err != nil {
		abortAwareFail(err)
		return Object{}, err
	}
	verifiedSize, err := s.verifyStagedObjectSize(ctx, objectID)
	if err != nil {
		abortAwareFail(err)
		return Object{}, err
	}
	if verifiedSize != total {
		err := fmt.Errorf("%w: chunk sizes sum to %d, expected %d", ErrChunkCorrupt, verifiedSize, total)
		abortAwareFail(err)
		return Object{}, err
	}
	if err := s.setObjectStatus(ctx, objectID, "COMMITTING", ""); err != nil {
		abortAwareFail(err)
		return Object{}, err
	}

	obj, err := s.commitPutObject(ctx, commitPutParams{
		ObjectID:    objectID,
		BucketID:    bucket.ID,
		Key:         in.Key,
		Size:        total,
		ContentType: contentType,
		ETag:        etag,
		ChecksumAlg: "sha256",
		Checksum:    shaHex,
		UserMetaRaw: userMetaRaw,
		Input:       in,
	})
	if err != nil {
		s.abandonObject(objectID, "FAILED", err)
		return Object{}, err
	}
	return obj, nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

func marshalEncryptionMetadata(meta interface{}) (string, error) {
	raw, err := json.Marshal(meta)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (s *Service) reserveObject(ctx context.Context, bucketID uuid.UUID, key, contentType, encMetaRaw, userMetaRaw string) (uuid.UUID, int64, error) {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return uuid.Nil, 0, err
	}
	defer tx.Rollback(ctx)
	lockKey := "tg-s3:obj-gen:" + bucketID.String() + ":" + key
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, lockKey); err != nil {
		return uuid.Nil, 0, err
	}
	var generation int64
	if err := tx.QueryRow(ctx, `
		SELECT COALESCE(MAX(generation), 0) + 1 FROM objects
		WHERE bucket_id = $1 AND object_key = $2`, bucketID, key).Scan(&generation); err != nil {
		return uuid.Nil, 0, err
	}
	id := uuid.New()
	if _, err := tx.Exec(ctx, `
		INSERT INTO objects (id, bucket_id, object_key, generation, content_type, encryption_metadata, user_metadata, status)
		VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, 'INITIATED')`,
		id, bucketID, key, generation, contentType, encMetaRaw, userMetaRaw); err != nil {
		return uuid.Nil, 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return uuid.Nil, 0, err
	}
	return id, generation, nil
}

func (s *Service) setObjectStatus(ctx context.Context, objectID uuid.UUID, status, lastErr string) error {
	_, err := s.DB.Exec(ctx, `
		UPDATE objects SET status = $2, last_error = NULLIF($3, ''), updated_at = now()
		WHERE id = $1`, objectID, status, lastErr)
	return err
}

func (s *Service) abandonObject(objectID uuid.UUID, status string, cause error) {
	bg, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := s.setObjectStatus(bg, objectID, status, truncateError(cause, 1000)); err != nil {
		s.Logger.Error("mark object failed", "object_id", objectID.String(), "error", err.Error())
	}
	payload := struct {
		ObjectID string `json:"object_id"`
	}{ObjectID: objectID.String()}
	if err := s.Jobs.Enqueue(bg, jobs.TypeDeleteObject, payload, "delete_object:"+objectID.String(), 5); err != nil {
		s.Logger.Error("enqueue failed object cleanup", "object_id", objectID.String(), "error", err.Error())
	}
}

func (s *Service) verifyStagedObjectSize(ctx context.Context, objectID uuid.UUID) (int64, error) {
	var total int64
	err := s.DB.QueryRow(ctx, `
		SELECT COALESCE(SUM(plaintext_size), 0) FROM object_chunks WHERE object_id = $1`, objectID).Scan(&total)
	return total, err
}

func (s *Service) checkPutConditions(ctx context.Context, q q, bucketID uuid.UUID, key string, in PutInput) error {
	if !in.IfNoneMatchStar && in.IfMatch == "" {
		return nil
	}
	var liveETag string
	err := q.QueryRow(ctx, `
		SELECT etag FROM objects
		WHERE bucket_id = $1 AND object_key = $2 AND status IN ('AVAILABLE', 'DEGRADED')`, bucketID, key).Scan(&liveETag)
	exists := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	return evaluatePutConditions(in, exists, liveETag)
}

func evaluatePutConditions(in PutInput, exists bool, liveETag string) error {
	if in.IfNoneMatchStar && exists {
		return ErrPreconditionFailed
	}
	if in.IfMatch != "" {
		if !exists {
			return ErrPreconditionFailed
		}
		if in.IfMatch != "*" && normalizeETag(in.IfMatch) != normalizeETag(liveETag) {
			return ErrPreconditionFailed
		}
	}
	return nil
}

func normalizeETag(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "W/")
	return strings.Trim(s, `"`)
}

type commitPutParams struct {
	ObjectID    uuid.UUID
	BucketID    uuid.UUID
	Key         string
	Size        int64
	ContentType string
	ETag        string
	ChecksumAlg string
	Checksum    string
	UserMetaRaw string
	Input       PutInput
}

func (s *Service) commitPutObject(ctx context.Context, p commitPutParams) (Object, error) {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return Object{}, err
	}
	defer tx.Rollback(ctx)

	// Serialize object commits for the same bucket/key so unique live index
	// updates and conditional writes are race-free.
	commitLock := "tg-s3:obj-commit:" + p.BucketID.String() + ":" + p.Key
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, commitLock); err != nil {
		return Object{}, err
	}

	var liveID uuid.UUID
	var liveETag string
	err = tx.QueryRow(ctx, `
		SELECT id, etag FROM objects
		WHERE bucket_id = $1 AND object_key = $2 AND status IN ('AVAILABLE', 'DEGRADED')
		FOR UPDATE`, p.BucketID, p.Key).Scan(&liveID, &liveETag)
	liveExists := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Object{}, err
	}
	if err := evaluatePutConditions(p.Input, liveExists, liveETag); err != nil {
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
		UPDATE objects
		SET size = $2, content_type = $3, etag = $4, checksum_algorithm = $5, checksum = $6,
		    user_metadata = $7::jsonb, status = 'AVAILABLE', last_error = NULL, updated_at = now()
		WHERE id = $1`,
		p.ObjectID, p.Size, p.ContentType, p.ETag, p.ChecksumAlg, p.Checksum, p.UserMetaRaw); err != nil {
		return Object{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Object{}, err
	}
	return s.loadObjectByID(ctx, s.DB, p.ObjectID, false)
}

func (s *Service) enqueueDeleteObjectTx(ctx context.Context, tx pgx.Tx, objectID uuid.UUID) error {
	payload := struct {
		ObjectID string `json:"object_id"`
	}{ObjectID: objectID.String()}
	return s.Jobs.EnqueueTx(ctx, tx, jobs.TypeDeleteObject, payload, "delete_object:"+objectID.String(), 5)
}

func objectChunkAAD(objectID uuid.UUID, chunkIndex int) []byte {
	return []byte(fmt.Sprintf("tg-s3:chunk:v1:%s:%d", objectID.String(), chunkIndex))
}

func partChunkAAD(sessionID uuid.UUID, partNumber, localIndex int) []byte {
	return []byte(fmt.Sprintf("tg-s3:part:v1:%s:%d:%d", sessionID.String(), partNumber, localIndex))
}

const objectSelectPrefix = `SELECT ` + objectColumns + ` FROM objects o JOIN buckets b ON b.id = o.bucket_id `

func (s *Service) loadObjectByID(ctx context.Context, q q, id uuid.UUID, withChunks bool) (Object, error) {
	o, err := scanObject(q.QueryRow(ctx, objectSelectPrefix+`WHERE o.id = $1`, id))
	if err != nil {
		return Object{}, err
	}
	if withChunks {
		chunks, err := loadChunks(ctx, q, o.ID)
		if err != nil {
			return Object{}, err
		}
		o.Chunks = chunks
	}
	return o, nil
}

func (s *Service) getLiveObject(ctx context.Context, q q, bucketID uuid.UUID, key string, includeDegraded bool, withChunks bool) (Object, error) {
	statusClause := `o.status = 'AVAILABLE'`
	if includeDegraded {
		statusClause = `o.status IN ('AVAILABLE', 'DEGRADED')`
	}
	o, err := scanObject(q.QueryRow(ctx, objectSelectPrefix+`WHERE o.bucket_id = $1 AND o.object_key = $2 AND `+statusClause, bucketID, key))
	if err != nil {
		return Object{}, err
	}
	if withChunks {
		chunks, err := loadChunks(ctx, q, o.ID)
		if err != nil {
			return Object{}, err
		}
		o.Chunks = chunks
	}
	return o, nil
}

// GetObject resolves a live object and its chunks.
func (s *Service) GetObject(ctx context.Context, bucketName, key string) (Object, error) {
	bucket, err := s.GetBucket(ctx, bucketName)
	if err != nil {
		return Object{}, err
	}
	return s.getLiveObject(ctx, s.DB, bucket.ID, key, false, true)
}

// HeadObject resolves live object metadata without loading chunks.
func (s *Service) HeadObject(ctx context.Context, bucketName, key string) (Object, error) {
	bucket, err := s.GetBucket(ctx, bucketName)
	if err != nil {
		return Object{}, err
	}
	return s.getLiveObject(ctx, s.DB, bucket.ID, key, false, false)
}

// StreamRange writes length bytes starting at offset from obj to w. It only
// fetches chunks intersecting the requested range, decrypts them, verifies
// each chunk's SHA-256 checksum, and bounds memory to one chunk.
func (s *Service) StreamRange(ctx context.Context, obj Object, w io.Writer, offset, length int64) error {
	if offset < 0 || length < 0 || offset > obj.Size || length > obj.Size-offset {
		return fmt.Errorf("%w: invalid byte range", ErrInvalidArgument)
	}
	if length == 0 {
		return nil
	}
	oc, err := s.Keyring.ObjectCryptoFromMetadata(obj.Encryption)
	if err != nil {
		return fmt.Errorf("open object encryption: %w", err)
	}
	end := offset + length
	position := offset
	for _, chunk := range obj.Chunks {
		chunkStart := chunk.ByteOffset
		chunkEnd := chunkStart + chunk.PlaintextSize
		if chunkEnd <= offset {
			continue
		}
		if chunkStart >= end {
			break
		}
		if chunkStart > position {
			return fmt.Errorf("%w: gap before chunk %d", ErrChunkCorrupt, chunk.ChunkIndex)
		}
		if chunk.BackendName != s.BackendName {
			return fmt.Errorf("object chunk %d stored in backend %q, but server backend is %q", chunk.ChunkIndex, chunk.BackendName, s.BackendName)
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
		start := maxInt64(offset, chunkStart)
		finish := minInt64(end, chunkEnd)
		if finish > start {
			slice := plaintext[start-chunkStart : finish-chunkStart]
			if _, err := w.Write(slice); err != nil {
				return fmt.Errorf("write response: %w", err)
			}
			position = finish
		}
		if position >= end {
			break
		}
	}
	if position != end {
		return fmt.Errorf("%w: object chunks cover %d bytes, expected %d", ErrChunkCorrupt, position-offset, length)
	}
	return nil
}

// DeleteObject hides a live object immediately and queues physical cleanup.
// It returns (nil, nil) when the object does not exist.
func (s *Service) DeleteObject(ctx context.Context, bucketName, key string) (*Object, error) {
	bucket, err := s.GetBucket(ctx, bucketName)
	if err != nil {
		return nil, err
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	commitLock := "tg-s3:obj-commit:" + bucket.ID.String() + ":" + key
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, commitLock); err != nil {
		return nil, err
	}
	o, err := s.getLiveObject(ctx, tx, bucket.ID, key, true, false)
	if errors.Is(err, ErrObjectNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE objects SET status = 'DELETING', deleted_at = now(), updated_at = now() WHERE id = $1`, o.ID); err != nil {
		return nil, err
	}
	if err := s.enqueueDeleteObjectTx(ctx, tx, o.ID); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &o, nil
}

// ListObjectsInput describes ListObjectsV2 parameters.
type ListObjectsInput struct {
	BucketName        string
	Prefix            string
	Delimiter         string
	StartAfter        string
	ContinuationToken string
	MaxKeys           int
}

// ListEntry is an object summary in a listing.
type ListEntry struct {
	Key          string    `json:"key"`
	Size         int64     `json:"size"`
	ETag         string    `json:"etag"`
	LastModified time.Time `json:"last_modified"`
}

// ListObjectsResult is the result of ListObjectsV2.
type ListObjectsResult struct {
	Objects               []ListEntry `json:"objects"`
	CommonPrefixes        []string    `json:"common_prefixes,omitempty"`
	IsTruncated           bool        `json:"is_truncated"`
	NextContinuationToken string      `json:"next_continuation_token,omitempty"`
	NextMarker            string      `json:"next_marker,omitempty"`
	KeyCount              int         `json:"key_count"`
	Prefix                string      `json:"prefix,omitempty"`
	Delimiter             string      `json:"delimiter,omitempty"`
	MaxKeys               int         `json:"max_keys"`
}

type listToken struct {
	After      string `json:"after"`
	SkipPrefix string `json:"skip_prefix,omitempty"`
}

func encodeListToken(t listToken) string {
	raw, _ := json.Marshal(t)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeListToken(s string) (listToken, error) {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return listToken{}, ErrInvalidContinuation
	}
	var t listToken
	if err := json.Unmarshal(raw, &t); err != nil {
		return listToken{}, ErrInvalidContinuation
	}
	return t, nil
}

// ListObjectsV2 lists available objects with prefix, delimiter, and opaque
// continuation-token pagination.
func (s *Service) ListObjectsV2(ctx context.Context, in ListObjectsInput) (ListObjectsResult, error) {
	bucket, err := s.GetBucket(ctx, in.BucketName)
	if err != nil {
		return ListObjectsResult{}, err
	}
	maxKeys := in.MaxKeys
	if maxKeys <= 0 || maxKeys > s.MaxKeys {
		maxKeys = s.MaxKeys
	}
	result := ListObjectsResult{Prefix: in.Prefix, Delimiter: in.Delimiter, MaxKeys: maxKeys}

	after := in.StartAfter
	skipPrefix := ""
	if in.ContinuationToken != "" {
		tok, err := decodeListToken(in.ContinuationToken)
		if err != nil {
			return result, err
		}
		after = tok.After
		skipPrefix = tok.SkipPrefix
	}

	pattern := escapeLike(in.Prefix) + "%"
	rows, err := s.DB.Query(ctx, `
		SELECT o.object_key, o.size, o.etag, o.updated_at
		FROM objects o
		WHERE o.bucket_id = $1 AND o.status = 'AVAILABLE'
		  AND o.object_key LIKE $2 ESCAPE '\'
		  AND o.object_key COLLATE "C" > $3
		  AND ($4 = '' OR left(o.object_key, char_length($4)) <> $4)
		ORDER BY o.object_key COLLATE "C"`, bucket.ID, pattern, after, skipPrefix)
	if err != nil {
		return result, err
	}
	defer rows.Close()

	entries := 0
	lastToken := listToken{After: after, SkipPrefix: skipPrefix}
	haveLastToken := after != ""
	currentPrefix := ""
	truncated := false
	for rows.Next() {
		var e ListEntry
		if err := rows.Scan(&e.Key, &e.Size, &e.ETag, &e.LastModified); err != nil {
			return result, err
		}
		if in.Delimiter != "" {
			rest := strings.TrimPrefix(e.Key, in.Prefix)
			if idx := strings.Index(rest, in.Delimiter); idx >= 0 {
				cp := in.Prefix + rest[:idx+len(in.Delimiter)]
				if cp == currentPrefix {
					// Another key in an already-emitted common prefix.
					continue
				}
				if entries >= maxKeys {
					truncated = true
					break
				}
				result.CommonPrefixes = append(result.CommonPrefixes, cp)
				currentPrefix = cp
				entries++
				lastToken = listToken{After: cp, SkipPrefix: cp}
				haveLastToken = true
				continue
			}
		}
		if entries >= maxKeys {
			truncated = true
			break
		}
		result.Objects = append(result.Objects, e)
		entries++
		lastToken = listToken{After: e.Key}
		haveLastToken = true
	}
	if err := rows.Err(); err != nil {
		return result, err
	}
	result.KeyCount = entries
	result.IsTruncated = truncated
	if truncated && haveLastToken {
		result.NextContinuationToken = encodeListToken(lastToken)
		result.NextMarker = lastToken.After
	}
	return result, nil
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func minInt64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}
