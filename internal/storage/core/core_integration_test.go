package core_test

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/nahom-d54/tg-s3/internal/testutil"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/nahom-d54/tg-s3/internal/database"
	"github.com/nahom-d54/tg-s3/internal/jobs"
	"github.com/nahom-d54/tg-s3/internal/storage/backend/filesystem"
	"github.com/nahom-d54/tg-s3/internal/storage/core"
	"github.com/nahom-d54/tg-s3/internal/storage/encryption"
	"github.com/nahom-d54/tg-s3/internal/storage/manifest"
)

type testEnv struct {
	pool    *pgxpool.Pool
	service *core.Service
	queue   *jobs.Queue
	fsDir   string
	userID  uuid.UUID
	key     []byte
	keyring *encryption.Keyring
}

func keyBytes(fill byte) []byte { return bytes.Repeat([]byte{fill}, 32) }

func setupEnv(t *testing.T, encEnabled bool, key []byte) *testEnv {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping PostgreSQL integration test")
	}
	ctx := context.Background()
	pool, err := database.Open(ctx, dsn, 5)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(pool.Close)
	testutil.AcquireDBLockForTest(t, pool)
	if _, err := database.MigrateUp(ctx, pool); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	_, err = pool.Exec(ctx, `TRUNCATE audit_events, jobs, upload_part_chunks, upload_parts, upload_sessions,
		object_chunks, objects, bucket_storage_bindings, storage_channels, buckets, users CASCADE`)
	if err != nil {
		t.Fatalf("truncate: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO system_settings (key, value) VALUES ('uploads_paused', 'false'::jsonb)
		ON CONFLICT (key) DO UPDATE SET value = 'false'::jsonb`); err != nil {
		t.Fatalf("reset settings: %v", err)
	}
	var userID uuid.UUID
	if err := pool.QueryRow(ctx, `INSERT INTO users (email) VALUES ('tester@example.com') RETURNING id`).Scan(&userID); err != nil {
		t.Fatalf("create user: %v", err)
	}
	dir := t.TempDir()
	fsDir := filepath.Join(dir, "objects")
	stagingDir := filepath.Join(dir, "staging")
	fb, err := filesystem.New(fsDir)
	if err != nil {
		t.Fatal(err)
	}
	if key == nil {
		key = keyBytes(7)
	}
	kr, err := encryption.NewKeyring(encryption.Options{Enabled: encEnabled, Key: key})
	if err != nil {
		t.Fatal(err)
	}
	q := jobs.NewQueue(pool)
	svc, err := core.NewService(core.Options{
		DB:                  pool,
		Backend:             fb,
		Keyring:             kr,
		Jobs:                q,
		ChunkSize:           1024,
		MinPartSize:         1500,
		MaxPartSize:         10 * 1024 * 1024,
		MaxObjectSize:       10 * 1024 * 1024,
		MaxParts:            100,
		MaxKeys:             1000,
		BackendMaxAttempts:  2,
		BackendRetryBase:    time.Millisecond,
		UploadSessionTTL:    time.Hour,
		StagingDir:          stagingDir,
		StagingMaxBytes:     64 * 1024 * 1024,
		MaxConcurrentChunks: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &testEnv{pool: pool, service: svc, queue: q, fsDir: fsDir, userID: userID, key: key, keyring: kr}
}

func (e *testEnv) drainJobs(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	for {
		job, err := e.queue.Claim(ctx, "test-worker", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if job == nil {
			return
		}
		var runErr error
		switch job.Type {
		case jobs.TypeDeleteObject:
			var p struct {
				ObjectID string `json:"object_id"`
			}
			_ = json.Unmarshal(job.Payload, &p)
			id, _ := uuid.Parse(p.ObjectID)
			runErr = e.service.DeleteObjectData(ctx, id)
		case jobs.TypeDeleteChunkRefs:
			var p core.DeleteChunkRefsPayload
			_ = json.Unmarshal(job.Payload, &p)
			runErr = e.service.DeleteChunkLocators(ctx, p.Chunks)
		case jobs.TypeCleanupUploadSession:
			var p struct {
				UploadSessionID string `json:"upload_session_id"`
			}
			_ = json.Unmarshal(job.Payload, &p)
			id, _ := uuid.Parse(p.UploadSessionID)
			runErr = e.service.CleanupUploadSession(ctx, id)
		case jobs.TypeExpireUploadSessions:
			_, runErr = e.service.ExpireUploadSessions(ctx)
		default:
			runErr = fmt.Errorf("unexpected job type %s", job.Type)
		}
		if runErr != nil {
			t.Fatalf("job %s failed: %v", job.Type, runErr)
		}
		if err := e.queue.Complete(ctx, job.ID, "test-worker"); err != nil {
			t.Fatal(err)
		}
	}
}

func mustPut(t *testing.T, svc *core.Service, bucket, key string, data []byte) core.Object {
	t.Helper()
	obj, err := svc.PutObject(context.Background(), core.PutInput{
		BucketName:    bucket,
		Key:           key,
		Body:          bytes.NewReader(data),
		ContentLength: int64(len(data)),
		ContentType:   "text/plain",
		UserMetadata:  map[string]string{"owner": "tester"},
	})
	if err != nil {
		t.Fatalf("PutObject(%s): %v", key, err)
	}
	return obj
}

func mustReadRange(t *testing.T, svc *core.Service, obj core.Object, offset, length int64) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := svc.StreamRange(context.Background(), obj, &buf, offset, length); err != nil {
		t.Fatalf("StreamRange(%d,%d): %v", offset, length, err)
	}
	return buf.Bytes()
}

func TestPutGetRangeOverwriteAndListing(t *testing.T) {
	env := setupEnv(t, true, nil)
	ctx := context.Background()
	if _, err := env.service.CreateBucket(ctx, &env.userID, "test-bucket", "us-east-1"); err != nil {
		t.Fatal(err)
	}
	data := []byte("hello telegram-backed world! 0123456789")
	obj := mustPut(t, env.service, "test-bucket", "docs/hello.txt", data)
	sum := md5.Sum(data)
	if obj.ETag != hex.EncodeToString(sum[:]) {
		t.Fatalf("etag = %s", obj.ETag)
	}
	if obj.Size != int64(len(data)) || obj.Status != "AVAILABLE" {
		t.Fatalf("object = %+v", obj)
	}
	if !obj.Encryption.Enabled || obj.Encryption.Algorithm != "AES-256-GCM" {
		t.Fatalf("expected encrypted object, got %+v", obj.Encryption)
	}
	// Stored bytes on disk must not contain plaintext.
	files := storedFiles(env.fsDir, obj.BucketID.String())
	if len(files) != 1 {
		t.Fatalf("expected 1 stored file, got %v", files)
	}
	onDisk, _ := os.ReadFile(files[0])
	if bytes.Contains(onDisk, []byte("telegram-backed")) {
		t.Fatal("stored chunk contains plaintext while encryption is enabled")
	}

	got, err := env.service.GetObject(ctx, "test-bucket", "docs/hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Chunks) != 1 { // chunk size 1024 > 38
		t.Fatalf("chunks = %d", len(got.Chunks))
	}
	if !bytes.Equal(mustReadRange(t, env.service, got, 0, got.Size), data) {
		t.Fatal("full read mismatch")
	}
	if !bytes.Equal(mustReadRange(t, env.service, got, 6, 8), data[6:14]) {
		t.Fatal("partial range mismatch")
	}
	if !bytes.Equal(mustReadRange(t, env.service, got, 30, int64(len(data)-30)), data[30:]) {
		t.Fatal("tail range mismatch")
	}
	if out := mustReadRange(t, env.service, got, 0, 0); len(out) != 0 {
		t.Fatal("zero-length range should return no data")
	}

	// Overwrite and verify generations + failed conditional replacement safety.
	oldID := obj.ID
	newData := []byte("replacement content")
	replaced := mustPut(t, env.service, "test-bucket", "docs/hello.txt", newData)
	if replaced.Generation != obj.Generation+1 {
		t.Fatalf("generation = %d, want %d", replaced.Generation, obj.Generation+1)
	}
	// cleanup old superseded generation
	env.drainJobs(t)
	if _, err := env.service.ObjectByID(ctx, oldID); err != nil {
		t.Fatal(err)
	} else if _, err := env.service.HeadObject(ctx, "test-bucket", "docs/hello.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := env.service.PutObject(ctx, core.PutInput{
		BucketName:      "test-bucket",
		Key:             "docs/hello.txt",
		Body:            bytes.NewReader([]byte("should fail")),
		ContentLength:   11,
		IfNoneMatchStar: true,
	}); !errors.Is(err, core.ErrPreconditionFailed) {
		t.Fatalf("expected precondition failure, got %v", err)
	}
	env.drainJobs(t)
	live, err := env.service.GetObject(ctx, "test-bucket", "docs/hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(mustReadRange(t, env.service, live, 0, live.Size), newData) {
		t.Fatal("failed replacement damaged live object")
	}
	if _, err := env.service.PutObject(ctx, core.PutInput{
		BucketName:    "test-bucket",
		Key:           "docs/hello.txt",
		Body:          bytes.NewReader([]byte("bad md5")),
		ContentLength: 7,
		ContentMD5:    []byte("0123456789abcdef"),
	}); !errors.Is(err, core.ErrBadDigest) {
		t.Fatalf("expected bad digest, got %v", err)
	}
	env.drainJobs(t)

	// Listing with prefixes, delimiters, and pagination.
	for _, k := range []string{"a/1", "a/2", "b/1", "c", "d", "folder/file.txt"} {
		mustPut(t, env.service, "test-bucket", k, []byte("data-"+k))
	}
	page1, err := env.service.ListObjectsV2(ctx, core.ListObjectsInput{BucketName: "test-bucket", Delimiter: "/", MaxKeys: 2})
	if err != nil {
		t.Fatal(err)
	}
	if !page1.IsTruncated || page1.KeyCount != 2 || len(page1.NextContinuationToken) == 0 {
		t.Fatalf("page1 = %+v", page1)
	}
	seen := map[string]bool{}
	collect := func(res core.ListObjectsResult) {
		for _, o := range res.Objects {
			seen[o.Key] = true
		}
		for _, p := range res.CommonPrefixes {
			seen["prefix:"+p] = true
		}
	}
	collect(page1)
	token := page1.NextContinuationToken
	for i := 0; i < 20 && token != ""; i++ {
		page, err := env.service.ListObjectsV2(ctx, core.ListObjectsInput{BucketName: "test-bucket", Delimiter: "/", MaxKeys: 2, ContinuationToken: token})
		if err != nil {
			t.Fatal(err)
		}
		collect(page)
		if !page.IsTruncated {
			token = ""
			break
		}
		token = page.NextContinuationToken
	}
	for _, want := range []string{"prefix:a/", "prefix:b/", "prefix:docs/", "prefix:folder/", "c", "d"} {
		if !seen[want] {
			t.Fatalf("delimiter listing missing %q, got %v", want, seen)
		}
	}
	if seen["a/1"] {
		t.Fatal("delimiter listing should not include a/1 directly")
	}
	prefixRes, err := env.service.ListObjectsV2(ctx, core.ListObjectsInput{BucketName: "test-bucket", Prefix: "a/"})
	if err != nil {
		t.Fatal(err)
	}
	if len(prefixRes.Objects) != 2 || prefixRes.Objects[0].Key != "a/1" {
		t.Fatalf("prefix result = %+v", prefixRes)
	}
	if _, err := env.service.ListObjectsV2(ctx, core.ListObjectsInput{BucketName: "test-bucket", ContinuationToken: "not-base64!!"}); !errors.Is(err, core.ErrInvalidContinuation) {
		t.Fatalf("expected invalid continuation, got %v", err)
	}
	// LIKE/ESCAPE handling for special prefix characters.
	for _, k := range []string{"special/a%b", "special/a_b", "special/aXb"} {
		mustPut(t, env.service, "test-bucket", k, []byte("special"))
	}
	special, err := env.service.ListObjectsV2(ctx, core.ListObjectsInput{BucketName: "test-bucket", Prefix: "special/a%"})
	if err != nil {
		t.Fatal(err)
	}
	if len(special.Objects) != 1 || special.Objects[0].Key != "special/a%b" {
		t.Fatalf("special prefix result = %+v", special.Objects)
	}

	// Delete hides object immediately, cleanup removes files.
	deleted, err := env.service.DeleteObject(ctx, "test-bucket", "c")
	if err != nil || deleted == nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := env.service.HeadObject(ctx, "test-bucket", "c"); !errors.Is(err, core.ErrObjectNotFound) {
		t.Fatalf("deleted object still visible: %v", err)
	}
	env.drainJobs(t)
	if _, err := env.service.DeleteObject(ctx, "test-bucket", "does-not-exist"); err != nil {
		t.Fatal(err)
	}
	if err := env.service.DeleteBucket(ctx, "test-bucket"); !errors.Is(err, core.ErrBucketNotEmpty) {
		t.Fatalf("expected bucket not empty, got %v", err)
	}
	if err := env.service.DeleteObjectData(ctx, live.ID); err == nil {
		t.Fatal("DeleteObjectData must refuse live objects")
	}
}

func TestEncryptionDisabledAndModeTransitions(t *testing.T) {
	env := setupEnv(t, false, nil)
	ctx := context.Background()
	if _, err := env.service.CreateBucket(ctx, &env.userID, "plain-bucket", "us-east-1"); err != nil {
		t.Fatal(err)
	}
	data := []byte("plaintext object data stored without encryption")
	obj := mustPut(t, env.service, "plain-bucket", "plain.txt", data)
	if obj.Encryption.Enabled {
		t.Fatal("object metadata claims encryption while disabled")
	}
	gotPlain, err := env.service.GetObject(ctx, "plain-bucket", "plain.txt")
	if err != nil {
		t.Fatal(err)
	}
	if len(gotPlain.Chunks) != 1 || gotPlain.Chunks[0].EncryptionNonce != nil || gotPlain.Chunks[0].EncryptionAAD != nil {
		t.Fatalf("plaintext chunk should have no nonce/aad: %+v", gotPlain.Chunks)
	}
	files := storedFiles(env.fsDir, obj.BucketID.String())
	if len(files) != 1 {
		t.Fatalf("expected 1 file, got %v", files)
	}
	onDisk, _ := os.ReadFile(files[0])
	if !bytes.Equal(onDisk, data) {
		t.Fatal("disabled encryption should store plaintext bytes")
	}
	got, err := env.service.GetObject(ctx, "plain-bucket", "plain.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(mustReadRange(t, env.service, got, 0, got.Size), data) {
		t.Fatal("plaintext read mismatch")
	}
	if res, err := env.service.VerifyObject(ctx, obj.ID); err != nil || !res.Healthy {
		t.Fatalf("verify plaintext object: res=%+v err=%v", res, err)
	}

	// Enable encryption on a new service instance sharing the same DB/backend.
	krOn, _ := encryption.NewKeyring(encryption.Options{Enabled: true, Key: keyBytes(9)})
	svcOn, err := core.NewService(core.Options{
		DB: env.pool, Backend: env.service.Backend, Keyring: krOn, Jobs: env.queue,
		ChunkSize: 1024, MinPartSize: 1500, MaxPartSize: 1 << 20, MaxObjectSize: 1 << 20,
		MaxParts: 100, MaxKeys: 1000, BackendMaxAttempts: 2, BackendRetryBase: time.Millisecond,
		UploadSessionTTL: time.Hour, StagingDir: t.TempDir(), StagingMaxBytes: 1 << 20, MaxConcurrentChunks: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	encObj := mustPut(t, svcOn, "plain-bucket", "encrypted.txt", data)
	if !encObj.Encryption.Enabled {
		t.Fatal("expected encrypted object")
	}
	gotEnc, err := svcOn.GetObject(ctx, "plain-bucket", "encrypted.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(mustReadRange(t, svcOn, gotEnc, 0, gotEnc.Size), data) {
		t.Fatal("encrypted read mismatch")
	}
	// Old plaintext object remains readable under encryption-enabled service.
	oldPlain, err := svcOn.GetObject(ctx, "plain-bucket", "plain.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(mustReadRange(t, svcOn, oldPlain, 0, oldPlain.Size), data) {
		t.Fatal("old plaintext object unreadable after enabling encryption")
	}

	// Disabled service with the SAME key can still decrypt existing encrypted objects,
	// and stores new objects as plaintext.
	krOffSameKey, _ := encryption.NewKeyring(encryption.Options{Enabled: false, Key: keyBytes(9)})
	svcOff, err := core.NewService(core.Options{
		DB: env.pool, Backend: env.service.Backend, Keyring: krOffSameKey, Jobs: env.queue,
		ChunkSize: 1024, MinPartSize: 1500, MaxPartSize: 1 << 20, MaxObjectSize: 1 << 20,
		MaxParts: 100, MaxKeys: 1000, BackendMaxAttempts: 2, BackendRetryBase: time.Millisecond,
		UploadSessionTTL: time.Hour, StagingDir: t.TempDir(), StagingMaxBytes: 1 << 20, MaxConcurrentChunks: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := svcOff.GetObject(ctx, "plain-bucket", "encrypted.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(mustReadRange(t, svcOff, legacy, 0, legacy.Size), data) {
		t.Fatal("disabled-with-key service cannot decrypt legacy encrypted object")
	}
	newOff := mustPut(t, svcOff, "plain-bucket", "new-plain.txt", []byte("new plaintext"))
	if newOff.Encryption.Enabled {
		t.Fatal("disabled service must write plaintext for new objects")
	}

	// Disabled service WITHOUT any key cannot decrypt encrypted objects and
	// reconciliation marks them degraded rather than healthy.
	krNoKey, _ := encryption.NewKeyring(encryption.Options{Enabled: false})
	svcNoKey, err := core.NewService(core.Options{
		DB: env.pool, Backend: env.service.Backend, Keyring: krNoKey, Jobs: env.queue,
		ChunkSize: 1024, MinPartSize: 1500, MaxPartSize: 1 << 20, MaxObjectSize: 1 << 20,
		MaxParts: 100, MaxKeys: 1000, BackendMaxAttempts: 2, BackendRetryBase: time.Millisecond,
		UploadSessionTTL: time.Hour, StagingDir: t.TempDir(), StagingMaxBytes: 1 << 20, MaxConcurrentChunks: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	unreadable, err := svcNoKey.GetObject(ctx, "plain-bucket", "encrypted.txt")
	if err != nil {
		t.Fatal(err)
	}
	err = svcNoKey.StreamRange(ctx, unreadable, io.Discard, 0, 1)
	if !errors.Is(err, core.ErrEncryptionKeyMissing) {
		t.Fatalf("expected encryption key missing, got %v", err)
	}
	res, err := svcNoKey.VerifyObject(ctx, encObj.ID)
	if err != nil {
		t.Fatal(err)
	}
	if res.Healthy {
		t.Fatal("encrypted object without key must not verify healthy")
	}
	degraded, err := svcNoKey.ObjectByID(ctx, encObj.ID)
	if err != nil || degraded.Status != "DEGRADED" {
		t.Fatalf("expected DEGRADED, got %+v err=%v", degraded.Status, err)
	}
	// With the key available, reconciliation recovers the object.
	if res, err := svcOn.VerifyObject(ctx, encObj.ID); err != nil || !res.Healthy {
		t.Fatalf("expected recovery: res=%+v err=%v", res, err)
	}
	recovered, err := svcOn.ObjectByID(ctx, encObj.ID)
	if err != nil || recovered.Status != "AVAILABLE" {
		t.Fatalf("expected AVAILABLE after recovery, got %+v err=%v", recovered.Status, err)
	}
	// Plaintext object created in disabled mode works with enabled keyring too.
	plainAgain, err := svcOn.GetObject(ctx, "plain-bucket", "new-plain.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(mustReadRange(t, svcOn, plainAgain, 0, plainAgain.Size), []byte("new plaintext")) {
		t.Fatal("plaintext object unreadable under enabled service")
	}
}

func TestMultipartLifecycleAndReconciliation(t *testing.T) {
	env := setupEnv(t, true, nil)
	ctx := context.Background()
	if _, err := env.service.CreateBucket(ctx, &env.userID, "mp-bucket", "us-east-1"); err != nil {
		t.Fatal(err)
	}
	sess, err := env.service.CreateMultipartUpload(ctx, "mp-bucket", "big.bin", "application/octet-stream", map[string]string{"k": "v"})
	if err != nil {
		t.Fatal(err)
	}
	part1 := bytes.Repeat([]byte("A"), 2500)
	part2 := bytes.Repeat([]byte("B"), 2000)
	up1, err := env.service.UploadPart(ctx, "mp-bucket", "big.bin", sess.UploadID, 1, bytes.NewReader(part1), int64(len(part1)), nil)
	if err != nil {
		t.Fatal(err)
	}
	up2, err := env.service.UploadPart(ctx, "mp-bucket", "big.bin", sess.UploadID, 2, bytes.NewReader(part2), int64(len(part2)), nil)
	if err != nil {
		t.Fatal(err)
	}
	sum1 := md5.Sum(part1)
	if up1.ETag != hex.EncodeToString(sum1[:]) || up1.Size != int64(len(part1)) {
		t.Fatalf("part1 = %+v", up1)
	}
	// Re-upload part 1 with different content; old part chunks must be cleaned up by queue.
	part1b := bytes.Repeat([]byte("C"), 2300)
	up1b, err := env.service.UploadPart(ctx, "mp-bucket", "big.bin", sess.UploadID, 1, bytes.NewReader(part1b), int64(len(part1b)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if up1b.ETag == up1.ETag {
		t.Fatal("part replacement did not change etag")
	}
	env.drainJobs(t)
	filesBefore := storedFiles(env.fsDir, "")
	// part1b (3 chunks) + part2 (2 chunks) = 5 stored files (old part1 chunks removed).
	if len(filesBefore) != 5 {
		t.Fatalf("stored files after replacement = %d (%v), want 5", len(filesBefore), filesBefore)
	}
	parts, truncated, nextMarker, err := env.service.ListParts(ctx, "mp-bucket", "big.bin", sess.UploadID, 0, 10)
	if err != nil || truncated || nextMarker != 0 || len(parts) != 2 {
		t.Fatalf("ListParts = %+v truncated=%v marker=%d err=%v", parts, truncated, nextMarker, err)
	}

	// Wrong ETag must fail without consuming parts.
	_, err = env.service.CompleteMultipartUpload(ctx, "mp-bucket", "big.bin", sess.UploadID, []core.CompletedPart{
		{PartNumber: 1, ETag: `"deadbeef"`}, {PartNumber: 2, ETag: `"` + up2.ETag + `"`},
	})
	if !errors.Is(err, core.ErrInvalidPart) {
		t.Fatalf("expected invalid part, got %v", err)
	}
	// Correct completion.
	obj, err := env.service.CompleteMultipartUpload(ctx, "mp-bucket", "big.bin", sess.UploadID, []core.CompletedPart{
		{PartNumber: 1, ETag: `"` + up1b.ETag + `"`}, {PartNumber: 2, ETag: up2.ETag},
	})
	if err != nil {
		t.Fatal(err)
	}
	expected := append(append([]byte(nil), part1b...), part2...)
	if obj.Size != int64(len(expected)) {
		t.Fatalf("size = %d want %d", obj.Size, len(expected))
	}
	if len(obj.ETag) == 0 || obj.ETag[len(obj.ETag)-2:] != "-2" {
		t.Fatalf("multipart etag = %s", obj.ETag)
	}
	if obj.ChecksumAlgorithm != "sha256-chunked" {
		t.Fatalf("checksum alg = %s", obj.ChecksumAlgorithm)
	}
	if len(obj.Chunks) != 5 {
		t.Fatalf("chunks = %d, want 5", len(obj.Chunks))
	}
	if obj.UserMetadata["k"] != "v" || obj.ContentType != "application/octet-stream" {
		t.Fatalf("metadata = %v ct=%s", obj.UserMetadata, obj.ContentType)
	}
	full, err := env.service.GetObject(ctx, "mp-bucket", "big.bin")
	if err != nil {
		t.Fatal(err)
	}
	if got := mustReadRange(t, env.service, full, 0, full.Size); !bytes.Equal(got, expected) {
		t.Fatal("multipart reconstruction mismatch")
	}
	// Range spanning part boundary (part1b = 2300 bytes; boundary at 2300).
	if got := mustReadRange(t, env.service, full, 2000, 700); !bytes.Equal(got, expected[2000:2700]) {
		t.Fatalf("cross-part range mismatch: %q", got)
	}
	if got := mustReadRange(t, env.service, full, 4290, 10); !bytes.Equal(got, expected[4290:]) {
		t.Fatal("tail range mismatch")
	}
	if res, err := env.service.VerifyObject(ctx, obj.ID); err != nil || !res.Healthy {
		t.Fatalf("verify healthy object: res=%+v err=%v", res, err)
	}
	// ListParts after completion is gone.
	if _, _, _, err := env.service.ListParts(ctx, "mp-bucket", "big.bin", sess.UploadID, 0, 10); !errors.Is(err, core.ErrNoSuchUpload) {
		t.Fatalf("expected NoSuchUpload after completion, got %v", err)
	}

	// Corrupt a stored chunk file and verify reconciliation marks DEGRADED.
	target := obj.Chunks[2]
	corruptPath := filepath.Join(env.fsDir, target.ChannelRef, target.BackendObjectRef)
	orig, err := os.ReadFile(corruptPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(corruptPath, append([]byte{0xff}, orig[1:]...), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := env.service.VerifyObject(ctx, obj.ID)
	if err != nil {
		t.Fatal(err)
	}
	if res.Healthy || res.Error == "" {
		t.Fatalf("corrupted object verified healthy: %+v", res)
	}
	if _, err := env.service.GetObject(ctx, "mp-bucket", "big.bin"); !errors.Is(err, core.ErrObjectNotFound) {
		t.Fatalf("degraded object must not be downloadable; got %v", err)
	}
	// Restore the chunk; reconciliation recovers.
	if err := os.WriteFile(corruptPath, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	if res, err := env.service.VerifyObject(ctx, obj.ID); err != nil || !res.Healthy {
		t.Fatalf("expected healthy after restore: %+v err=%v", res, err)
	}

	// Too-small non-final part is rejected at completion.
	sessSmall, err := env.service.CreateMultipartUpload(ctx, "mp-bucket", "small.bin", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	small := []byte("x")
	sp1, err := env.service.UploadPart(ctx, "mp-bucket", "small.bin", sessSmall.UploadID, 1, bytes.NewReader(small), 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	bigPart := bytes.Repeat([]byte("y"), 1600)
	sp2, err := env.service.UploadPart(ctx, "mp-bucket", "small.bin", sessSmall.UploadID, 2, bytes.NewReader(bigPart), int64(len(bigPart)), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = env.service.CompleteMultipartUpload(ctx, "mp-bucket", "small.bin", sessSmall.UploadID, []core.CompletedPart{
		{PartNumber: 1, ETag: sp1.ETag}, {PartNumber: 2, ETag: sp2.ETag},
	})
	var tooSmall *core.EntityTooSmallError
	if !errors.As(err, &tooSmall) {
		t.Fatalf("expected EntityTooSmall, got %v", err)
	}
	// Abort cleans up parts and files.
	if err := env.service.AbortMultipartUpload(ctx, "mp-bucket", "small.bin", sessSmall.UploadID); err != nil {
		t.Fatal(err)
	}
	env.drainJobs(t)
	filesAfterAbort := storedFiles(env.fsDir, "")
	// big.bin (5 chunks) + restored corruption target still same 5 files.
	if len(filesAfterAbort) != 5 {
		t.Fatalf("files after abort = %d, want 5: %v", len(filesAfterAbort), filesAfterAbort)
	}

	// Expired upload sessions are swept and cleaned.
	expSess, err := env.service.CreateMultipartUpload(ctx, "mp-bucket", "expired.bin", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.service.UploadPart(ctx, "mp-bucket", "expired.bin", expSess.UploadID, 1, bytes.NewReader(bytes.Repeat([]byte("z"), 1600)), 1600, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := env.pool.Exec(ctx, `UPDATE upload_sessions SET expires_at = now() - interval '1 minute' WHERE id = $1`, expSess.ID); err != nil {
		t.Fatal(err)
	}
	n, err := env.service.ExpireUploadSessions(ctx)
	if err != nil || n != 1 {
		t.Fatalf("expire count=%d err=%v", n, err)
	}
	env.drainJobs(t)
	var status string
	if err := env.pool.QueryRow(ctx, `SELECT status FROM upload_sessions WHERE id = $1`, expSess.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "EXPIRED" {
		t.Fatalf("expired session status = %s", status)
	}
}

func TestManifestsPauseAndCleanup(t *testing.T) {
	env := setupEnv(t, true, nil)
	ctx := context.Background()
	if _, err := env.service.CreateBucket(ctx, &env.userID, "m-bucket", "us-east-1"); err != nil {
		t.Fatal(err)
	}
	obj := mustPut(t, env.service, "m-bucket", "one.txt", []byte("one"))
	manifests, err := env.service.ExportManifests(ctx, "m-bucket")
	if err != nil {
		t.Fatal(err)
	}
	if len(manifests) != 1 || manifests[0].Key != "one.txt" || manifests[0].ManifestVersion != 1 || len(manifests[0].Chunks) != 1 {
		t.Fatalf("manifests = %+v", manifests)
	}
	if !manifests[0].Encryption.Enabled || manifests[0].Chunks[0].Backend != "filesystem" {
		t.Fatalf("manifest encryption/backend = %+v", manifests[0])
	}
	var buf bytes.Buffer
	if err := writeManifests(&buf, manifests); err != nil || buf.Len() == 0 {
		t.Fatalf("jsonl: %v", err)
	}

	if err := env.service.SetUploadsPaused(ctx, true, "test"); err != nil {
		t.Fatal(err)
	}
	paused, err := env.service.UploadsPaused(ctx)
	if err != nil || !paused {
		t.Fatalf("paused=%v err=%v", paused, err)
	}
	if _, err := env.service.PutObject(ctx, core.PutInput{BucketName: "m-bucket", Key: "two.txt", Body: bytes.NewReader([]byte("x")), ContentLength: 1}); !errors.Is(err, core.ErrUploadsPaused) {
		t.Fatalf("expected uploads paused, got %v", err)
	}
	if _, err := env.service.CreateMultipartUpload(ctx, "m-bucket", "two.txt", "", nil); !errors.Is(err, core.ErrUploadsPaused) {
		t.Fatalf("expected uploads paused for multipart, got %v", err)
	}
	if err := env.service.SetUploadsPaused(ctx, false, "test"); err != nil {
		t.Fatal(err)
	}
	mustPut(t, env.service, "m-bucket", "two.txt", []byte("two"))

	events, err := env.service.ListAuditEvents(ctx, 10)
	if err != nil || len(events) == 0 {
		t.Fatalf("audit events: %v err=%v", events, err)
	}
	stats, err := env.service.GetStats(ctx)
	if err != nil || stats.Objects != 2 || stats.Buckets != 1 || stats.Chunks != 2 {
		t.Fatalf("stats = %+v err=%v", stats, err)
	}
	// Delete whole object data and bucket cleanup.
	if _, err := env.service.DeleteObject(ctx, "m-bucket", "one.txt"); err != nil {
		t.Fatal(err)
	}
	env.drainJobs(t)
	remaining := storedFiles(env.fsDir, obj.BucketID.String())
	if len(remaining) != 1 {
		t.Fatalf("remaining files = %d, want 1", len(remaining))
	}
}

func writeManifests(w io.Writer, manifests []manifest.Manifest) error {
	enc := json.NewEncoder(w)
	for _, m := range manifests {
		if err := enc.Encode(m); err != nil {
			return err
		}
	}
	return nil
}

func storedFiles(root, bucketID string) []string {
	dir := root
	if bucketID != "" {
		dir = filepath.Join(root, bucketID)
	} else {
		entries, _ := os.ReadDir(root)
		var out []string
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			out = append(out, storedFiles(root, e.Name())...)
		}
		return out
	}
	entries, _ := os.ReadDir(dir)
	var out []string
	for _, e := range entries {
		if e.IsDir() || len(e.Name()) > 0 && e.Name()[0] == '.' {
			continue
		}
		out = append(out, filepath.Join(dir, e.Name()))
	}
	return out
}
