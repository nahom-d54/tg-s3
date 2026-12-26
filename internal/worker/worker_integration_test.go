package worker_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/nahom-d54/tg-s3/internal/testutil"
	"time"

	"github.com/google/uuid"

	"github.com/nahom-d54/tg-s3/internal/database"
	"github.com/nahom-d54/tg-s3/internal/jobs"
	"github.com/nahom-d54/tg-s3/internal/storage/backend/filesystem"
	"github.com/nahom-d54/tg-s3/internal/storage/core"
	"github.com/nahom-d54/tg-s3/internal/storage/encryption"
	"github.com/nahom-d54/tg-s3/internal/worker"
)

func TestWorkerProcessesCleanupAndVerification(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping worker integration test")
	}
	ctx := context.Background()
	pool, err := database.Open(ctx, dsn, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	releaseLock, err := testutil.AcquireDBLock(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	defer releaseLock()
	if _, err := database.MigrateUp(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `TRUNCATE audit_events, jobs, upload_part_chunks, upload_parts, upload_sessions,
		object_chunks, objects, bucket_storage_bindings, storage_channels, buckets, users CASCADE`); err != nil {
		t.Fatal(err)
	}
	var userID = uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, email) VALUES ($1, 'worker@example.com')`, userID); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	fsDir := filepath.Join(dir, "objects")
	fs, err := filesystem.New(fsDir)
	if err != nil {
		t.Fatal(err)
	}
	kr, _ := encryption.NewKeyring(encryption.Options{Enabled: true, Key: bytes.Repeat([]byte{3}, 32)})
	q := jobs.NewQueue(pool)
	coreSvc, err := core.NewService(core.Options{
		DB: pool, Backend: fs, Keyring: kr, Jobs: q,
		ChunkSize: 1024, MinPartSize: 1500, MaxPartSize: 1 << 20, MaxObjectSize: 1 << 20,
		MaxParts: 100, MaxKeys: 100, BackendMaxAttempts: 2, BackendRetryBase: time.Millisecond,
		UploadSessionTTL: time.Hour, StagingDir: filepath.Join(dir, "staging"), StagingMaxBytes: 1 << 20, MaxConcurrentChunks: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	bucket, err := coreSvc.CreateBucket(ctx, &userID, "worker-bucket", "us-east-1")
	if err != nil {
		t.Fatal(err)
	}
	keep, err := coreSvc.PutObject(ctx, core.PutInput{BucketName: "worker-bucket", Key: "keep.txt", Body: bytes.NewReader([]byte("keep me")), ContentLength: 7})
	if err != nil {
		t.Fatal(err)
	}
	doomed, err := coreSvc.PutObject(ctx, core.PutInput{BucketName: "worker-bucket", Key: "doomed.txt", Body: bytes.NewReader([]byte("delete me")), ContentLength: 9})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := coreSvc.DeleteObject(ctx, "worker-bucket", "doomed.txt"); err != nil {
		t.Fatal(err)
	}
	// Enqueue a verification job for the surviving object.
	if err := q.Enqueue(ctx, jobs.TypeVerifyObject, core.VerifyObjectPayload{ObjectID: keep.ID.String()}, "verify_object:"+keep.ID.String(), 3); err != nil {
		t.Fatal(err)
	}
	if err := q.Enqueue(ctx, jobs.TypeExpireUploadSessions, map[string]any{}, "expire_upload_sessions", 3); err != nil {
		t.Fatal(err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	w := worker.NewWorker(worker.WorkerOptions{
		Queue: q, Core: coreSvc, Concurrency: 2, PollInterval: 50 * time.Millisecond,
		LeaseDuration: 30 * time.Second,
	})
	done := make(chan error, 1)
	go func() { done <- w.Run(runCtx) }()

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var succeeded int
		_ = pool.QueryRow(ctx, `SELECT count(*) FROM jobs WHERE status = 'succeeded'`).Scan(&succeeded)
		if succeeded >= 3 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("worker.Run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not stop after cancel")
	}

	var pendingOrRunning int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM jobs WHERE status IN ('pending', 'running', 'failed')`).Scan(&pendingOrRunning)
	if pendingOrRunning != 0 {
		t.Fatalf("jobs not completed successfully: %d remaining", pendingOrRunning)
	}
	var deletedStatus string
	if err := pool.QueryRow(ctx, `SELECT status FROM objects WHERE id = $1`, doomed.ID).Scan(&deletedStatus); err != nil {
		t.Fatal(err)
	}
	if deletedStatus != "DELETED" {
		t.Fatalf("doomed object status = %s", deletedStatus)
	}
	// Surviving object still readable, deleted object's file gone.
	if _, err := coreSvc.HeadObject(ctx, "worker-bucket", "keep.txt"); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(fsDir, bucket.ID.String(), "*"))
	nonHidden := 0
	for _, f := range files {
		if filepath.Base(f)[0] != '.' {
			nonHidden++
		}
	}
	if nonHidden != 1 {
		t.Fatalf("expected 1 remaining object file, got %d (%v)", nonHidden, files)
	}
	// Verify job marks chunk VERIFIED.
	var verified int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM object_chunks WHERE object_id = $1 AND status = 'VERIFIED'`, keep.ID).Scan(&verified)
	if verified == 0 {
		t.Fatal("verification job did not mark chunks verified")
	}
}
