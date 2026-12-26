package jobs_test

import (
	"context"
	"os"
	"testing"

	"github.com/nahom-d54/tg-s3/internal/testutil"
	"time"

	"github.com/google/uuid"

	"github.com/nahom-d54/tg-s3/internal/database"
	"github.com/nahom-d54/tg-s3/internal/jobs"
)

func TestQueueLifecycle(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping queue integration test")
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
	if _, err := pool.Exec(ctx, `TRUNCATE jobs`); err != nil {
		t.Fatal(err)
	}
	q := jobs.NewQueue(pool)

	// Dedupe suppresses duplicates while pending/running.
	if err := q.Enqueue(ctx, jobs.TypeVerifyObject, map[string]string{"object_id": "x"}, "dedupe-1", 2); err != nil {
		t.Fatal(err)
	}
	if err := q.Enqueue(ctx, jobs.TypeVerifyObject, map[string]string{"object_id": "x"}, "dedupe-1", 2); err != nil {
		t.Fatal(err)
	}
	var count int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM jobs`).Scan(&count)
	if count != 1 {
		t.Fatalf("dedupe count = %d", count)
	}

	job1, err := q.Claim(ctx, "worker-a", time.Minute)
	if err != nil || job1 == nil {
		t.Fatalf("claim: %v %+v", err, job1)
	}
	if job1.Attempts != 1 || job1.Status != "running" || job1.LockedBy == nil || *job1.LockedBy != "worker-a" {
		t.Fatalf("claimed job = %+v", job1)
	}
	// Another worker cannot claim while lease is active.
	if other, err := q.Claim(ctx, "worker-b", time.Minute); err != nil || other != nil {
		t.Fatalf("second claim while leased: %v %+v", err, other)
	}
	// Complete with wrong worker fails.
	if err := q.Complete(ctx, job1.ID, "worker-b"); err == nil {
		t.Fatal("complete by non-owner should fail")
	}
	if err := q.Complete(ctx, job1.ID, "worker-a"); err != nil {
		t.Fatalf("complete: %v", err)
	}
	// Dedupe no longer blocks a new job with the same key after completion.
	if err := q.Enqueue(ctx, jobs.TypeVerifyObject, map[string]string{"object_id": "x"}, "dedupe-1", 2); err != nil {
		t.Fatal(err)
	}

	// Lease expiry allows another worker to reclaim the job; attempts increment.
	j, err := q.Claim(ctx, "worker-a", time.Minute)
	if err != nil || j == nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE jobs SET lease_expires_at = now() - interval '1 minute' WHERE id = $1`, j.ID); err != nil {
		t.Fatal(err)
	}
	reclaimed, err := q.Claim(ctx, "worker-b", time.Minute)
	if err != nil || reclaimed == nil || reclaimed.ID != j.ID || reclaimed.Attempts != 2 {
		t.Fatalf("reclaimed = %+v err=%v", reclaimed, err)
	}
	if err := q.Complete(ctx, j.ID, "worker-a"); err == nil {
		t.Fatal("old lease owner should not complete reclaimed job")
	}

	// Fail schedules retry with backoff, then marks failed after max attempts.
	if err := q.Fail(ctx, reclaimed.ID, "worker-b", 2, 2, context.DeadlineExceeded); err != nil {
		t.Fatalf("fail: %v", err)
	}
	var status string
	var lastErr string
	_ = pool.QueryRow(ctx, `SELECT status, COALESCE(last_error,'') FROM jobs WHERE id = $1`, reclaimed.ID).Scan(&status, &lastErr)
	if status != "failed" || lastErr == "" {
		t.Fatalf("status=%s lastErr=%q", status, lastErr)
	}
	// Retry resets to pending and attempts to 0.
	if err := q.Retry(ctx, reclaimed.ID); err != nil {
		t.Fatalf("retry: %v", err)
	}
	retried, err := q.Claim(ctx, "worker-c", time.Minute)
	if err != nil || retried == nil || retried.Attempts != 1 {
		t.Fatalf("retried claim = %+v err=%v", retried, err)
	}
	if err := q.Fail(ctx, retried.ID, "worker-c", 1, 3, context.Canceled); err != nil {
		t.Fatalf("fail retryable: %v", err)
	}
	var availableAt time.Time
	_ = pool.QueryRow(ctx, `SELECT available_at FROM jobs WHERE id = $1`, retried.ID).Scan(&availableAt)
	if !availableAt.After(time.Now()) {
		t.Fatalf("expected backoff available_at in future, got %v", availableAt)
	}
	// Make it immediately available and test ExtendLease + Cancel on another job.
	if _, err := pool.Exec(ctx, `UPDATE jobs SET available_at = now() - interval '1 second' WHERE id = $1`, retried.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err := q.Claim(ctx, "worker-d", time.Minute)
	if err != nil || claimed == nil {
		t.Fatal(err)
	}
	if err := q.ExtendLease(ctx, claimed.ID, "worker-d", 2*time.Minute); err != nil {
		t.Fatalf("extend lease: %v", err)
	}
	if err := q.Fail(ctx, claimed.ID, "worker-d", claimed.Attempts, claimed.MaxAttempts, context.Canceled); err != nil {
		t.Fatal(err)
	}

	// Cancel pending job and list/stats.
	if err := q.Enqueue(ctx, jobs.TypeDeleteObject, map[string]string{"object_id": uuid.NewString()}, "", 3); err != nil {
		t.Fatal(err)
	}
	pendingList, err := q.List(ctx, jobs.ListFilter{Status: "pending", Type: jobs.TypeDeleteObject})
	if err != nil || len(pendingList) < 1 {
		t.Fatalf("list pending: %+v err=%v", pendingList, err)
	}
	if err := q.Cancel(ctx, pendingList[0].ID); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	byStatus, byType, err := q.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if byStatus["cancelled"] != 1 || byType[jobs.TypeVerifyObject] == 0 {
		t.Fatalf("stats = %v %v", byStatus, byType)
	}
}
