// Package testutil provides helpers for integration tests.
package testutil

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// dbTestLockID serializes integration tests across packages that share one
// PostgreSQL database, since each test truncates and reuses the public schema.
const dbTestLockID int64 = 0x7467733354455354

// AcquireDBLock takes a session advisory lock on a dedicated connection.
// Call the returned function to unlock and release.
func AcquireDBLock(ctx context.Context, pool *pgxpool.Pool) (func(), error) {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, dbTestLockID); err != nil {
		conn.Release()
		return nil, err
	}
	return func() {
		unlockCtx := context.Background()
		_, _ = conn.Exec(unlockCtx, `SELECT pg_advisory_unlock($1)`, dbTestLockID)
		conn.Release()
	}, nil
}

// AcquireDBLockForTest acquires the shared integration test lock and registers
// release with t.Cleanup.
func AcquireDBLockForTest(t interface {
	Helper()
	Fatal(...any)
	Cleanup(func())
}, pool *pgxpool.Pool) {
	t.Helper()
	release, err := AcquireDBLock(context.Background(), pool)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
}
