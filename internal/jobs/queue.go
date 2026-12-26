// Package jobs implements a durable, PostgreSQL-backed job queue with leases,
// retries, deduplication, and worker claiming.
package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Job types processed by the background worker.
const (
	TypeDeleteObject         = "delete_object"
	TypeDeleteChunkRefs      = "delete_chunk_refs"
	TypeCleanupUploadSession = "cleanup_upload_session"
	TypeExpireUploadSessions = "expire_upload_sessions"
	TypeVerifyObject         = "verify_object"
	TypeReconcileBucket      = "reconcile_bucket"
	TypeCheckChannel         = "check_channel"
)

// Enqueuer is the interface the storage core uses to enqueue background work.
type Enqueuer interface {
	Enqueue(ctx context.Context, jobType string, payload any, dedupeKey string, maxAttempts int) error
	EnqueueTx(ctx context.Context, tx pgx.Tx, jobType string, payload any, dedupeKey string, maxAttempts int) error
}

// Queue is a PostgreSQL-backed job queue.
type Queue struct {
	pool  *pgxpool.Pool
	owner string
}

// NewQueue creates a Queue backed by pool.
func NewQueue(pool *pgxpool.Pool) *Queue {
	return &Queue{pool: pool}
}

// WithOwner sets the worker identifier used when claiming jobs.
func (q *Queue) WithOwner(owner string) *Queue {
	clone := *q
	clone.owner = owner
	return &clone
}

// Job is a persisted job row.
type Job struct {
	ID             uuid.UUID       `json:"id"`
	Type           string          `json:"job_type"`
	Payload        json.RawMessage `json:"payload"`
	DedupeKey      *string         `json:"dedupe_key,omitempty"`
	Status         string          `json:"status"`
	Attempts       int             `json:"attempts"`
	MaxAttempts    int             `json:"max_attempts"`
	AvailableAt    time.Time       `json:"available_at"`
	LockedAt       *time.Time      `json:"locked_at,omitempty"`
	LockedBy       *string         `json:"locked_by,omitempty"`
	LeaseExpiresAt *time.Time      `json:"lease_expires_at,omitempty"`
	LastError      *string         `json:"last_error,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

func marshalPayload(payload any) (string, error) {
	if payload == nil {
		return "{}", nil
	}
	if raw, ok := payload.(json.RawMessage); ok {
		if len(raw) == 0 {
			return "{}", nil
		}
		return string(raw), nil
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal job payload: %w", err)
	}
	return string(raw), nil
}

// Enqueue inserts a job. When dedupeKey is non-empty and an identical
// pending/running job exists, the insert is skipped.
func (q *Queue) Enqueue(ctx context.Context, jobType string, payload any, dedupeKey string, maxAttempts int) error {
	raw, err := marshalPayload(payload)
	if err != nil {
		return err
	}
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	var dedupe *string
	if dedupeKey != "" {
		d := dedupeKey
		dedupe = &d
	}
	_, err = q.pool.Exec(ctx, `
		INSERT INTO jobs (job_type, payload, dedupe_key, max_attempts)
		VALUES ($1, $2::jsonb, $3, $4)
		ON CONFLICT (dedupe_key) WHERE dedupe_key IS NOT NULL AND status IN ('pending', 'running')
		DO NOTHING`, jobType, raw, dedupe, maxAttempts)
	if err != nil {
		return fmt.Errorf("enqueue job %s: %w", jobType, err)
	}
	return nil
}

// EnqueueTx inserts a job as part of an existing transaction.
func (q *Queue) EnqueueTx(ctx context.Context, tx pgx.Tx, jobType string, payload any, dedupeKey string, maxAttempts int) error {
	raw, err := marshalPayload(payload)
	if err != nil {
		return err
	}
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	var dedupe *string
	if dedupeKey != "" {
		d := dedupeKey
		dedupe = &d
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO jobs (job_type, payload, dedupe_key, max_attempts)
		VALUES ($1, $2::jsonb, $3, $4)
		ON CONFLICT (dedupe_key) WHERE dedupe_key IS NOT NULL AND status IN ('pending', 'running')
		DO NOTHING`, jobType, raw, dedupe, maxAttempts)
	if err != nil {
		return fmt.Errorf("enqueue job %s: %w", jobType, err)
	}
	return nil
}

const jobColumns = `id, job_type, payload, dedupe_key, status, attempts, max_attempts,
	available_at, locked_at, locked_by, lease_expires_at, last_error, created_at, updated_at`

func scanJob(row pgx.Row) (*Job, error) {
	var j Job
	err := row.Scan(&j.ID, &j.Type, &j.Payload, &j.DedupeKey, &j.Status, &j.Attempts, &j.MaxAttempts,
		&j.AvailableAt, &j.LockedAt, &j.LockedBy, &j.LeaseExpiresAt, &j.LastError, &j.CreatedAt, &j.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &j, nil
}

// Claim leases the next available or expired-lease job to workerID.
func (q *Queue) Claim(ctx context.Context, workerID string, lease time.Duration) (*Job, error) {
	if workerID == "" {
		workerID = q.owner
	}
	if workerID == "" {
		workerID = "worker"
	}
	if lease <= 0 {
		lease = 5 * time.Minute
	}
	row := q.pool.QueryRow(ctx, `
		WITH candidate AS (
			SELECT id FROM jobs
			WHERE (status = 'pending' AND available_at <= now())
			   OR (status = 'running' AND lease_expires_at < now())
			ORDER BY available_at, id
			FOR UPDATE SKIP LOCKED
			LIMIT 1
		)
		UPDATE jobs j
		SET status = 'running',
		    attempts = j.attempts + 1,
		    locked_at = now(),
		    locked_by = $1,
		    lease_expires_at = now() + ($2 * interval '1 second'),
		    updated_at = now()
		FROM candidate c
		WHERE j.id = c.id
		RETURNING `+prefixed("j.", jobColumns), workerID, lease.Seconds())
	j, err := scanJob(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("claim job: %w", err)
	}
	return j, nil
}

func prefixed(prefix, cols string) string {
	parts := strings.Split(cols, ",")
	for i, p := range parts {
		parts[i] = prefix + strings.TrimSpace(p)
	}
	return strings.Join(parts, ", ")
}

// ExtendLease renews the lease for a running job owned by workerID.
func (q *Queue) ExtendLease(ctx context.Context, id uuid.UUID, workerID string, lease time.Duration) error {
	tag, err := q.pool.Exec(ctx, `
		UPDATE jobs SET lease_expires_at = now() + ($3 * interval '1 second'), updated_at = now()
		WHERE id = $1 AND locked_by = $2 AND status = 'running'`, id, workerID, lease.Seconds())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("job lease lost")
	}
	return nil
}

// Complete marks a running job as succeeded.
func (q *Queue) Complete(ctx context.Context, id uuid.UUID, workerID string) error {
	tag, err := q.pool.Exec(ctx, `
		UPDATE jobs
		SET status = 'succeeded', locked_at = NULL, locked_by = NULL, lease_expires_at = NULL,
		    last_error = NULL, updated_at = now()
		WHERE id = $1 AND locked_by = $2 AND status = 'running'`, id, workerID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("job lease lost before completion")
	}
	return nil
}

// Fail records a failure and either schedules a retry or marks the job failed.
func (q *Queue) Fail(ctx context.Context, id uuid.UUID, workerID string, attempts, maxAttempts int, runErr error) error {
	msg := ""
	if runErr != nil {
		msg = runErr.Error()
	}
	if len(msg) > 2000 {
		msg = msg[:2000]
	}
	if attempts >= maxAttempts {
		_, err := q.pool.Exec(ctx, `
			UPDATE jobs
			SET status = 'failed', locked_at = NULL, locked_by = NULL, lease_expires_at = NULL,
			    last_error = $3, updated_at = now()
			WHERE id = $1 AND locked_by = $2 AND status = 'running'`, id, workerID, msg)
		return err
	}
	backoff := retryBackoff(attempts)
	_, err := q.pool.Exec(ctx, `
		UPDATE jobs
		SET status = 'pending', locked_at = NULL, locked_by = NULL, lease_expires_at = NULL,
		    available_at = now() + ($4 * interval '1 second'),
		    last_error = $3, updated_at = now()
		WHERE id = $1 AND locked_by = $2 AND status = 'running'`, id, workerID, msg, backoff.Seconds())
	return err
}

func retryBackoff(attempts int) time.Duration {
	if attempts < 1 {
		attempts = 1
	}
	d := 5 * time.Second
	for i := 1; i < attempts && d < 5*time.Minute; i++ {
		d *= 2
	}
	if d > 5*time.Minute {
		d = 5 * time.Minute
	}
	return d
}

// ListFilter filters List results.
type ListFilter struct {
	Status string
	Type   string
	Limit  int
}

// List returns recent jobs.
func (q *Queue) List(ctx context.Context, f ListFilter) ([]Job, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	rows, err := q.pool.Query(ctx, `
		SELECT `+jobColumns+` FROM jobs
		WHERE ($1 = '' OR status = $1)
		  AND ($2 = '' OR job_type = $2)
		ORDER BY created_at DESC
		LIMIT $3`, f.Status, f.Type, f.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *j)
	}
	return out, rows.Err()
}

// Retry resets a failed job so it can run again.
func (q *Queue) Retry(ctx context.Context, id uuid.UUID) error {
	tag, err := q.pool.Exec(ctx, `
		UPDATE jobs
		SET status = 'pending', attempts = 0, available_at = now(), locked_at = NULL, locked_by = NULL,
		    lease_expires_at = NULL, last_error = NULL, updated_at = now()
		WHERE id = $1 AND status = 'failed'`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("job not found or not in failed state")
	}
	return nil
}

// Cancel cancels a pending job.
func (q *Queue) Cancel(ctx context.Context, id uuid.UUID) error {
	tag, err := q.pool.Exec(ctx, `
		UPDATE jobs SET status = 'cancelled', updated_at = now()
		WHERE id = $1 AND status = 'pending'`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("job not found or not pending")
	}
	return nil
}

// Stats returns job counts grouped by status and type.
func (q *Queue) Stats(ctx context.Context) (byStatus map[string]int64, byType map[string]int64, err error) {
	byStatus = map[string]int64{}
	byType = map[string]int64{}
	rows, err := q.pool.Query(ctx, `SELECT status, count(*) FROM jobs GROUP BY status`)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		var status string
		var count int64
		if err := rows.Scan(&status, &count); err != nil {
			rows.Close()
			return nil, nil, err
		}
		byStatus[status] = count
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	rows, err = q.pool.Query(ctx, `SELECT job_type, count(*) FROM jobs GROUP BY job_type`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var t string
		var count int64
		if err := rows.Scan(&t, &count); err != nil {
			return nil, nil, err
		}
		byType[t] = count
	}
	return byStatus, byType, rows.Err()
}
