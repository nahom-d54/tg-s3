package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime/debug"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/nahom-d54/tg-s3/internal/jobs"
	"github.com/nahom-d54/tg-s3/internal/observability"
	"github.com/nahom-d54/tg-s3/internal/security"
	"github.com/nahom-d54/tg-s3/internal/storage/core"
)

// WorkerOptions configures a worker pool.
type WorkerOptions struct {
	Queue             *jobs.Queue
	Core              *core.Service
	Logger            *slog.Logger
	Concurrency       int
	PollInterval      time.Duration
	LeaseDuration     time.Duration
	ExpireSweep       time.Duration
	ReconcileInterval time.Duration
	Metrics           *observability.Metrics
}

// Worker executes durable jobs and performs periodic maintenance.
type Worker struct {
	queue             *jobs.Queue
	core              *core.Service
	logger            *slog.Logger
	concurrency       int
	pollInterval      time.Duration
	leaseDuration     time.Duration
	expireSweep       time.Duration
	reconcileInterval time.Duration
	workerID          string
	metrics           *observability.Metrics
	wg                sync.WaitGroup
}

// NewWorker creates a worker pool.
func NewWorker(opts WorkerOptions) *Worker {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if opts.Concurrency < 1 {
		opts.Concurrency = 1
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = 2 * time.Second
	}
	if opts.LeaseDuration <= 0 {
		opts.LeaseDuration = 5 * time.Minute
	}
	host, _ := os.Hostname()
	token, _ := security.GenerateToken(4)
	return &Worker{
		queue:             opts.Queue,
		core:              opts.Core,
		logger:            logger.With("component", "worker"),
		concurrency:       opts.Concurrency,
		pollInterval:      opts.PollInterval,
		leaseDuration:     opts.LeaseDuration,
		expireSweep:       opts.ExpireSweep,
		reconcileInterval: opts.ReconcileInterval,
		workerID:          fmt.Sprintf("%s-%d-%s", host, os.Getpid(), token),
		metrics:           opts.Metrics,
	}
}

// Run processes jobs until ctx is canceled. It blocks until all workers exit.
func (w *Worker) Run(ctx context.Context) error {
	w.logger.Info("worker started", "worker_id", w.workerID, "concurrency", w.concurrency)
	w.wg.Add(1)
	go w.maintenanceLoop(ctx)
	for i := 0; i < w.concurrency; i++ {
		w.wg.Add(1)
		go func(slot int) {
			defer w.wg.Done()
			w.workerLoop(ctx, slot)
		}(i)
	}
	w.wg.Wait()
	w.logger.Info("worker stopped", "worker_id", w.workerID)
	return nil
}

func (w *Worker) workerLoop(ctx context.Context, slot int) {
	for {
		if ctx.Err() != nil {
			return
		}
		job, err := w.queue.Claim(ctx, w.workerID, w.leaseDuration)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			w.logger.Error("claim job failed", "slot", slot, "error", err.Error())
			if !sleepCtx(ctx, w.pollInterval) {
				return
			}
			continue
		}
		if job == nil {
			if !sleepCtx(ctx, w.pollInterval) {
				return
			}
			continue
		}
		w.process(ctx, job)
	}
}

func (w *Worker) process(parent context.Context, job *jobs.Job) {
	log := w.logger.With("job_id", job.ID.String(), "job_type", job.Type, "attempt", job.Attempts)
	jobCtx, cancel := context.WithCancel(parent)
	defer cancel()

	// Heartbeat extends the lease while a long operation (e.g. verification) runs.
	heartbeatDone := make(chan struct{})
	go func() {
		defer close(heartbeatDone)
		interval := w.leaseDuration / 3
		if interval < time.Second {
			interval = time.Second
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-jobCtx.Done():
				return
			case <-ticker.C:
				extendCtx, c := context.WithTimeout(parent, 10*time.Second)
				err := w.queue.ExtendLease(extendCtx, job.ID, w.workerID, w.leaseDuration)
				c()
				if err != nil {
					log.Warn("extend job lease failed", "error", err.Error())
					if errors.Is(err, context.Canceled) || parent.Err() != nil {
						return
					}
				}
			}
		}
	}()

	runErr := w.runSafely(jobCtx, job)
	cancel()
	<-heartbeatDone

	// Use a fresh context for recording the outcome so shutdown doesn't lose it.
	resultCtx, resultCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer resultCancel()
	if runErr != nil {
		log.Warn("job failed", "error", runErr.Error())
		if w.metrics != nil {
			w.metrics.JobRuns.WithLabelValues(job.Type, "failure").Inc()
			w.metrics.WorkerJobFailures.Inc()
		}
		if err := w.queue.Fail(resultCtx, job.ID, w.workerID, job.Attempts, job.MaxAttempts, runErr); err != nil {
			log.Error("record job failure failed", "error", err.Error())
		}
		return
	}
	if w.metrics != nil {
		w.metrics.JobRuns.WithLabelValues(job.Type, "success").Inc()
	}
	if err := w.queue.Complete(resultCtx, job.ID, w.workerID); err != nil {
		log.Error("complete job failed", "error", err.Error())
	}
}

func (w *Worker) runSafely(ctx context.Context, job *jobs.Job) (err error) {
	defer func() {
		if r := recover(); r != nil {
			w.logger.Error("job panicked", "job_id", job.ID.String(), "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
			err = fmt.Errorf("job panicked: %v", r)
		}
	}()
	return w.handle(ctx, job)
}

func decodePayload(job *jobs.Job, dst any) error {
	if len(job.Payload) == 0 {
		return nil
	}
	if err := json.Unmarshal(job.Payload, dst); err != nil {
		return fmt.Errorf("decode %s payload: %w", job.Type, err)
	}
	return nil
}

func (w *Worker) handle(ctx context.Context, job *jobs.Job) error {
	switch job.Type {
	case jobs.TypeDeleteObject:
		var p struct {
			ObjectID string `json:"object_id"`
		}
		if err := decodePayload(job, &p); err != nil {
			return err
		}
		id, err := uuid.Parse(p.ObjectID)
		if err != nil {
			return fmt.Errorf("invalid object id: %w", err)
		}
		return w.core.DeleteObjectData(ctx, id)

	case jobs.TypeDeleteChunkRefs:
		var p core.DeleteChunkRefsPayload
		if err := decodePayload(job, &p); err != nil {
			return err
		}
		return w.core.DeleteChunkLocators(ctx, p.Chunks)

	case jobs.TypeCleanupUploadSession:
		var p struct {
			UploadSessionID string `json:"upload_session_id"`
		}
		if err := decodePayload(job, &p); err != nil {
			return err
		}
		id, err := uuid.Parse(p.UploadSessionID)
		if err != nil {
			return fmt.Errorf("invalid upload session id: %w", err)
		}
		return w.core.CleanupUploadSession(ctx, id)

	case jobs.TypeExpireUploadSessions:
		n, err := w.core.ExpireUploadSessions(ctx)
		if err != nil {
			return err
		}
		w.logger.Info("expired multipart upload sweep complete", "expired", n)
		return nil

	case jobs.TypeVerifyObject:
		var p core.VerifyObjectPayload
		if err := decodePayload(job, &p); err != nil {
			return err
		}
		id, err := uuid.Parse(p.ObjectID)
		if err != nil {
			return fmt.Errorf("invalid object id: %w", err)
		}
		result, err := w.core.VerifyObject(ctx, id)
		if err != nil {
			return err
		}
		if result.Skipped {
			w.logger.Info("object verification skipped", "object_id", result.ObjectID.String())
		} else if result.Healthy {
			w.logger.Info("object verification passed", "object_id", result.ObjectID.String(), "bucket", result.Bucket, "key", result.Key)
		} else {
			w.logger.Warn("object verification failed", "object_id", result.ObjectID.String(), "bucket", result.Bucket, "key", result.Key, "error", result.Error)
		}
		return nil

	case jobs.TypeReconcileBucket:
		var p core.ReconcileBucketPayload
		if err := decodePayload(job, &p); err != nil {
			return err
		}
		n, err := w.core.ReconcileBucket(ctx, p.Bucket)
		if err != nil {
			return err
		}
		w.logger.Info("bucket reconciliation enqueued", "bucket", p.Bucket, "objects", n)
		return nil

	case jobs.TypeCheckChannel:
		var p core.CheckChannelPayload
		if err := decodePayload(job, &p); err != nil {
			return err
		}
		id, err := uuid.Parse(p.ChannelID)
		if err != nil {
			return fmt.Errorf("invalid channel id: %w", err)
		}
		return w.core.CheckChannelByID(ctx, id)

	default:
		return fmt.Errorf("unknown job type %q", job.Type)
	}
}

func (w *Worker) maintenanceLoop(ctx context.Context) {
	defer w.wg.Done()
	if w.expireSweep > 0 {
		w.enqueueExpireSweep(ctx)
	}
	var reconcileTick <-chan time.Time
	if w.reconcileInterval > 0 {
		t := time.NewTicker(w.reconcileInterval)
		defer t.Stop()
		reconcileTick = t.C
	}
	var expireTick <-chan time.Time
	if w.expireSweep > 0 {
		t := time.NewTicker(w.expireSweep)
		defer t.Stop()
		expireTick = t.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-expireTick:
			w.enqueueExpireSweep(ctx)
		case <-reconcileTick:
			enqueueCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			n, err := w.core.EnqueueReconcileAll(enqueueCtx)
			cancel()
			if err != nil {
				w.logger.Warn("periodic reconciliation enqueue failed", "error", err.Error())
			} else {
				w.logger.Info("periodic reconciliation enqueued", "jobs", n)
			}
		}
	}
}

func (w *Worker) enqueueExpireSweep(ctx context.Context) {
	enqueueCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := w.queue.Enqueue(enqueueCtx, jobs.TypeExpireUploadSessions, map[string]any{}, "expire_upload_sessions", 3); err != nil && ctx.Err() == nil {
		w.logger.Warn("enqueue multipart expiration sweep failed", "error", err.Error())
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
