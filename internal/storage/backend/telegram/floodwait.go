package telegram

import (
	"context"
	"log/slog"
	"time"

	"github.com/gotd/td/tgerr"
)

type floodWaiterFunc func(context.Context, error) (bool, error)

// rpcWithFloodWait runs fn and, when Telegram rejects the call with
// FLOOD_WAIT/FLOOD_PREMIUM_WAIT, waits for the server-requested duration
// (respecting ctx cancellation) before retrying the call.
//
// Telegram rejects the request before executing it when returning FLOOD_WAIT,
// so retrying the same operation after the requested wait is safe; for side
// effecting calls such as messages.sendMedia the adapter also uses a
// deterministic random_id for deduplication.
func rpcWithFloodWait(ctx context.Context, logger *slog.Logger, operation string, fn func(context.Context) error) error {
	waitFn := func(ctx context.Context, err error) (bool, error) {
		return tgerr.FloodWait(ctx, err)
	}
	return rpcWithFloodWaitPolicy(ctx, logger, operation, waitFn, fn)
}

func rpcWithFloodWaitPolicy(ctx context.Context, logger *slog.Logger, operation string, wait floodWaiterFunc, fn func(context.Context) error) error {
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := fn(ctx)
		if err == nil {
			return nil
		}
		waitDuration, isFlood := tgerr.AsFloodWait(err)
		if !isFlood {
			return err
		}
		if logger != nil {
			logger.Warn("telegram flood wait; waiting before retrying",
				"operation", operation,
				"wait_seconds", int64(waitDuration/time.Second),
				"attempt", attempt)
		}
		flood, waitErr := wait(ctx, err)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if !flood {
			if waitErr != nil {
				return waitErr
			}
			return err
		}
	}
}
