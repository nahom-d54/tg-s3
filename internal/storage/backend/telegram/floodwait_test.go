package telegram

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gotd/td/tgerr"
)

func floodErr(seconds int) error {
	return &tgerr.Error{
		Code:     420,
		Message:  "FLOOD_WAIT_" + strconv.Itoa(seconds),
		Type:     tgerr.ErrFloodWait,
		Argument: seconds,
	}
}

func TestRPCWithFloodWaitHonorsRequestedDelay(t *testing.T) {
	var waited []time.Duration
	waitFn := func(ctx context.Context, err error) (bool, error) {
		d, ok := tgerr.AsFloodWait(err)
		if !ok {
			return false, err
		}
		waited = append(waited, d)
		return true, err
	}
	calls := 0
	err := rpcWithFloodWaitPolicy(context.Background(), nil, "messages.sendMedia", waitFn, func(ctx context.Context) error {
		calls++
		if calls <= 2 {
			return floodErr(7)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if calls != 3 {
		t.Fatalf("calls = %d, want 3", calls)
	}
	if len(waited) != 2 || waited[0] != 7*time.Second || waited[1] != 7*time.Second {
		t.Fatalf("waits = %v, want [7s 7s]", waited)
	}
}

func TestRPCWithFloodWaitPassesThroughOtherErrors(t *testing.T) {
	waitCalled := false
	waitFn := func(ctx context.Context, err error) (bool, error) {
		waitCalled = true
		return false, err
	}
	boom := errors.New("CHANNEL_INVALID")
	err := rpcWithFloodWaitPolicy(context.Background(), nil, "channels.getMessages", waitFn, func(ctx context.Context) error {
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("expected original error, got %v", err)
	}
	if waitCalled {
		t.Fatal("wait function must not be called for non-flood errors")
	}
}

func TestRPCWithFloodWaitRespectsContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	waitFn := func(ctx context.Context, err error) (bool, error) {
		cancel()
		return false, ctx.Err()
	}
	calls := 0
	err := rpcWithFloodWaitPolicy(ctx, nil, "channels.createChannel", waitFn, func(ctx context.Context) error {
		calls++
		return floodErr(30)
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1 (no retry after cancellation)", calls)
	}
}

func TestRPCWithFloodWaitRealWaiterShortDelay(t *testing.T) {
	// Verify integration with gotd's real tgerr.FloodWait using a 1-second
	// server wait (tgerr adds a 1-second safety margin).
	calls := 0
	start := time.Now()
	err := rpcWithFloodWait(context.Background(), nil, "test", func(ctx context.Context) error {
		calls++
		if calls == 1 {
			return floodErr(1)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2", calls)
	}
	if elapsed := time.Since(start); elapsed < time.Second {
		t.Fatalf("waited only %v; expected at least the requested flood wait", elapsed)
	}
}

func TestSanitizeAuthErrorFloodWait(t *testing.T) {
	err := sanitizeAuthError(floodErr(42))
	if err == nil || !strings.Contains(err.Error(), "rate limit") {
		t.Fatalf("unexpected sanitized error: %v", err)
	}
}
