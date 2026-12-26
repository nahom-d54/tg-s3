package filesystem

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	"github.com/nahom-d54/tg-s3/internal/storage/backend"
)

func newTestBackend(t *testing.T) *Backend {
	t.Helper()
	b, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPutGetRangeDelete(t *testing.T) {
	ctx := context.Background()
	b := newTestBackend(t)
	ch, err := b.ProvisionChannel(ctx, "bucket-1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := b.CheckChannel(ctx, ch); err != nil {
		t.Fatal(err)
	}

	data := []byte("0123456789abcdefghij")
	res, err := b.PutObject(ctx, backend.PutInput{
		Channel: ch, Name: "chunk-0", Size: int64(len(data)), Body: bytes.NewReader(data), IdempotencyKey: "object-1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Size != int64(len(data)) || res.Object == "" {
		t.Fatalf("unexpected result %+v", res)
	}
	ref := backend.Reference{Channel: ch.Ref, Object: res.Object, Size: res.Size}

	// Idempotent retry produces the same object identifier.
	res2, err := b.PutObject(ctx, backend.PutInput{
		Channel: ch, Name: "chunk-0", Size: int64(len(data)), Body: bytes.NewReader(data), IdempotencyKey: "object-1:0",
	})
	if err != nil || res2.Object != res.Object {
		t.Fatalf("retry result %+v err=%v", res2, err)
	}

	rc, err := b.GetObject(ctx, ref, backend.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, data) {
		t.Fatalf("full read = %q", got)
	}

	rc, err = b.GetObject(ctx, ref, backend.GetOptions{Offset: 5, Length: 6})
	if err != nil {
		t.Fatal(err)
	}
	got, _ = io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "56789a" {
		t.Fatalf("range read = %q", got)
	}

	if err := b.DeleteObject(ctx, ref); err != nil {
		t.Fatal(err)
	}
	if err := b.DeleteObject(ctx, ref); err != nil {
		t.Fatalf("delete must be idempotent: %v", err)
	}
	if _, err := b.GetObject(ctx, ref, backend.GetOptions{}); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if err := b.CheckChannel(ctx, backend.Channel{Ref: "missing"}); !errors.Is(err, backend.ErrChannelNotFound) {
		t.Fatalf("expected ErrChannelNotFound, got %v", err)
	}
}

func TestPutRejectsShortBody(t *testing.T) {
	ctx := context.Background()
	b := newTestBackend(t)
	ch, _ := b.ProvisionChannel(ctx, "bucket", "test")
	_, err := b.PutObject(ctx, backend.PutInput{Channel: ch, Size: 10, Body: bytes.NewReader([]byte("short"))})
	if err == nil {
		t.Fatal("expected size mismatch error")
	}
}

func TestPathTraversalRejected(t *testing.T) {
	ctx := context.Background()
	b := newTestBackend(t)
	if _, err := b.GetObject(ctx, backend.Reference{Channel: "..", Object: "x"}, backend.GetOptions{}); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("expected not found, got %v", err)
	}
	if _, err := b.GetObject(ctx, backend.Reference{Channel: "x", Object: "../y"}, backend.GetOptions{}); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("expected not found, got %v", err)
	}
}

func TestHealth(t *testing.T) {
	b := newTestBackend(t)
	if err := b.Health(context.Background()); err != nil {
		t.Fatal(err)
	}
}
