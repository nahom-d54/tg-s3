// Package filesystem implements the storage backend contract on a local
// directory. It is useful for development, testing, and small self-hosted
// deployments where Telegram is not desired.
package filesystem

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"

	"github.com/nahom-d54/tg-s3/internal/storage/backend"
)

// Backend stores each chunk as a single file under root/<channel>/<id>.
type Backend struct {
	root string
}

// New creates a filesystem backend rooted at dir, creating it if needed.
func New(dir string) (*Backend, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("filesystem backend directory is required")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return nil, fmt.Errorf("create filesystem backend directory: %w", err)
	}
	return &Backend{root: abs}, nil
}

// Name implements backend.Backend.
func (b *Backend) Name() string { return "filesystem" }

// ProvisionChannel maps a bucket to a directory owned by that bucket ID.
func (b *Backend) ProvisionChannel(ctx context.Context, bucketID, bucketName string) (backend.Channel, error) {
	if err := ctx.Err(); err != nil {
		return backend.Channel{}, err
	}
	if !isSafeComponent(bucketID) {
		return backend.Channel{}, fmt.Errorf("invalid bucket id %q", bucketID)
	}
	dir := filepath.Join(b.root, bucketID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return backend.Channel{}, fmt.Errorf("create bucket channel directory: %w", err)
	}
	return backend.Channel{
		Ref:      bucketID,
		Metadata: map[string]string{"title": bucketName},
	}, nil
}

// PutObject atomically writes a document to a temporary file and renames it.
func (b *Backend) PutObject(ctx context.Context, in backend.PutInput) (backend.PutResult, error) {
	if err := ctx.Err(); err != nil {
		return backend.PutResult{}, err
	}
	if !isSafeComponent(in.Channel.Ref) {
		return backend.PutResult{}, fmt.Errorf("invalid channel ref %q", in.Channel.Ref)
	}
	if in.Size < 0 {
		return backend.PutResult{}, errors.New("negative object size")
	}
	objectID := objectIDFor(in.IdempotencyKey)
	dir := filepath.Join(b.root, in.Channel.Ref)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return backend.PutResult{}, err
	}
	tmp, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		return backend.PutResult{}, err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}

	written, copyErr := io.Copy(tmp, io.LimitReader(in.Body, in.Size+1))
	if copyErr != nil {
		cleanup()
		return backend.PutResult{}, fmt.Errorf("write object: %w", copyErr)
	}
	if written != in.Size {
		cleanup()
		return backend.PutResult{}, fmt.Errorf("body size %d does not match declared size %d", written, in.Size)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return backend.PutResult{}, err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return backend.PutResult{}, err
	}
	finalPath := filepath.Join(dir, objectID)
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return backend.PutResult{}, fmt.Errorf("finalize object: %w", err)
	}
	return backend.PutResult{Object: objectID, Size: written}, nil
}

// GetObject opens the stored file and returns the requested range.
func (b *Backend) GetObject(ctx context.Context, ref backend.Reference, opts backend.GetOptions) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !isSafeComponent(ref.Channel) || !isSafeObjectName(ref.Object) {
		return nil, backend.ErrNotFound
	}
	path := filepath.Join(b.root, ref.Channel, ref.Object)
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, backend.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	size := info.Size()
	if opts.Offset < 0 || opts.Length < 0 {
		_ = f.Close()
		return nil, errors.New("invalid range")
	}
	if opts.Offset > size {
		_ = f.Close()
		return nil, fmt.Errorf("offset %d beyond object size %d", opts.Offset, size)
	}
	length := size - opts.Offset
	if opts.Length > 0 && opts.Length < length {
		length = opts.Length
	}
	if _, err := f.Seek(opts.Offset, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, err
	}
	return &sectionReadCloser{Reader: io.LimitReader(f, length), Closer: f}, nil
}

// DeleteObject removes the object file; missing files are treated as deleted.
func (b *Backend) DeleteObject(ctx context.Context, ref backend.Reference) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !isSafeComponent(ref.Channel) || !isSafeObjectName(ref.Object) {
		return backend.ErrNotFound
	}
	err := os.Remove(filepath.Join(b.root, ref.Channel, ref.Object))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// CheckChannel verifies the channel directory exists.
func (b *Backend) CheckChannel(ctx context.Context, ch backend.Channel) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !isSafeComponent(ch.Ref) {
		return backend.ErrChannelNotFound
	}
	info, err := os.Stat(filepath.Join(b.root, ch.Ref))
	if errors.Is(err, os.ErrNotExist) || (err == nil && !info.IsDir()) {
		return backend.ErrChannelNotFound
	}
	return err
}

// Health verifies the root directory exists and is writable.
func (b *Backend) Health(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	probe, err := os.CreateTemp(b.root, ".health-*")
	if err != nil {
		return fmt.Errorf("filesystem backend unhealthy: %w", err)
	}
	name := probe.Name()
	_ = probe.Close()
	_ = os.Remove(name)
	return nil
}

// Close implements backend.Backend.
func (b *Backend) Close() error { return nil }

func objectIDFor(idempotencyKey string) string {
	if idempotencyKey == "" {
		return uuid.NewString()
	}
	sum := sha256.Sum256([]byte(idempotencyKey))
	return hex.EncodeToString(sum[:])
}

func isSafeComponent(s string) bool {
	if s == "" || s == "." || s == ".." || strings.ContainsAny(s, `/\`) || strings.ContainsRune(s, 0) {
		return false
	}
	return filepath.Base(s) == s
}

func isSafeObjectName(s string) bool { return isSafeComponent(s) }

type sectionReadCloser struct {
	io.Reader
	io.Closer
}
