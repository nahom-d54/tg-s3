// Package backend defines the storage adapter contract used by the storage core.
package backend

import (
	"context"
	"errors"
	"io"
)

var (
	// ErrNotFound is returned when a referenced backend object or container is missing.
	ErrNotFound = errors.New("storage backend: object not found")
	// ErrChannelNotFound is returned when a storage channel no longer exists or is inaccessible.
	ErrChannelNotFound = errors.New("storage backend: channel not found")
	// ErrNotImplemented is returned by optional capabilities a backend lacks.
	ErrNotImplemented = errors.New("storage backend: not implemented")
)

// Channel describes a physical storage container provisioned for a bucket.
type Channel struct {
	// Ref is the backend-specific container identifier (Telegram channel ID,
	// filesystem directory name, ...).
	Ref string
	// AccountRef identifies the backend account that operates the channel.
	AccountRef string
	// Metadata holds non-secret backend-specific locator metadata such as a
	// Telegram channel access hash.
	Metadata map[string]string
}

// Reference locates one stored document/chunk in a backend.
type Reference struct {
	Channel    string
	AccountRef string
	Metadata   map[string]string
	// Object is the backend-specific document identifier (Telegram message ID
	// as a decimal string, filesystem object name, ...).
	Object string
	// Size is the stored size in bytes.
	Size int64
}

// PutInput describes a single finalized backend document upload.
type PutInput struct {
	Channel Channel
	Name    string
	Size    int64
	Body    io.Reader
	// IdempotencyKey must be stable across retries so the adapter can avoid
	// creating duplicate documents when the outcome of a previous attempt is
	// uncertain.
	IdempotencyKey string
	// Caption is optional non-sensitive metadata stored alongside the document
	// where the backend supports it.
	Caption string
}

// PutResult is returned after a document has been durably created and verified.
type PutResult struct {
	Object string
	// TelegramMessageID is populated by the Telegram adapter for audit and
	// operational tooling.
	TelegramMessageID int64
	Size              int64
}

// GetOptions optionally selects a byte range of the stored object. Length 0
// means "to the end". Backends may fetch a superset aligned to their internal
// transfer units and must return the exact requested slice.
type GetOptions struct {
	Offset int64
	Length int64
}

// ObjectInfo is returned by Stat operations.
type ObjectInfo struct {
	Size int64
}

// Backend is the pluggable physical storage adapter.
type Backend interface {
	// Name returns a stable backend identifier persisted in the database.
	Name() string

	// ProvisionChannel creates a new physical container for a bucket.
	ProvisionChannel(ctx context.Context, bucketID, bucketName string) (Channel, error)

	// PutObject uploads one finalized document and verifies it can be
	// retrieved before returning. Implementations must honor idempotencyKey
	// across retries.
	PutObject(ctx context.Context, in PutInput) (PutResult, error)

	// GetObject returns a reader over the requested byte range of the stored
	// object. Callers always close the returned reader.
	GetObject(ctx context.Context, ref Reference, opts GetOptions) (io.ReadCloser, error)

	// DeleteObject removes a stored document. Deleting a missing object must
	// succeed (idempotent).
	DeleteObject(ctx context.Context, ref Reference) error

	// CheckChannel verifies that a channel exists and remains accessible.
	CheckChannel(ctx context.Context, channel Channel) error

	// Health verifies that the backend is operational.
	Health(ctx context.Context) error

	// Close releases adapter resources.
	Close() error
}
