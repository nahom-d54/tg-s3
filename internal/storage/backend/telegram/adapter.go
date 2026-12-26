// Package telegram implements the storage backend contract on top of Telegram
// private channels using MTProto user sessions via gotd/td.
package telegram

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gotd/td/telegram/uploader"
	"github.com/gotd/td/tg"
	"github.com/gotd/td/tgerr"

	"github.com/nahom-d54/tg-s3/internal/storage/backend"
)

const (
	transferPartSize = 512 * 1024
	captionPrefix    = "tg-s3:v1:"
)

// Adapter is the Telegram MTProto backend.
type Adapter struct {
	mgr    *Manager
	sem    chan struct{}
	logger *slog.Logger
}

// NewAdapter wraps a Manager as a backend.Backend and limits concurrent
// Telegram transfers to maxConcurrent.
func NewAdapter(mgr *Manager, maxConcurrent int, logger *slog.Logger) *Adapter {
	if maxConcurrent < 1 {
		maxConcurrent = 1
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Adapter{
		mgr:    mgr,
		sem:    make(chan struct{}, maxConcurrent),
		logger: logger.With("component", "telegram-adapter"),
	}
}

// Name implements backend.Backend.
func (a *Adapter) Name() string { return "telegram" }

func (a *Adapter) acquire(ctx context.Context) error {
	select {
	case a.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (a *Adapter) release() { <-a.sem }

// ProvisionChannel creates a new private broadcast channel owned by a connected account.
func (a *Adapter) ProvisionChannel(ctx context.Context, bucketID, bucketName string) (backend.Channel, error) {
	if err := a.acquire(ctx); err != nil {
		return backend.Channel{}, err
	}
	defer a.release()

	rt, err := a.mgr.accountRuntime(ctx, "")
	if err != nil {
		return backend.Channel{}, err
	}
	shortID := bucketID
	if len(shortID) > 8 {
		shortID = shortID[:8]
	}
	title := truncateRunes(fmt.Sprintf("tg-s3 %s %s", bucketName, shortID), 120)
	about := truncateRunes(fmt.Sprintf("tg-s3 storage channel for bucket %s (%s)", bucketName, bucketID), 250)

	var res tg.UpdatesClass
	err = rpcWithFloodWait(ctx, a.logger, "channels.createChannel", func(ctx context.Context) error {
		var callErr error
		res, callErr = rt.client.API().ChannelsCreateChannel(ctx, &tg.ChannelsCreateChannelRequest{
			Broadcast: true,
			Title:     title,
			About:     about,
		})
		return callErr
	})
	if err != nil {
		return backend.Channel{}, fmt.Errorf("telegram create channel: %w", err)
	}
	ch, err := extractCreatedChannel(res)
	if err != nil {
		return backend.Channel{}, err
	}
	return backend.Channel{
		Ref:        strconv.FormatInt(ch.ID, 10),
		AccountRef: rt.accountID.String(),
		Metadata: map[string]string{
			"access_hash": strconv.FormatInt(ch.AccessHash, 10),
			"title":       ch.Title,
		},
	}, nil
}

// PutObject uploads one encrypted/unencrypted chunk as a Telegram document
// message in the channel and verifies it can be fetched back.
func (a *Adapter) PutObject(ctx context.Context, in backend.PutInput) (backend.PutResult, error) {
	if in.Size < 0 {
		return backend.PutResult{}, errors.New("telegram put: negative size")
	}
	if err := a.acquire(ctx); err != nil {
		return backend.PutResult{}, err
	}
	defer a.release()

	rt, err := a.mgr.accountRuntime(ctx, in.Channel.AccountRef)
	if err != nil {
		return backend.PutResult{}, err
	}
	chID, accessHash, err := parseChannel(in.Channel)
	if err != nil {
		return backend.PutResult{}, err
	}

	fileName := sanitizeFilename(in.Name)
	upload := uploader.NewUpload(fileName, in.Body, in.Size)
	file, err := rt.client.Uploader().WithThreads(a.mgr.uploadThreads).Upload(ctx, upload)
	if err != nil {
		return backend.PutResult{}, fmt.Errorf("telegram upload document: %w", err)
	}

	randomID := randomIDFor(in.IdempotencyKey)
	caption := strings.TrimSpace(in.Caption)
	if caption == "" && in.IdempotencyKey != "" {
		caption = captionFor(in.IdempotencyKey)
	}
	if len(caption) > 1024 {
		caption = caption[:1024]
	}
	media := &tg.InputMediaUploadedDocument{
		File:       file,
		MimeType:   "application/octet-stream",
		ForceFile:  true,
		Attributes: []tg.DocumentAttributeClass{&tg.DocumentAttributeFilename{FileName: fileName}},
	}
	var sendRes tg.UpdatesClass
	err = rpcWithFloodWait(ctx, a.logger, "messages.sendMedia", func(ctx context.Context) error {
		var callErr error
		sendRes, callErr = rt.client.API().MessagesSendMedia(ctx, &tg.MessagesSendMediaRequest{
			Peer:     &tg.InputPeerChannel{ChannelID: chID, AccessHash: accessHash},
			Media:    media,
			Message:  caption,
			RandomID: randomID,
		})
		return callErr
	})
	if err != nil {
		return backend.PutResult{}, fmt.Errorf("telegram send document message: %w", err)
	}
	msgID, ok := extractMessageID(sendRes, randomID)
	if !ok || msgID <= 0 {
		return backend.PutResult{}, errors.New("telegram sent message but response did not include a message id")
	}

	// Verify the message exists and carries the expected document size before
	// the caller commits the reference to the manifest.
	var doc *tg.Document
	for attempt := 0; attempt < 3; attempt++ {
		doc, err = a.mgr.fetchDocument(ctx, rt, chID, accessHash, msgID)
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return backend.PutResult{}, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	if err != nil {
		return backend.PutResult{}, fmt.Errorf("telegram verify stored document (message %d): %w", msgID, err)
	}
	if doc.Size != in.Size {
		return backend.PutResult{}, fmt.Errorf("telegram stored document size %d does not match expected %d", doc.Size, in.Size)
	}
	return backend.PutResult{
		Object:            strconv.Itoa(msgID),
		TelegramMessageID: int64(msgID),
		Size:              doc.Size,
	}, nil
}

// GetObject downloads the requested byte range using MTProto file downloader
// with automatic file-reference refresh from the original channel message.
func (a *Adapter) GetObject(ctx context.Context, ref backend.Reference, opts backend.GetOptions) (io.ReadCloser, error) {
	if opts.Offset < 0 || opts.Length < 0 {
		return nil, errors.New("telegram get: invalid range")
	}
	if err := a.acquire(ctx); err != nil {
		return nil, err
	}
	defer a.release()

	rt, chID, accessHash, msgID, err := a.resolveReference(ctx, ref)
	if err != nil {
		return nil, err
	}
	doc, err := a.mgr.fetchDocument(ctx, rt, chID, accessHash, msgID)
	if err != nil {
		return nil, err
	}
	if ref.Size > 0 && doc.Size != ref.Size {
		return nil, fmt.Errorf("telegram document size %d does not match manifest size %d", doc.Size, ref.Size)
	}
	size := doc.Size
	if opts.Offset > size {
		return nil, fmt.Errorf("telegram get: offset %d beyond object size %d", opts.Offset, size)
	}
	end := size
	if opts.Length > 0 && opts.Offset+opts.Length < end {
		end = opts.Offset + opts.Length
	}
	if end <= opts.Offset {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}

	start := opts.Offset - opts.Offset%transferPartSize
	writer := &rangeWriterAt{buf: make([]byte, end-start), base: start}
	builder := rt.client.Downloader().Download(rt.client.API(), documentLocation(doc)).
		WithOffset(start).
		WithSize(end).
		WithThreads(a.mgr.downloadThreads).
		WithRefresh(func(refreshCtx context.Context) (tg.InputFileLocationClass, error) {
			fresh, err := a.mgr.fetchDocument(refreshCtx, rt, chID, accessHash, msgID)
			if err != nil {
				return nil, err
			}
			return documentLocation(fresh), nil
		})
	if _, err := builder.Parallel(ctx, writer); err != nil {
		return nil, fmt.Errorf("telegram download document (message %d): %w", msgID, err)
	}
	skip := int(opts.Offset - start)
	want := int(end - opts.Offset)
	if want > len(writer.buf)-skip {
		return nil, fmt.Errorf("telegram download returned %d bytes, expected %d", len(writer.buf)-skip, want)
	}
	out := writer.buf[skip : skip+want]
	return io.NopCloser(bytes.NewReader(out)), nil
}

// DeleteObject deletes the Telegram document message from its channel.
func (a *Adapter) DeleteObject(ctx context.Context, ref backend.Reference) error {
	if err := a.acquire(ctx); err != nil {
		return err
	}
	defer a.release()

	rt, chID, accessHash, msgID, err := a.resolveReference(ctx, ref)
	if err != nil {
		if errors.Is(err, backend.ErrNotFound) || errors.Is(err, backend.ErrChannelNotFound) {
			return nil
		}
		return err
	}
	err = rpcWithFloodWait(ctx, a.logger, "channels.deleteMessages", func(ctx context.Context) error {
		_, callErr := rt.client.API().ChannelsDeleteMessages(ctx, &tg.ChannelsDeleteMessagesRequest{
			Channel: &tg.InputChannel{ChannelID: chID, AccessHash: accessHash},
			ID:      []int{msgID},
		})
		return callErr
	})
	if err != nil {
		if errors.Is(mapTelegramLookupError(err), backend.ErrChannelNotFound) || errors.Is(mapTelegramLookupError(err), backend.ErrNotFound) {
			return nil
		}
		return fmt.Errorf("telegram delete message %d: %w", msgID, err)
	}
	return nil
}

// CheckChannel verifies the channel still exists and is accessible.
func (a *Adapter) CheckChannel(ctx context.Context, ch backend.Channel) error {
	if err := a.acquire(ctx); err != nil {
		return err
	}
	defer a.release()

	rt, err := a.mgr.accountRuntime(ctx, ch.AccountRef)
	if err != nil {
		return err
	}
	chID, accessHash, err := parseChannel(ch)
	if err != nil {
		return err
	}
	var res tg.MessagesChatsClass
	err = rpcWithFloodWait(ctx, a.logger, "channels.getChannels", func(ctx context.Context) error {
		var callErr error
		res, callErr = rt.client.API().ChannelsGetChannels(ctx, []tg.InputChannelClass{
			&tg.InputChannel{ChannelID: chID, AccessHash: accessHash},
		})
		return callErr
	})
	if err != nil {
		return mapTelegramLookupError(err)
	}
	var chats []tg.ChatClass
	switch v := res.(type) {
	case *tg.MessagesChats:
		chats = v.Chats
	case *tg.MessagesChatsSlice:
		chats = v.Chats
	}
	for _, c := range chats {
		if tc, ok := c.(*tg.Channel); ok && tc.ID == chID {
			return nil
		}
	}
	return backend.ErrChannelNotFound
}

// Health reports healthy when at least one active account is connected.
func (a *Adapter) Health(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if a.mgr.hasConnectedAccount() {
		return nil
	}
	// Try to connect to an active account briefly before declaring unhealthy.
	rt, err := a.mgr.pickRuntime(ctx)
	if err != nil {
		return err
	}
	if rt.connected.Load() {
		return nil
	}
	return ErrNoActiveAccount
}

// Close implements backend.Backend.
func (a *Adapter) Close() error {
	return a.mgr.Close()
}

func (m *Manager) hasConnectedAccount() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, rt := range m.runtimes {
		if rt.connected.Load() {
			return true
		}
	}
	return false
}

func (a *Adapter) resolveReference(ctx context.Context, ref backend.Reference) (*runtime, int64, int64, int, error) {
	rt, err := a.mgr.accountRuntime(ctx, ref.AccountRef)
	if err != nil {
		return nil, 0, 0, 0, err
	}
	chID, err := strconv.ParseInt(ref.Channel, 10, 64)
	if err != nil {
		return nil, 0, 0, 0, fmt.Errorf("invalid telegram channel ref %q", ref.Channel)
	}
	accessHash, err := parseAccessHash(ref.Metadata)
	if err != nil {
		return nil, 0, 0, 0, err
	}
	msgID64, err := strconv.ParseInt(ref.Object, 10, 64)
	if err != nil || msgID64 <= 0 || msgID64 > int64(^uint(0)>>1) {
		return nil, 0, 0, 0, backend.ErrNotFound
	}
	return rt, chID, accessHash, int(msgID64), nil
}

func (m *Manager) fetchDocument(ctx context.Context, rt *runtime, chID, accessHash int64, msgID int) (*tg.Document, error) {
	var res tg.MessagesMessagesClass
	err := rpcWithFloodWait(ctx, m.logger, "channels.getMessages", func(ctx context.Context) error {
		var callErr error
		res, callErr = rt.client.API().ChannelsGetMessages(ctx, &tg.ChannelsGetMessagesRequest{
			Channel: &tg.InputChannel{ChannelID: chID, AccessHash: accessHash},
			ID:      []tg.InputMessageClass{&tg.InputMessageID{ID: msgID}},
		})
		return callErr
	})
	if err != nil {
		return nil, mapTelegramLookupError(err)
	}
	var msgs []tg.MessageClass
	switch v := res.(type) {
	case *tg.MessagesMessages:
		msgs = v.Messages
	case *tg.MessagesChannelMessages:
		msgs = v.Messages
	case *tg.MessagesMessagesSlice:
		msgs = v.Messages
	default:
		return nil, fmt.Errorf("telegram unexpected messages response %T", res)
	}
	for _, mc := range msgs {
		msg, ok := mc.(*tg.Message)
		if !ok || msg == nil {
			continue
		}
		if msg.ID != msgID {
			continue
		}
		media, ok := msg.Media.(*tg.MessageMediaDocument)
		if !ok {
			return nil, fmt.Errorf("telegram message %d has no document", msgID)
		}
		doc, ok := media.Document.(*tg.Document)
		if !ok || doc == nil {
			return nil, fmt.Errorf("telegram message %d has an empty document", msgID)
		}
		return doc, nil
	}
	return nil, backend.ErrNotFound
}

func mapTelegramLookupError(err error) error {
	if err == nil {
		return nil
	}
	if rpcErr, ok := tgerr.As(err); ok {
		switch {
		case rpcErr.Type == "CHANNEL_INVALID", rpcErr.Type == "CHANNEL_PRIVATE",
			rpcErr.Type == "CHAT_FORBIDDEN", rpcErr.Type == "USER_NOT_PARTICIPANT",
			rpcErr.Type == "CHANNEL_ADMIN_REQUIRED":
			return fmt.Errorf("%w: %w", backend.ErrChannelNotFound, err)
		case rpcErr.Type == "MSG_ID_INVALID":
			return fmt.Errorf("%w: %w", backend.ErrNotFound, err)
		}
	}
	return err
}

func parseChannel(ch backend.Channel) (int64, int64, error) {
	chID, err := strconv.ParseInt(ch.Ref, 10, 64)
	if err != nil || chID == 0 {
		return 0, 0, fmt.Errorf("invalid telegram channel ref %q", ch.Ref)
	}
	accessHash, err := parseAccessHash(ch.Metadata)
	if err != nil {
		return 0, 0, err
	}
	return chID, accessHash, nil
}

func parseAccessHash(meta map[string]string) (int64, error) {
	if meta == nil {
		return 0, errors.New("telegram channel metadata is missing access_hash")
	}
	raw := meta["access_hash"]
	// Metadata loaded from JSONB may use float64-like formatting if re-encoded;
	// it is stored as a JSON string, so ParseInt is exact.
	accessHash, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, errors.New("telegram channel metadata has invalid access_hash")
	}
	return accessHash, nil
}

func documentLocation(doc *tg.Document) *tg.InputDocumentFileLocation {
	return &tg.InputDocumentFileLocation{
		ID:            doc.ID,
		AccessHash:    doc.AccessHash,
		FileReference: append([]byte(nil), doc.FileReference...),
	}
}

func extractCreatedChannel(res tg.UpdatesClass) (*tg.Channel, error) {
	var chats []tg.ChatClass
	switch v := res.(type) {
	case *tg.Updates:
		chats = v.Chats
	case *tg.UpdatesCombined:
		chats = v.Chats
	default:
		return nil, fmt.Errorf("telegram create channel: unexpected response %T", res)
	}
	for _, c := range chats {
		if ch, ok := c.(*tg.Channel); ok {
			return ch, nil
		}
	}
	return nil, errors.New("telegram create channel: response did not include a channel")
}

func extractMessageID(res tg.UpdatesClass, randomID int64) (int, bool) {
	var updates []tg.UpdateClass
	switch v := res.(type) {
	case *tg.Updates:
		updates = v.Updates
	case *tg.UpdatesCombined:
		updates = v.Updates
	default:
		return 0, false
	}
	fallback := 0
	for _, u := range updates {
		switch upd := u.(type) {
		case *tg.UpdateMessageID:
			if upd.RandomID == randomID && upd.ID > 0 {
				return upd.ID, true
			}
		case *tg.UpdateNewChannelMessage:
			if msg, ok := upd.Message.(*tg.Message); ok && msg.ID > 0 && fallback == 0 {
				fallback = msg.ID
			}
		case *tg.UpdateNewMessage:
			if msg, ok := upd.Message.(*tg.Message); ok && msg.ID > 0 && fallback == 0 {
				fallback = msg.ID
			}
		}
	}
	if fallback > 0 {
		return fallback, true
	}
	return 0, false
}

// rangeWriterAt writes downloaded parts into a buffer anchored at base offset.
type rangeWriterAt struct {
	buf  []byte
	base int64
}

func (w *rangeWriterAt) WriteAt(p []byte, off int64) (int, error) {
	start := off - w.base
	rel := int64(0)
	if start < 0 {
		rel = -start
		start = 0
	}
	if start >= int64(len(w.buf)) || rel >= int64(len(p)) {
		return len(p), nil
	}
	copy(w.buf[start:], p[rel:])
	return len(p), nil
}

func randomIDFor(key string) int64 {
	sum := sha256.Sum256([]byte(key))
	v := int64(binary.BigEndian.Uint64(sum[:8]))
	if v == 0 {
		v = 1
	}
	return v
}

func captionFor(key string) string {
	sum := sha256.Sum256([]byte(key))
	return captionPrefix + hex.EncodeToString(sum[:12])
}

func sanitizeFilename(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "chunk.bin"
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
		if b.Len() >= 64 {
			break
		}
	}
	out := strings.Trim(b.String(), "._")
	if out == "" {
		return "chunk.bin"
	}
	return out + ".bin"
}

func truncateRunes(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	runes := []rune(s)
	return string(runes[:max])
}
