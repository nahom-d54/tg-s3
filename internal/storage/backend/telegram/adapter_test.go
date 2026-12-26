package telegram

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/nahom-d54/tg-s3/internal/testutil"

	"github.com/google/uuid"
	"github.com/gotd/td/session"
	"github.com/gotd/td/tg"

	"github.com/nahom-d54/tg-s3/internal/database"
	"github.com/nahom-d54/tg-s3/internal/security"
	"github.com/nahom-d54/tg-s3/internal/storage/backend"
)

func backendChannel(ref, accessHash string) backend.Channel {
	return backend.Channel{Ref: ref, Metadata: map[string]string{"access_hash": accessHash}}
}

func TestRangeWriterAt(t *testing.T) {
	w := &rangeWriterAt{buf: make([]byte, 10), base: 100}
	// Write at start, middle, overlapping boundaries and outside range.
	_, _ = w.WriteAt([]byte("abcde"), 100)
	_, _ = w.WriteAt([]byte("fghij"), 105)
	// Superset part crossing the end is clipped.
	_, _ = w.WriteAt([]byte("XXXXtail"), 104)
	// Completely outside writes are ignored but report full length.
	if n, _ := w.WriteAt([]byte("ignored"), 0); n != 7 {
		t.Fatalf("outside write n = %d", n)
	}
	if n, _ := w.WriteAt([]byte("ignored"), 200); n != 7 {
		t.Fatalf("outside write n = %d", n)
	}
	want := []byte("abcdXXXXta")
	if !bytes.Equal(w.buf, want) {
		t.Fatalf("buf = %q want %q", w.buf, want)
	}
}

func TestDeterministicIDsAndCaptions(t *testing.T) {
	a := randomIDFor("object:123:chunk:0")
	b := randomIDFor("object:123:chunk:0")
	c := randomIDFor("object:123:chunk:1")
	if a == 0 || a != b || a == c {
		t.Fatalf("random IDs: a=%d b=%d c=%d", a, b, c)
	}
	caption := captionFor("object:123:chunk:0")
	if !strings.HasPrefix(caption, "tg-s3:v1:") || len(caption) > 64 {
		t.Fatalf("caption = %q", caption)
	}
	if caption != captionFor("object:123:chunk:0") {
		t.Fatal("caption not deterministic")
	}
}

func TestSanitizeFilenameAndTruncate(t *testing.T) {
	cases := map[string]string{
		"":                       "chunk.bin",
		"../evil/name.txt":       "evil_name.txt.bin",
		"hello world":            "hello_world.bin",
		"a-b_c.1":                "a-b_c.1.bin",
		"....":                   "chunk.bin",
		strings.Repeat("a", 100): strings.Repeat("a", 64) + ".bin",
	}
	for in, want := range cases {
		if got := sanitizeFilename(in); got != want {
			t.Fatalf("sanitizeFilename(%q) = %q, want %q", in, got, want)
		}
	}
	if got := truncateRunes("abcdef", 3); got != "abc" {
		t.Fatalf("truncateRunes = %q", got)
	}
}

func TestExtractMessageIDAndChannel(t *testing.T) {
	randomID := int64(987654321)
	res := &tg.Updates{Updates: []tg.UpdateClass{
		&tg.UpdateMessageID{ID: 42, RandomID: randomID},
	}}
	if id, ok := extractMessageID(res, randomID); !ok || id != 42 {
		t.Fatalf("extractMessageID = %d, %v", id, ok)
	}
	if _, ok := extractMessageID(res, 123); ok {
		t.Fatal("unexpected match for other random id")
	}
	fallback := &tg.Updates{Updates: []tg.UpdateClass{
		&tg.UpdateNewChannelMessage{Message: &tg.Message{ID: 7}},
	}}
	if id, ok := extractMessageID(fallback, randomID); !ok || id != 7 {
		t.Fatalf("fallback id = %d, %v", id, ok)
	}
	ch := &tg.Channel{ID: 555, AccessHash: 777, Title: "tg-s3 bucket"}
	created := &tg.Updates{Chats: []tg.ChatClass{ch}}
	got, err := extractCreatedChannel(created)
	if err != nil || got.ID != 555 || got.AccessHash != 777 {
		t.Fatalf("extractCreatedChannel = %+v err=%v", got, err)
	}
}

func TestParseChannelMetadata(t *testing.T) {
	chID, hash, err := parseChannel(backendChannel("12345", "67890"))
	if err != nil || chID != 12345 || hash != 67890 {
		t.Fatalf("parseChannel = %d %d %v", chID, hash, err)
	}
	if _, _, err := parseChannel(backendChannel("bad", "1")); err == nil {
		t.Fatal("expected invalid channel error")
	}
	if _, _, err := parseChannel(backendChannel("123", "")); err == nil {
		t.Fatal("expected missing access hash error")
	}
}

func TestMemorySessionStorage(t *testing.T) {
	ctx := context.Background()
	m := newMemorySessionStorage()
	if _, err := m.LoadSession(ctx); !errors.Is(err, session.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	orig := []byte(`{"Version":1,"Data":{}}`)
	if err := m.StoreSession(ctx, orig); err != nil {
		t.Fatal(err)
	}
	orig[0] = 'X' // storage must copy input
	got, err := m.LoadSession(ctx)
	if err != nil || got[0] != '{' {
		t.Fatalf("load = %q err=%v", got, err)
	}
}

func TestDBSessionStorageEncryptsAtRest(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping session storage integration test")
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
	if _, err := pool.Exec(ctx, `TRUNCATE telegram_accounts`); err != nil {
		t.Fatal(err)
	}
	secrets, _ := security.NewSecretBox(bytes.Repeat([]byte{4}, 32))
	accountID := uuid.New()
	phoneEnc, _ := secrets.Encrypt([]byte("+15551234567"), phoneAAD(accountID))
	if _, err := pool.Exec(ctx, `
		INSERT INTO telegram_accounts (id, label, phone_number_encrypted, status)
		VALUES ($1, 'test', $2, 'pending')`, accountID, phoneEnc); err != nil {
		t.Fatal(err)
	}
	storage := &dbSessionStorage{pool: pool, secrets: secrets, accountID: accountID}
	if _, err := storage.LoadSession(ctx); !errors.Is(err, session.ErrNotFound) {
		t.Fatalf("fresh account LoadSession = %v", err)
	}
	plaintext := []byte(`{"Version":1,"Data":{"DC":2,"AuthKey":"c2VjcmV0LWF1dGgta2V5"}}`)
	if err := storage.StoreSession(ctx, plaintext); err != nil {
		t.Fatal(err)
	}
	var encrypted []byte
	if err := pool.QueryRow(ctx, `SELECT session_encrypted FROM telegram_accounts WHERE id = $1`, accountID).Scan(&encrypted); err != nil {
		t.Fatal(err)
	}
	if len(encrypted) == 0 || bytes.Contains(encrypted, []byte("AuthKey")) || bytes.Contains(encrypted, []byte("secret-auth-key")) {
		t.Fatal("stored session is not encrypted at rest")
	}
	loaded, err := storage.LoadSession(ctx)
	if err != nil || !bytes.Equal(loaded, plaintext) {
		t.Fatalf("LoadSession = %q err=%v", loaded, err)
	}
	// Ciphertext is AAD-bound to the account ID: moving it to another account fails.
	otherID := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO telegram_accounts (id, label, status) VALUES ($1, 'other', 'active')`, otherID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE telegram_accounts SET session_encrypted = $1 WHERE id = $2`, encrypted, otherID); err != nil {
		t.Fatal(err)
	}
	otherStorage := &dbSessionStorage{pool: pool, secrets: secrets, accountID: otherID}
	if _, err := otherStorage.LoadSession(ctx); err == nil {
		t.Fatal("session ciphertext decrypted under a different account ID")
	}

	// Manager lists metadata without secrets and starts cleanly with accounts.
	mgr := NewManager(ManagerOptions{Pool: pool, Secrets: secrets, APIID: 1, APIHash: "hash"})
	if err := mgr.Start(ctx); err != nil {
		t.Fatalf("Manager.Start: %v", err)
	}
	accounts, err := mgr.ListAccounts(ctx)
	if err != nil || len(accounts) != 2 {
		t.Fatalf("ListAccounts = %+v err=%v", accounts, err)
	}
	for _, a := range accounts {
		if a.Label == "" || strings.Contains(a.Label, "secret") {
			t.Fatalf("unexpected account: %+v", a)
		}
	}
	if err := mgr.Close(); err != nil {
		t.Fatal(err)
	}
}
