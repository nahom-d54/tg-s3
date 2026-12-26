package telegram

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/google/uuid"
	"github.com/gotd/td/session"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/nahom-d54/tg-s3/internal/security"
)

func accountAAD(prefix string, accountID uuid.UUID) []byte {
	return []byte(prefix + accountID.String())
}

func phoneAAD(accountID uuid.UUID) []byte   { return accountAAD("telegram-phone:", accountID) }
func sessionAAD(accountID uuid.UUID) []byte { return accountAAD("telegram-session:", accountID) }

// memorySessionStorage keeps gotd's session JSON only in memory during an
// interactive login before it is encrypted and committed to PostgreSQL.
type memorySessionStorage struct {
	mu   sync.Mutex
	data []byte
}

func newMemorySessionStorage() *memorySessionStorage {
	return &memorySessionStorage{}
}

func (m *memorySessionStorage) LoadSession(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.data) == 0 {
		return nil, session.ErrNotFound
	}
	return append([]byte(nil), m.data...), nil
}

func (m *memorySessionStorage) StoreSession(ctx context.Context, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data = append([]byte(nil), data...)
	return nil
}

// dbSessionStorage stores the encrypted MTProto session in PostgreSQL. The
// session blob is encrypted with AES-256-GCM using the application secrets key
// and AAD bound to the account ID.
type dbSessionStorage struct {
	pool      *pgxpool.Pool
	secrets   *security.SecretBox
	accountID uuid.UUID
}

func (s *dbSessionStorage) LoadSession(ctx context.Context) ([]byte, error) {
	var encrypted []byte
	err := s.pool.QueryRow(ctx, `SELECT session_encrypted FROM telegram_accounts WHERE id = $1`, s.accountID).Scan(&encrypted)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && len(encrypted) == 0) {
		return nil, session.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("load telegram session: %w", err)
	}
	plaintext, err := s.secrets.Decrypt(encrypted, sessionAAD(s.accountID))
	if err != nil {
		return nil, fmt.Errorf("decrypt telegram session: %w", err)
	}
	return plaintext, nil
}

func (s *dbSessionStorage) StoreSession(ctx context.Context, data []byte) error {
	encrypted, err := s.secrets.Encrypt(data, sessionAAD(s.accountID))
	if err != nil {
		return fmt.Errorf("encrypt telegram session: %w", err)
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE telegram_accounts
		SET session_encrypted = $1, updated_at = now()
		WHERE id = $2`, encrypted, s.accountID)
	if err != nil {
		return fmt.Errorf("store telegram session: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("store telegram session: account %s not found", s.accountID)
	}
	return nil
}
