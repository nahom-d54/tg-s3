// Package auth manages application users and S3 access keys. Access key
// secrets are stored encrypted at rest and verified by the S3 gateway.
package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/nahom-d54/tg-s3/internal/security"
)

var (
	ErrUserExists   = errors.New("user already exists")
	ErrUserNotFound = errors.New("user not found")
	ErrAccessKeyNot = errors.New("access key not found")
	ErrAccessDenied = errors.New("access denied")
	ErrInvalidInput = errors.New("invalid input")
)

// User is an application identity that owns buckets and S3 access keys.
type User struct {
	ID        uuid.UUID `json:"id"`
	Email     string    `json:"email"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// AccessKey is the non-secret metadata of an S3 access key.
type AccessKey struct {
	ID          uuid.UUID  `json:"id"`
	UserID      uuid.UUID  `json:"user_id"`
	AccessKeyID string     `json:"access_key_id"`
	Description string     `json:"description"`
	Status      string     `json:"status"`
	CreatedAt   time.Time  `json:"created_at"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
}

// CreatedAccessKey includes the secret, which is only returned once at creation.
type CreatedAccessKey struct {
	AccessKey
	SecretAccessKey string `json:"secret_access_key"`
}

// Principal is the authenticated identity behind an S3 request.
type Principal struct {
	UserID      uuid.UUID
	Email       string
	AccessKeyID string
	SecretKey   string
}

func accessKeyAAD(keyID string) []byte {
	return []byte("access-key:" + keyID)
}

// Service provides user and access-key operations backed by PostgreSQL.
type Service struct {
	pool    *pgxpool.Pool
	secrets *security.SecretBox
}

// NewService constructs an auth Service.
func NewService(pool *pgxpool.Pool, secrets *security.SecretBox) *Service {
	return &Service{pool: pool, secrets: secrets}
}

// CreateUser creates an active user with the given email.
func (s *Service) CreateUser(ctx context.Context, email string) (User, error) {
	email = strings.TrimSpace(strings.ToLower(email))
	if email == "" || !strings.Contains(email, "@") {
		return User{}, fmt.Errorf("%w: a valid email address is required", ErrInvalidInput)
	}
	var u User
	err := s.pool.QueryRow(ctx, `
		INSERT INTO users (email) VALUES ($1)
		RETURNING id, email, status, created_at, updated_at`, email).
		Scan(&u.ID, &u.Email, &u.Status, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		var pgErr interface{ Error() string }
		if errors.As(err, &pgErr) && strings.Contains(pgErr.Error(), "users_email_lower_idx") {
			return User{}, ErrUserExists
		}
		return User{}, err
	}
	return u, nil
}

// ListUsers returns all users ordered by creation time.
func (s *Service) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, email, status, created_at, updated_at FROM users ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Email, &u.Status, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// SetUserStatus enables or disables a user.
func (s *Service) SetUserStatus(ctx context.Context, userID uuid.UUID, status string) error {
	if status != "active" && status != "disabled" {
		return fmt.Errorf("%w: status must be active or disabled", ErrInvalidInput)
	}
	tag, err := s.pool.Exec(ctx, `UPDATE users SET status = $2, updated_at = now() WHERE id = $1`, userID, status)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrUserNotFound
	}
	return nil
}

// CreateAccessKey creates an S3 access key for a user and returns its secret once.
func (s *Service) CreateAccessKey(ctx context.Context, userID uuid.UUID, description string) (CreatedAccessKey, error) {
	var status string
	err := s.pool.QueryRow(ctx, `SELECT status FROM users WHERE id = $1`, userID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return CreatedAccessKey{}, ErrUserNotFound
	}
	if err != nil {
		return CreatedAccessKey{}, err
	}
	if status != "active" {
		return CreatedAccessKey{}, fmt.Errorf("%w: user is disabled", ErrInvalidInput)
	}
	keyID, err := security.GenerateAccessKeyID()
	if err != nil {
		return CreatedAccessKey{}, err
	}
	secret, err := security.GenerateSecretAccessKey()
	if err != nil {
		return CreatedAccessKey{}, err
	}
	encrypted, err := s.secrets.Encrypt([]byte(secret), accessKeyAAD(keyID))
	if err != nil {
		return CreatedAccessKey{}, err
	}
	var ak AccessKey
	err = s.pool.QueryRow(ctx, `
		INSERT INTO access_keys (user_id, access_key_id, secret_key_encrypted, description)
		VALUES ($1, $2, $3, $4)
		RETURNING id, user_id, access_key_id, description, status, created_at, last_used_at, revoked_at`,
		userID, keyID, encrypted, strings.TrimSpace(description)).
		Scan(&ak.ID, &ak.UserID, &ak.AccessKeyID, &ak.Description, &ak.Status, &ak.CreatedAt, &ak.LastUsedAt, &ak.RevokedAt)
	if err != nil {
		return CreatedAccessKey{}, err
	}
	return CreatedAccessKey{AccessKey: ak, SecretAccessKey: secret}, nil
}

// ListAccessKeys returns non-secret metadata for a user's access keys.
func (s *Service) ListAccessKeys(ctx context.Context, userID uuid.UUID) ([]AccessKey, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, user_id, access_key_id, description, status, created_at, last_used_at, revoked_at
		FROM access_keys WHERE user_id = $1 ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AccessKey
	for rows.Next() {
		var ak AccessKey
		if err := rows.Scan(&ak.ID, &ak.UserID, &ak.AccessKeyID, &ak.Description, &ak.Status, &ak.CreatedAt, &ak.LastUsedAt, &ak.RevokedAt); err != nil {
			return nil, err
		}
		out = append(out, ak)
	}
	return out, rows.Err()
}

// RevokeAccessKey disables an access key.
func (s *Service) RevokeAccessKey(ctx context.Context, accessKeyID string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE access_keys SET status = 'revoked', revoked_at = now()
		WHERE access_key_id = $1 AND status = 'active'`, accessKeyID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrAccessKeyNot
	}
	return nil
}

// AuthenticateAccessKey resolves and decrypts an active access key.
func (s *Service) AuthenticateAccessKey(ctx context.Context, accessKeyID string) (Principal, error) {
	var p Principal
	var encrypted []byte
	var keyStatus, userStatus string
	err := s.pool.QueryRow(ctx, `
		SELECT k.user_id, u.email, k.secret_key_encrypted, k.status, u.status
		FROM access_keys k JOIN users u ON u.id = k.user_id
		WHERE k.access_key_id = $1`, accessKeyID).
		Scan(&p.UserID, &p.Email, &encrypted, &keyStatus, &userStatus)
	if errors.Is(err, pgx.ErrNoRows) {
		return Principal{}, ErrAccessDenied
	}
	if err != nil {
		return Principal{}, err
	}
	if keyStatus != "active" || userStatus != "active" {
		return Principal{}, ErrAccessDenied
	}
	secret, err := s.secrets.Decrypt(encrypted, accessKeyAAD(accessKeyID))
	if err != nil {
		return Principal{}, fmt.Errorf("decrypt access key: %w", err)
	}
	p.AccessKeyID = accessKeyID
	p.SecretKey = string(secret)
	_, _ = s.pool.Exec(ctx, `
		UPDATE access_keys SET last_used_at = now()
		WHERE access_key_id = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')`, accessKeyID)
	return p, nil
}

// SecretForAccessKey decrypts a key's secret for administrative presigned URL
// generation. The key and its owner must be active.
func (s *Service) SecretForAccessKey(ctx context.Context, accessKeyID string) (Principal, error) {
	return s.AuthenticateAccessKey(ctx, accessKeyID)
}
