package telegram

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/gotd/td/telegram"
	"github.com/gotd/td/telegram/auth"
	"github.com/gotd/td/tg"
	"github.com/gotd/td/tgerr"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/nahom-d54/tg-s3/internal/security"
)

var (
	// ErrNoActiveAccount means no connected Telegram storage account is available.
	ErrNoActiveAccount = errors.New("telegram: no active connected storage account")
	// ErrLoginNotFound means an interactive login token is unknown or expired.
	ErrLoginNotFound = errors.New("telegram: login session not found or expired")
	// ErrLoginState means an interactive login step was submitted out of order.
	ErrLoginState = errors.New("telegram: invalid login state")
	// ErrUnsupportedLoginStep means Telegram requested a login step tg-s3 does not support.
	ErrUnsupportedLoginStep = errors.New("telegram: unsupported login step")
)

const (
	loginStateCodeRequired     = "code_required"
	loginStatePasswordRequired = "password_required"
	loginStateConnected        = "connected"
)

// Account is the non-secret view of a Telegram storage account.
type Account struct {
	ID              uuid.UUID  `json:"id"`
	Label           string     `json:"label"`
	Status          string     `json:"status"`
	Username        string     `json:"username,omitempty"`
	TelegramUserID  int64      `json:"telegram_user_id,omitempty"`
	Connected       bool       `json:"connected"`
	LastConnectedAt *time.Time `json:"last_connected_at,omitempty"`
	LastError       string     `json:"last_error,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
}

// LoginSession is returned by interactive login steps.
type LoginSession struct {
	Token     string    `json:"token,omitempty"`
	AccountID uuid.UUID `json:"account_id,omitempty"`
	State     string    `json:"state"`
	Hint      string    `json:"hint,omitempty"`
}

// Manager owns Telegram MTProto clients, encrypted sessions, and login flows.
type Manager struct {
	pool            *pgxpool.Pool
	secrets         *security.SecretBox
	apiID           int
	apiHash         string
	logger          *slog.Logger
	uploadThreads   int
	downloadThreads int

	rootCtx context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup

	mu       sync.RWMutex
	runtimes map[uuid.UUID]*runtime
	pending  map[string]*pendingLogin
}

type runtime struct {
	accountID uuid.UUID
	label     string
	client    *telegram.Client
	cancel    context.CancelFunc
	ready     chan struct{}
	readyErr  error
	readyOnce sync.Once
	done      chan struct{}
	connected atomic.Bool
	lastErrMu sync.RWMutex
	lastErr   string
}

func (r *runtime) signalReady(err error) {
	r.readyOnce.Do(func() {
		r.readyErr = err
		close(r.ready)
	})
}

func (r *runtime) waitReady(ctx context.Context) error {
	select {
	case <-r.ready:
		return r.readyErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r *runtime) setLastErr(err error) {
	r.lastErrMu.Lock()
	defer r.lastErrMu.Unlock()
	if err == nil {
		r.lastErr = ""
	} else {
		r.lastErr = err.Error()
	}
}

func (r *runtime) lastError() string {
	r.lastErrMu.RLock()
	defer r.lastErrMu.RUnlock()
	return r.lastErr
}

type pendingLogin struct {
	token      string
	accountID  uuid.UUID
	phone      string
	label      string
	createdAt  time.Time
	expiresAt  time.Time
	client     *telegram.Client
	cancel     context.CancelFunc
	done       chan struct{}
	mem        *memorySessionStorage
	authClient *auth.Client
	authSess   *auth.Session
	state      string
	mu         sync.Mutex
}

// ManagerOptions configures a Manager.
type ManagerOptions struct {
	Pool            *pgxpool.Pool
	Secrets         *security.SecretBox
	APIID           int
	APIHash         string
	UploadThreads   int
	DownloadThreads int
	Logger          *slog.Logger
}

// NewManager constructs a Telegram manager.
func NewManager(opts ManagerOptions) *Manager {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if opts.UploadThreads <= 0 {
		opts.UploadThreads = 4
	}
	if opts.DownloadThreads <= 0 {
		opts.DownloadThreads = 2
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{
		pool:            opts.Pool,
		secrets:         opts.Secrets,
		apiID:           opts.APIID,
		apiHash:         opts.APIHash,
		logger:          logger.With("component", "telegram"),
		uploadThreads:   opts.UploadThreads,
		downloadThreads: opts.DownloadThreads,
		rootCtx:         ctx,
		cancel:          cancel,
		runtimes:        map[uuid.UUID]*runtime{},
		pending:         map[string]*pendingLogin{},
	}
	m.wg.Add(1)
	go m.cleanupPendingLoop()
	return m
}

// Start begins background clients for all active accounts.
func (m *Manager) Start(ctx context.Context) error {
	// Interactive login sessions live in memory only; pending rows left by a
	// previous process can never be completed and would otherwise linger.
	if _, err := m.pool.Exec(ctx, `
		DELETE FROM telegram_accounts
		WHERE status = 'pending' AND session_encrypted IS NULL`); err != nil {
		return fmt.Errorf("clean stale pending telegram accounts: %w", err)
	}
	rows, err := m.pool.Query(ctx, `
		SELECT id, label FROM telegram_accounts
		WHERE status = 'active' AND session_encrypted IS NOT NULL
		ORDER BY created_at`)
	if err != nil {
		return fmt.Errorf("list telegram accounts: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var label string
		if err := rows.Scan(&id, &label); err != nil {
			return err
		}
		m.startRuntime(id, label)
	}
	return rows.Err()
}

// Close stops all Telegram clients and pending logins.
func (m *Manager) Close() error {
	m.cancel()
	m.mu.Lock()
	pending := make([]*pendingLogin, 0, len(m.pending))
	for _, p := range m.pending {
		pending = append(pending, p)
	}
	m.pending = map[string]*pendingLogin{}
	m.mu.Unlock()
	for _, p := range pending {
		p.cancel()
		<-p.done
	}
	m.wg.Wait()
	return nil
}

func (m *Manager) deviceConfig() telegram.DeviceConfig {
	return telegram.DeviceConfig{
		DeviceModel:    "tg-s3",
		SystemVersion:  "1.0",
		AppVersion:     "0.1.0",
		SystemLangCode: "en",
		LangPack:       "tdesktop",
		LangCode:       "en",
	}
}

func (m *Manager) startRuntime(accountID uuid.UUID, label string) *runtime {
	m.mu.Lock()
	if existing, ok := m.runtimes[accountID]; ok {
		m.mu.Unlock()
		return existing
	}
	rctx, cancel := context.WithCancel(m.rootCtx)
	storage := &dbSessionStorage{pool: m.pool, secrets: m.secrets, accountID: accountID}
	client := telegram.NewClient(m.apiID, m.apiHash, telegram.Options{
		SessionStorage:   storage,
		Device:           m.deviceConfig(),
		UploadPoolSize:   int64(m.uploadThreads),
		MaxRetries:       3,
		RetryInterval:    2 * time.Second,
		FileConnRequests: 4,
	})
	rt := &runtime{
		accountID: accountID,
		label:     label,
		client:    client,
		cancel:    cancel,
		ready:     make(chan struct{}),
		done:      make(chan struct{}),
	}
	m.runtimes[accountID] = rt
	m.mu.Unlock()

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		defer close(rt.done)
		err := client.Run(rctx, func(ctx context.Context) error {
			rt.connected.Store(true)
			rt.setLastErr(nil)
			rt.signalReady(nil)
			m.recordConnected(accountID)
			<-ctx.Done()
			return ctx.Err()
		})
		rt.connected.Store(false)
		if err != nil && !errors.Is(err, context.Canceled) && m.rootCtx.Err() == nil {
			rt.setLastErr(err)
			rt.signalReady(err)
			m.recordRuntimeError(accountID, err)
			m.logger.Warn("telegram client stopped", "account_id", accountID.String(), "error", err.Error())
		} else {
			rt.signalReady(nil)
		}
		m.mu.Lock()
		if current, ok := m.runtimes[accountID]; ok && current == rt {
			delete(m.runtimes, accountID)
		}
		m.mu.Unlock()
	}()
	return rt
}

func (m *Manager) recordConnected(accountID uuid.UUID) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = m.pool.Exec(ctx, `
		UPDATE telegram_accounts
		SET last_connected_at = now(), last_error = NULL, updated_at = now()
		WHERE id = $1 AND status = 'active'`, accountID)
}

func (m *Manager) recordRuntimeError(accountID uuid.UUID, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	msg := err.Error()
	if len(msg) > 500 {
		msg = msg[:500]
	}
	_, _ = m.pool.Exec(ctx, `
		UPDATE telegram_accounts SET last_error = $2, updated_at = now()
		WHERE id = $1`, accountID, msg)
}

func (m *Manager) getRuntime(accountID uuid.UUID) *runtime {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.runtimes[accountID]
}

// accountRuntime resolves and waits for the runtime for a specific account ref.
func (m *Manager) accountRuntime(ctx context.Context, accountRef string) (*runtime, error) {
	if accountRef != "" {
		accountID, err := uuid.Parse(accountRef)
		if err != nil {
			return nil, fmt.Errorf("invalid telegram account reference: %w", err)
		}
		rt := m.getRuntime(accountID)
		if rt == nil {
			var label, status string
			var hasSession bool
			err := m.pool.QueryRow(ctx, `
				SELECT label, status, session_encrypted IS NOT NULL
				FROM telegram_accounts WHERE id = $1`, accountID).Scan(&label, &status, &hasSession)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, ErrNoActiveAccount
			}
			if err != nil {
				return nil, err
			}
			if status != "active" || !hasSession {
				return nil, ErrNoActiveAccount
			}
			rt = m.startRuntime(accountID, label)
		}
		if err := rt.waitReady(ctx); err != nil {
			return nil, fmt.Errorf("telegram account not ready: %w", err)
		}
		return rt, nil
	}

	// Pick any active connected account.
	rt, err := m.pickRuntime(ctx)
	if err != nil {
		return nil, err
	}
	return rt, nil
}

func (m *Manager) pickRuntime(ctx context.Context) (*runtime, error) {
	rows, err := m.pool.Query(ctx, `
		SELECT id, label FROM telegram_accounts
		WHERE status = 'active' AND session_encrypted IS NOT NULL
		ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var candidates []struct {
		id    uuid.UUID
		label string
	}
	for rows.Next() {
		var c struct {
			id    uuid.UUID
			label string
		}
		if err := rows.Scan(&c.id, &c.label); err != nil {
			return nil, err
		}
		candidates = append(candidates, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(candidates) == 0 {
		return nil, ErrNoActiveAccount
	}
	var lastErr error
	for _, c := range candidates {
		rt := m.getRuntime(c.id)
		if rt == nil {
			rt = m.startRuntime(c.id, c.label)
		}
		if rt.connected.Load() {
			return rt, nil
		}
		waitCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := rt.waitReady(waitCtx)
		cancel()
		if err == nil && rt.connected.Load() {
			return rt, nil
		}
		if err == nil {
			err = errors.New("telegram account is disconnected")
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoActiveAccount, lastErr)
	}
	return nil, ErrNoActiveAccount
}

// ListAccounts returns non-secret metadata for all Telegram accounts.
func (m *Manager) ListAccounts(ctx context.Context) ([]Account, error) {
	rows, err := m.pool.Query(ctx, `
		SELECT id, label, status, COALESCE(username, ''), COALESCE(telegram_user_id, 0),
		       last_connected_at, COALESCE(last_error, ''), created_at
		FROM telegram_accounts
		ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Account
	for rows.Next() {
		var a Account
		if err := rows.Scan(&a.ID, &a.Label, &a.Status, &a.Username, &a.TelegramUserID,
			&a.LastConnectedAt, &a.LastError, &a.CreatedAt); err != nil {
			return nil, err
		}
		a.Connected = m.isConnected(a.ID)
		out = append(out, a)
	}
	return out, rows.Err()
}

func (m *Manager) isConnected(id uuid.UUID) bool {
	rt := m.getRuntime(id)
	if rt == nil {
		return false
	}
	return rt.connected.Load()
}

// StartLogin begins interactive MTProto login and sends a login code via Telegram.
func (m *Manager) StartLogin(ctx context.Context, label, phone string) (LoginSession, error) {
	label = strings.TrimSpace(label)
	phone = strings.TrimSpace(phone)
	if phone == "" {
		return LoginSession{}, errors.New("phone number is required")
	}
	if label == "" {
		label = "Telegram storage account"
	}
	accountID := uuid.New()
	encryptedPhone, err := m.secrets.Encrypt([]byte(phone), phoneAAD(accountID))
	if err != nil {
		return LoginSession{}, err
	}
	if _, err := m.pool.Exec(ctx, `
		INSERT INTO telegram_accounts (id, label, phone_number_encrypted, status)
		VALUES ($1, $2, $3, 'pending')`, accountID, label, encryptedPhone); err != nil {
		return LoginSession{}, fmt.Errorf("create pending telegram account: %w", err)
	}

	token, err := security.GenerateToken(24)
	if err != nil {
		_, _ = m.pool.Exec(context.Background(), `DELETE FROM telegram_accounts WHERE id = $1 AND status = 'pending'`, accountID)
		return LoginSession{}, err
	}

	mem := newMemorySessionStorage()
	rctx, cancel := context.WithCancel(m.rootCtx)
	client := telegram.NewClient(m.apiID, m.apiHash, telegram.Options{
		SessionStorage: mem,
		Device:         m.deviceConfig(),
	})
	ready := make(chan struct{})
	done := make(chan struct{})
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		defer close(done)
		_ = client.Run(rctx, func(ctx context.Context) error {
			close(ready)
			<-ctx.Done()
			return ctx.Err()
		})
	}()

	cleanup := func() {
		cancel()
		_ = done
		_, _ = m.pool.Exec(context.Background(), `DELETE FROM telegram_accounts WHERE id = $1 AND status = 'pending'`, accountID)
	}

	readyCtx, readyCancel := context.WithTimeout(ctx, 30*time.Second)
	defer readyCancel()
	select {
	case <-ready:
	case <-readyCtx.Done():
		cleanup()
		return LoginSession{}, fmt.Errorf("connect to telegram: %w", readyCtx.Err())
	}

	p := &pendingLogin{
		token:      token,
		accountID:  accountID,
		phone:      phone,
		label:      label,
		createdAt:  time.Now(),
		expiresAt:  time.Now().Add(10 * time.Minute),
		client:     client,
		cancel:     cancel,
		done:       done,
		mem:        mem,
		authClient: client.Auth(),
		authSess:   auth.NewSession(client.Auth(), phone, auth.SessionOptions{}),
		state:      loginStateCodeRequired,
	}

	startCtx, startCancel := context.WithTimeout(ctx, 60*time.Second)
	var state auth.State
	err = rpcWithFloodWait(startCtx, m.logger, "auth.sendCode", func(ctx context.Context) error {
		var callErr error
		state, callErr = p.authSess.Start(ctx)
		return callErr
	})
	startCancel()
	if err != nil {
		cancel()
		<-done
		_, _ = m.pool.Exec(context.Background(), `DELETE FROM telegram_accounts WHERE id = $1 AND status = 'pending'`, accountID)
		return LoginSession{}, sanitizeAuthError(err)
	}
	mapped, hint, err := mapAuthState(state)
	if err != nil {
		cancel()
		<-done
		_, _ = m.pool.Exec(context.Background(), `DELETE FROM telegram_accounts WHERE id = $1 AND status = 'pending'`, accountID)
		return LoginSession{}, err
	}
	if mapped == loginStateConnected {
		// Unlikely for a fresh session, but handle it uniformly.
		sess, err := m.finalizeLogin(ctx, p)
		return sess, err
	}
	p.state = mapped
	m.mu.Lock()
	m.pending[token] = p
	m.mu.Unlock()
	return LoginSession{Token: token, AccountID: accountID, State: p.state, Hint: hint}, nil
}

func mapAuthState(state auth.State) (mapped, hint string, err error) {
	switch st := state.(type) {
	case auth.WaitCode:
		return loginStateCodeRequired, "", nil
	case auth.WaitPassword:
		return loginStatePasswordRequired, st.Hint, nil
	case auth.WaitRegistration:
		return "", "", fmt.Errorf("%w: this phone number is not registered on Telegram; create the account first, then retry", ErrUnsupportedLoginStep)
	case auth.WaitEmailAddress:
		return "", "", fmt.Errorf("%w: Telegram requested login email verification, which is not supported", ErrUnsupportedLoginStep)
	case auth.WaitEmailCode:
		return "", "", fmt.Errorf("%w: Telegram requested a login email code, which is not supported", ErrUnsupportedLoginStep)
	case auth.WaitPayment:
		return "", "", fmt.Errorf("%w: Telegram requires payment verification", ErrUnsupportedLoginStep)
	case auth.Ready:
		return loginStateConnected, "", nil
	default:
		return "", "", fmt.Errorf("%w: unexpected Telegram auth state %T", ErrUnsupportedLoginStep, state)
	}
}

// SubmitCode submits the Telegram login code for a pending login.
func (m *Manager) SubmitCode(ctx context.Context, token, code string) (LoginSession, error) {
	p, err := m.lookupPending(token)
	if err != nil {
		return LoginSession{}, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.state != loginStateCodeRequired {
		return LoginSession{}, fmt.Errorf("%w: code is not expected in state %q", ErrLoginState, p.state)
	}
	if strings.TrimSpace(code) == "" {
		return LoginSession{}, errors.New("login code is required")
	}
	callCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	var state auth.State
	err = rpcWithFloodWait(callCtx, m.logger, "auth.signIn", func(ctx context.Context) error {
		var callErr error
		state, callErr = p.authSess.Code(ctx, strings.TrimSpace(code))
		return callErr
	})
	cancel()
	if err != nil {
		return LoginSession{}, sanitizeAuthError(err)
	}
	mapped, hint, err := mapAuthState(state)
	if err != nil {
		return LoginSession{}, err
	}
	if mapped == loginStateConnected {
		return m.finalizeLogin(ctx, p)
	}
	p.state = mapped
	return LoginSession{Token: p.token, AccountID: p.accountID, State: p.state, Hint: hint}, nil
}

// SubmitPassword submits the Telegram 2FA password for a pending login.
func (m *Manager) SubmitPassword(ctx context.Context, token, password string) (LoginSession, error) {
	p, err := m.lookupPending(token)
	if err != nil {
		return LoginSession{}, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.state != loginStatePasswordRequired {
		return LoginSession{}, fmt.Errorf("%w: password is not expected in state %q", ErrLoginState, p.state)
	}
	if password == "" {
		return LoginSession{}, errors.New("password is required")
	}
	callCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	var state auth.State
	err = rpcWithFloodWait(callCtx, m.logger, "auth.checkPassword", func(ctx context.Context) error {
		var callErr error
		state, callErr = p.authSess.Password(ctx, auth.PasswordHashFor([]byte(password)))
		return callErr
	})
	cancel()
	if err != nil {
		return LoginSession{}, sanitizeAuthError(err)
	}
	mapped, hint, err := mapAuthState(state)
	if err != nil {
		return LoginSession{}, err
	}
	if mapped == loginStateConnected {
		return m.finalizeLogin(ctx, p)
	}
	p.state = mapped
	return LoginSession{Token: p.token, AccountID: p.accountID, State: p.state, Hint: hint}, nil
}

func (m *Manager) finalizeLogin(ctx context.Context, p *pendingLogin) (LoginSession, error) {
	callCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	var user *tg.User
	err := rpcWithFloodWait(callCtx, m.logger, "users.getSelf", func(ctx context.Context) error {
		var callErr error
		user, callErr = p.client.Self(ctx)
		return callErr
	})
	if err != nil {
		return LoginSession{}, fmt.Errorf("verify telegram login: %w", sanitizeAuthError(err))
	}
	sessionBytes, err := p.mem.LoadSession(callCtx)
	if err != nil {
		return LoginSession{}, fmt.Errorf("load new telegram session: %w", err)
	}
	encrypted, err := m.secrets.Encrypt(sessionBytes, sessionAAD(p.accountID))
	if err != nil {
		return LoginSession{}, err
	}
	_, err = m.pool.Exec(callCtx, `
		UPDATE telegram_accounts
		SET session_encrypted = $1, telegram_user_id = $2, username = $3,
		    status = 'active', last_connected_at = now(), last_error = NULL, updated_at = now()
		WHERE id = $4`, encrypted, user.ID, user.Username, p.accountID)
	if err != nil {
		return LoginSession{}, fmt.Errorf("persist telegram account: %w", err)
	}

	// Stop the temporary login client before starting the persistent runtime.
	p.cancel()
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
	}
	m.mu.Lock()
	delete(m.pending, p.token)
	m.mu.Unlock()

	rt := m.startRuntime(p.accountID, p.label)
	waitCtx, waitCancel := context.WithTimeout(ctx, 20*time.Second)
	defer waitCancel()
	if err := rt.waitReady(waitCtx); err != nil {
		// The session is persisted; reconciling/reconnecting later will recover.
		m.logger.Warn("telegram account persisted but runtime not ready yet",
			"account_id", p.accountID.String(), "error", err.Error())
	}
	return LoginSession{AccountID: p.accountID, State: loginStateConnected}, nil
}

func (m *Manager) lookupPending(token string) (*pendingLogin, error) {
	m.mu.RLock()
	p := m.pending[token]
	m.mu.RUnlock()
	if p == nil {
		return nil, ErrLoginNotFound
	}
	if time.Now().After(p.expiresAt) {
		m.dropPending(token, p)
		return nil, ErrLoginNotFound
	}
	return p, nil
}

func (m *Manager) dropPending(token string, p *pendingLogin) {
	m.mu.Lock()
	if cur := m.pending[token]; cur == p {
		delete(m.pending, token)
	}
	m.mu.Unlock()
	p.cancel()
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = m.pool.Exec(ctx, `DELETE FROM telegram_accounts WHERE id = $1 AND status = 'pending'`, p.accountID)
}

// CancelLogin aborts a pending login and removes the pending account row.
func (m *Manager) CancelLogin(ctx context.Context, token string) error {
	p, err := m.lookupPending(token)
	if err != nil {
		return err
	}
	m.dropPending(token, p)
	return nil
}

func (m *Manager) cleanupPendingLoop() {
	defer m.wg.Done()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-m.rootCtx.Done():
			return
		case <-ticker.C:
			now := time.Now()
			m.mu.RLock()
			var expired []*pendingLogin
			for _, p := range m.pending {
				if now.After(p.expiresAt) {
					expired = append(expired, p)
				}
			}
			m.mu.RUnlock()
			for _, p := range expired {
				m.dropPending(p.token, p)
			}
		}
	}
}

// DisconnectAccount stops a client but keeps its encrypted session for reconnect.
func (m *Manager) DisconnectAccount(ctx context.Context, accountID uuid.UUID) error {
	if err := m.stopRuntime(ctx, accountID); err != nil {
		return err
	}
	tag, err := m.pool.Exec(ctx, `
		UPDATE telegram_accounts SET status = 'disconnected', updated_at = now()
		WHERE id = $1 AND status <> 'revoked'`, accountID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("telegram account %s not found or revoked", accountID)
	}
	return nil
}

// ReconnectAccount restarts a disconnected client using its stored session.
func (m *Manager) ReconnectAccount(ctx context.Context, accountID uuid.UUID) error {
	var label, status string
	var hasSession bool
	err := m.pool.QueryRow(ctx, `
		SELECT label, status, session_encrypted IS NOT NULL
		FROM telegram_accounts WHERE id = $1`, accountID).Scan(&label, &status, &hasSession)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("telegram account %s not found", accountID)
	}
	if err != nil {
		return err
	}
	if status == "revoked" || !hasSession {
		return errors.New("telegram account has no stored session; log in again")
	}
	if _, err := m.pool.Exec(ctx, `
		UPDATE telegram_accounts SET status = 'active', last_error = NULL, updated_at = now()
		WHERE id = $1`, accountID); err != nil {
		return err
	}
	rt := m.startRuntime(accountID, label)
	waitCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := rt.waitReady(waitCtx); err != nil {
		return fmt.Errorf("telegram account reconnect: %w", err)
	}
	return nil
}

// RevokeAccount logs the account out on Telegram and destroys its stored session.
func (m *Manager) RevokeAccount(ctx context.Context, accountID uuid.UUID) error {
	rt := m.getRuntime(accountID)
	if rt != nil {
		callCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		_ = rt.waitReady(callCtx)
		authorized := false
		_ = rpcWithFloodWait(callCtx, m.logger, "auth.status", func(ctx context.Context) error {
			status, callErr := rt.client.Auth().Status(ctx)
			if callErr != nil {
				return callErr
			}
			authorized = status.Authorized
			return nil
		})
		if authorized {
			_ = rpcWithFloodWait(callCtx, m.logger, "auth.logOut", func(ctx context.Context) error {
				_, callErr := rt.client.LogOut(ctx)
				return callErr
			})
		}
		cancel()
	}
	if err := m.stopRuntime(ctx, accountID); err != nil {
		return err
	}
	tag, err := m.pool.Exec(ctx, `
		UPDATE telegram_accounts
		SET session_encrypted = NULL, phone_number_encrypted = NULL, status = 'revoked',
		    username = NULL, last_error = NULL, updated_at = now()
		WHERE id = $1`, accountID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("telegram account %s not found", accountID)
	}
	return nil
}

func (m *Manager) stopRuntime(ctx context.Context, accountID uuid.UUID) error {
	m.mu.Lock()
	rt := m.runtimes[accountID]
	if rt != nil {
		delete(m.runtimes, accountID)
	}
	m.mu.Unlock()
	if rt == nil {
		return nil
	}
	rt.cancel()
	select {
	case <-rt.done:
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(10 * time.Second):
	}
	return nil
}

// HealthCheckAccount verifies connectivity and authorization for one account.
func (m *Manager) HealthCheckAccount(ctx context.Context, accountID uuid.UUID) error {
	rt := m.getRuntime(accountID)
	if rt == nil {
		var label, status string
		var hasSession bool
		err := m.pool.QueryRow(ctx, `
			SELECT label, status, session_encrypted IS NOT NULL
			FROM telegram_accounts WHERE id = $1`, accountID).Scan(&label, &status, &hasSession)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("telegram account %s not found", accountID)
		}
		if err != nil {
			return err
		}
		if status != "active" || !hasSession {
			return ErrNoActiveAccount
		}
		rt = m.startRuntime(accountID, label)
	}
	waitCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := rt.waitReady(waitCtx); err != nil {
		return err
	}
	var status *auth.Status
	err := rpcWithFloodWait(waitCtx, m.logger, "auth.status", func(ctx context.Context) error {
		var callErr error
		status, callErr = rt.client.Auth().Status(ctx)
		return callErr
	})
	if err != nil {
		return err
	}
	if !status.Authorized {
		_, _ = m.pool.Exec(context.Background(), `
			UPDATE telegram_accounts SET status = 'error', last_error = 'session is no longer authorized', updated_at = now()
			WHERE id = $1 AND status = 'active'`, accountID)
		return errors.New("telegram session is not authorized; revoke and log in again")
	}
	_, _ = m.pool.Exec(waitCtx, `UPDATE telegram_accounts SET last_connected_at = now(), updated_at = now() WHERE id = $1`, accountID)
	return nil
}

func sanitizeAuthError(err error) error {
	if err == nil {
		return nil
	}
	if rpcErr, ok := tgerr.As(err); ok {
		switch {
		case strings.Contains(rpcErr.Type, "PHONE_CODE_INVALID"):
			return errors.New("invalid login code")
		case strings.Contains(rpcErr.Type, "PHONE_CODE_EXPIRED"):
			return errors.New("login code expired; restart login")
		case strings.Contains(rpcErr.Type, "PHONE_CODE_EMPTY"), strings.Contains(rpcErr.Type, "PHONE_CODE_TOO_SHORT"):
			return errors.New("login code is required")
		case strings.Contains(rpcErr.Type, "PASSWORD_HASH_INVALID"):
			return errors.New("invalid two-factor password")
		case strings.Contains(rpcErr.Type, "PHONE_NUMBER_INVALID"):
			return errors.New("invalid phone number")
		case strings.Contains(rpcErr.Type, "PHONE_NUMBER_BANNED"):
			return errors.New("phone number is banned from Telegram")
		case strings.Contains(rpcErr.Type, "PHONE_NUMBER_FLOOD"):
			return errors.New("too many login attempts; wait before retrying")
		case strings.Contains(rpcErr.Type, "API_ID_INVALID"), strings.Contains(rpcErr.Type, "API_ID_PUBLISHED_FLOOD"):
			return errors.New("Telegram API ID is invalid or restricted")
		case strings.Contains(rpcErr.Type, "AUTH_KEY_UNREGISTERED"), strings.Contains(rpcErr.Type, "SESSION_REVOKED"):
			return errors.New("Telegram session is not authorized")
		case strings.HasPrefix(rpcErr.Type, "FLOOD_WAIT"):
			return fmt.Errorf("Telegram rate limit reached (%s); wait and retry", rpcErr.Type)
		}
		return fmt.Errorf("Telegram rejected the request (%s)", rpcErr.Type)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("Telegram request timed out")
	}
	if errors.Is(err, context.Canceled) {
		return errors.New("Telegram request cancelled")
	}
	return err
}
