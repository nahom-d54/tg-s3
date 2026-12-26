// Package management implements the operator HTTP API and embedded console.
package management

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/nahom-d54/tg-s3/internal/auth"
	"github.com/nahom-d54/tg-s3/internal/jobs"
	"github.com/nahom-d54/tg-s3/internal/observability"
	"github.com/nahom-d54/tg-s3/internal/storage/backend/telegram"
	"github.com/nahom-d54/tg-s3/internal/storage/core"
)

//go:embed dashboard.html
var dashboardHTML []byte

// Server is the management/administration HTTP server.
type Server struct {
	Pool                *pgxpool.Pool
	Core                *core.Service
	Auth                *auth.Service
	Jobs                *jobs.Queue
	Telegram            *telegram.Manager
	AdminToken          string
	PublicS3Endpoint    string
	Region              string
	BackendName         string
	EncryptionEnabled   bool
	EncryptionAlgorithm string
	EncryptionKeyID     string
	Logger              *slog.Logger
	Metrics             *observability.Metrics
	Version             string
}

// Handler builds the management HTTP handler.
func (s *Server) Handler() http.Handler {
	root := http.NewServeMux()
	root.HandleFunc("GET /{$}", s.handleDashboard)
	root.HandleFunc("GET /healthz", s.handleHealthz)
	root.HandleFunc("GET /readyz", s.handleReadyz)
	if s.Metrics != nil {
		root.Handle("GET /metrics", s.Metrics.Handler())
	} else {
		root.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) { http.Error(w, "metrics disabled", http.StatusNotFound) })
	}

	api := http.NewServeMux()
	api.HandleFunc("GET /api/v1/status", s.handleStatus)
	api.HandleFunc("POST /api/v1/users", s.handleCreateUser)
	api.HandleFunc("GET /api/v1/users", s.handleListUsers)
	api.HandleFunc("PATCH /api/v1/users/{id}", s.handleUpdateUser)
	api.HandleFunc("GET /api/v1/users/{id}/access-keys", s.handleListAccessKeys)
	api.HandleFunc("POST /api/v1/users/{id}/access-keys", s.handleCreateAccessKey)
	api.HandleFunc("DELETE /api/v1/access-keys/{accessKeyID}", s.handleRevokeAccessKey)
	api.HandleFunc("GET /api/v1/buckets", s.handleListBuckets)
	api.HandleFunc("GET /api/v1/channels", s.handleListChannels)
	api.HandleFunc("GET /api/v1/telegram/accounts", s.handleListTelegramAccounts)
	api.HandleFunc("POST /api/v1/telegram/login/start", s.handleTelegramLoginStart)
	api.HandleFunc("POST /api/v1/telegram/login/code", s.handleTelegramLoginCode)
	api.HandleFunc("POST /api/v1/telegram/login/password", s.handleTelegramLoginPassword)
	api.HandleFunc("DELETE /api/v1/telegram/login/{token}", s.handleTelegramLoginCancel)
	api.HandleFunc("POST /api/v1/telegram/accounts/{id}/disconnect", s.handleTelegramDisconnect)
	api.HandleFunc("POST /api/v1/telegram/accounts/{id}/reconnect", s.handleTelegramReconnect)
	api.HandleFunc("POST /api/v1/telegram/accounts/{id}/revoke", s.handleTelegramRevoke)
	api.HandleFunc("POST /api/v1/telegram/accounts/{id}/health", s.handleTelegramHealth)
	api.HandleFunc("GET /api/v1/manifests", s.handleExportManifests)
	api.HandleFunc("GET /api/v1/objects/{id}", s.handleGetObject)
	api.HandleFunc("GET /api/v1/jobs", s.handleListJobs)
	api.HandleFunc("POST /api/v1/jobs/{id}/retry", s.handleRetryJob)
	api.HandleFunc("POST /api/v1/jobs/{id}/cancel", s.handleCancelJob)
	api.HandleFunc("POST /api/v1/reconcile", s.handleReconcile)
	api.HandleFunc("POST /api/v1/system/uploads-pause", s.handlePauseUploads)
	api.HandleFunc("GET /api/v1/audit", s.handleListAudit)
	api.HandleFunc("POST /api/v1/presign", s.handlePresign)
	api.HandleFunc("/api/v1/", func(w http.ResponseWriter, r *http.Request) {
		writeJSONError(w, http.StatusNotFound, "not_found", "API endpoint not found")
	})

	root.Handle("/api/v1/", s.requireAdmin(api))

	var handler http.Handler = root
	if s.Metrics != nil {
		handler = s.Metrics.Instrument("management", handler)
	}
	return securityHeaders(handler)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(dashboardHTML)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := s.Pool.Ping(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "not_ready", "error": "database unavailable"})
		return
	}
	if err := s.Core.Backend.Health(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "not_ready", "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ready", "backend": s.BackendName})
}

func (s *Server) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authz := r.Header.Get("Authorization")
		token := ""
		if strings.HasPrefix(strings.ToLower(authz), "bearer ") {
			token = strings.TrimSpace(authz[len("bearer "):])
		}
		if token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(s.AdminToken)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="tg-s3-management"`)
			writeJSONError(w, http.StatusUnauthorized, "unauthorized", "valid management bearer token required")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) log() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.Default()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{"code": code, "message": message},
	})
}

func decodeJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return errors.New("request body is required")
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20+1))
	if err != nil {
		return errors.New("could not read request body")
	}
	if len(raw) > 1<<20 {
		return errors.New("request body is too large")
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errors.New("invalid JSON body")
	}
	if dec.More() {
		return errors.New("invalid JSON body")
	}
	return nil
}

func (s *Server) audit(r *http.Request, action, resourceType, resourceID string, metadata map[string]any) {
	if metadata == nil {
		metadata = map[string]any{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.Core.RecordAudit(ctx, "management", action, resourceType, resourceID, metadata); err != nil {
		s.log().Warn("write audit event failed", "action", action, "error", err.Error())
	}
}
