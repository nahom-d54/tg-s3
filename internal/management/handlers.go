package management

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/nahom-d54/tg-s3/internal/auth"
	"github.com/nahom-d54/tg-s3/internal/jobs"
	"github.com/nahom-d54/tg-s3/internal/s3/sigv4"
	"github.com/nahom-d54/tg-s3/internal/storage/backend/telegram"
	"github.com/nahom-d54/tg-s3/internal/storage/core"
	"github.com/nahom-d54/tg-s3/internal/storage/manifest"
)

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	stats, err := s.Core.GetStats(r.Context())
	if err != nil {
		s.writeErr(w, err)
		return
	}
	paused, err := s.Core.UploadsPaused(r.Context())
	if err != nil {
		s.writeErr(w, err)
		return
	}
	jobStatus, jobTypes, err := s.Jobs.Stats(r.Context())
	if err != nil {
		s.writeErr(w, err)
		return
	}
	resp := map[string]any{
		"status":  "ok",
		"time":    time.Now().UTC(),
		"version": s.Version,
		"backend": s.BackendName,
		"storage_encryption": map[string]any{
			"enabled":   s.EncryptionEnabled,
			"algorithm": s.EncryptionAlgorithm,
			"key_id":    s.EncryptionKeyID,
		},
		"uploads_paused": paused,
		"stats":          stats,
		"jobs": map[string]any{
			"by_status": jobStatus,
			"by_type":   jobTypes,
		},
	}
	if s.Telegram != nil {
		accounts, err := s.Telegram.ListAccounts(r.Context())
		if err == nil {
			resp["telegram_accounts"] = accounts
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) writeErr(w http.ResponseWriter, err error) {
	s.log().Warn("management API error", "error", err.Error())
	writeJSONError(w, http.StatusInternalServerError, "internal_error", "internal server error")
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email string `json:"email"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	u, err := s.Auth.CreateUser(r.Context(), req.Email)
	if err != nil {
		s.mapAuthError(w, err)
		return
	}
	s.audit(r, "user.created", "user", u.ID.String(), map[string]any{"email": u.Email})
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.Auth.ListUsers(r.Context())
	if err != nil {
		s.writeErr(w, err)
		return
	}
	if users == nil {
		users = []auth.User{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", "invalid user id")
		return
	}
	var req struct {
		Status string `json:"status"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := s.Auth.SetUserStatus(r.Context(), id, req.Status); err != nil {
		s.mapAuthError(w, err)
		return
	}
	s.audit(r, "user.status_changed", "user", id.String(), map[string]any{"status": req.Status})
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "status": req.Status})
}

func (s *Server) handleListAccessKeys(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", "invalid user id")
		return
	}
	keys, err := s.Auth.ListAccessKeys(r.Context(), id)
	if err != nil {
		s.writeErr(w, err)
		return
	}
	if keys == nil {
		keys = []auth.AccessKey{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"access_keys": keys})
}

func (s *Server) handleCreateAccessKey(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", "invalid user id")
		return
	}
	var req struct {
		Description string `json:"description"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	key, err := s.Auth.CreateAccessKey(r.Context(), id, req.Description)
	if err != nil {
		s.mapAuthError(w, err)
		return
	}
	s.audit(r, "access_key.created", "access_key", key.AccessKeyID, map[string]any{
		"user_id": id.String(), "description": key.Description,
	})
	writeJSON(w, http.StatusCreated, key)
}

func (s *Server) handleRevokeAccessKey(w http.ResponseWriter, r *http.Request) {
	keyID := r.PathValue("accessKeyID")
	if keyID == "" {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", "access key id is required")
		return
	}
	if err := s.Auth.RevokeAccessKey(r.Context(), keyID); err != nil {
		s.mapAuthError(w, err)
		return
	}
	s.audit(r, "access_key.revoked", "access_key", keyID, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) mapAuthError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, auth.ErrUserExists):
		writeJSONError(w, http.StatusConflict, "conflict", "a user with that email already exists")
	case errors.Is(err, auth.ErrUserNotFound):
		writeJSONError(w, http.StatusNotFound, "not_found", "user not found")
	case errors.Is(err, auth.ErrAccessKeyNot):
		writeJSONError(w, http.StatusNotFound, "not_found", "active access key not found")
	case errors.Is(err, auth.ErrInvalidInput):
		writeJSONError(w, http.StatusBadRequest, "invalid_request", err.Error())
	default:
		s.writeErr(w, err)
	}
}

func (s *Server) handleListBuckets(w http.ResponseWriter, r *http.Request) {
	buckets, err := s.Core.ListBuckets(r.Context(), nil)
	if err != nil {
		s.writeErr(w, err)
		return
	}
	if buckets == nil {
		buckets = []core.Bucket{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"buckets": buckets})
}

func (s *Server) handleListChannels(w http.ResponseWriter, r *http.Request) {
	channels, err := s.Core.ListChannels(r.Context())
	if err != nil {
		s.writeErr(w, err)
		return
	}
	if channels == nil {
		channels = []core.StorageChannel{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"channels": channels})
}

func (s *Server) requireTelegram(w http.ResponseWriter) bool {
	if s.Telegram == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "telegram_unavailable", "Telegram storage backend is not configured on this server")
		return false
	}
	return true
}

func (s *Server) handleListTelegramAccounts(w http.ResponseWriter, r *http.Request) {
	if s.Telegram == nil {
		writeJSON(w, http.StatusOK, map[string]any{"backend": s.BackendName, "accounts": []telegram.Account{}})
		return
	}
	accounts, err := s.Telegram.ListAccounts(r.Context())
	if err != nil {
		s.writeErr(w, err)
		return
	}
	if accounts == nil {
		accounts = []telegram.Account{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"accounts": accounts})
}

func (s *Server) handleTelegramLoginStart(w http.ResponseWriter, r *http.Request) {
	if !s.requireTelegram(w) {
		return
	}
	var req struct {
		Label string `json:"label"`
		Phone string `json:"phone"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	sess, err := s.Telegram.StartLogin(r.Context(), req.Label, req.Phone)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "telegram_login_failed", err.Error())
		return
	}
	s.audit(r, "telegram.login_started", "telegram_account", sess.AccountID.String(), map[string]any{"label": req.Label})
	writeJSON(w, http.StatusOK, sess)
}

func (s *Server) handleTelegramLoginCode(w http.ResponseWriter, r *http.Request) {
	if !s.requireTelegram(w) {
		return
	}
	var req struct {
		Token string `json:"token"`
		Code  string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	sess, err := s.Telegram.SubmitCode(r.Context(), req.Token, req.Code)
	if err != nil {
		s.mapTelegramLoginError(w, err)
		return
	}
	s.afterLogin(w, r, sess)
}

func (s *Server) handleTelegramLoginPassword(w http.ResponseWriter, r *http.Request) {
	if !s.requireTelegram(w) {
		return
	}
	var req struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	sess, err := s.Telegram.SubmitPassword(r.Context(), req.Token, req.Password)
	if err != nil {
		s.mapTelegramLoginError(w, err)
		return
	}
	s.afterLogin(w, r, sess)
}

func (s *Server) afterLogin(w http.ResponseWriter, r *http.Request, sess telegram.LoginSession) {
	if sess.State == "connected" {
		s.audit(r, "telegram.account_connected", "telegram_account", sess.AccountID.String(), nil)
	}
	writeJSON(w, http.StatusOK, sess)
}

func (s *Server) mapTelegramLoginError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, telegram.ErrLoginNotFound):
		writeJSONError(w, http.StatusNotFound, "login_not_found", "login session not found or expired")
	case errors.Is(err, telegram.ErrLoginState), errors.Is(err, telegram.ErrUnsupportedLoginStep):
		writeJSONError(w, http.StatusBadRequest, "invalid_login_state", err.Error())
	default:
		writeJSONError(w, http.StatusBadRequest, "telegram_login_failed", err.Error())
	}
}

func (s *Server) handleTelegramLoginCancel(w http.ResponseWriter, r *http.Request) {
	if !s.requireTelegram(w) {
		return
	}
	token := r.PathValue("token")
	if err := s.Telegram.CancelLogin(r.Context(), token); err != nil {
		s.mapTelegramLoginError(w, err)
		return
	}
	s.audit(r, "telegram.login_cancelled", "telegram_login", token, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) telegramAccountAction(w http.ResponseWriter, r *http.Request, action string, fn func(*telegram.Manager, uuid.UUID) error) {
	if !s.requireTelegram(w) {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", "invalid account id")
		return
	}
	if err := fn(s.Telegram, id); err != nil {
		writeJSONError(w, http.StatusBadGateway, "telegram_error", err.Error())
		return
	}
	s.audit(r, action, "telegram_account", id.String(), nil)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "status": "ok"})
}

func (s *Server) handleTelegramDisconnect(w http.ResponseWriter, r *http.Request) {
	s.telegramAccountAction(w, r, "telegram.account_disconnected", func(m *telegram.Manager, id uuid.UUID) error {
		return m.DisconnectAccount(r.Context(), id)
	})
}

func (s *Server) handleTelegramReconnect(w http.ResponseWriter, r *http.Request) {
	s.telegramAccountAction(w, r, "telegram.account_reconnected", func(m *telegram.Manager, id uuid.UUID) error {
		return m.ReconnectAccount(r.Context(), id)
	})
}

func (s *Server) handleTelegramRevoke(w http.ResponseWriter, r *http.Request) {
	s.telegramAccountAction(w, r, "telegram.account_revoked", func(m *telegram.Manager, id uuid.UUID) error {
		return m.RevokeAccount(r.Context(), id)
	})
}

func (s *Server) handleTelegramHealth(w http.ResponseWriter, r *http.Request) {
	s.telegramAccountAction(w, r, "telegram.account_health_check", func(m *telegram.Manager, id uuid.UUID) error {
		return m.HealthCheckAccount(r.Context(), id)
	})
}

func (s *Server) handleExportManifests(w http.ResponseWriter, r *http.Request) {
	bucket := r.URL.Query().Get("bucket")
	manifests, err := s.Core.ExportManifests(r.Context(), bucket)
	if err != nil {
		s.writeErr(w, err)
		return
	}
	filename := "tg-s3-manifests-" + time.Now().UTC().Format("20060102T150405Z") + ".jsonl"
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.WriteHeader(http.StatusOK)
	if err := manifest.WriteJSONL(w, manifests); err != nil {
		s.log().Warn("manifest export write failed", "error", err.Error())
		return
	}
	s.audit(r, "manifests.exported", "manifest", bucket, map[string]any{"count": len(manifests), "bucket": bucket})
}

func (s *Server) handleGetObject(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", "invalid object id")
		return
	}
	obj, err := s.Core.ObjectByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, core.ErrObjectNotFound) {
			writeJSONError(w, http.StatusNotFound, "not_found", "object not found")
			return
		}
		s.writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, obj)
}

func (s *Server) handleListJobs(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	list, err := s.Jobs.List(r.Context(), jobs.ListFilter{
		Status: r.URL.Query().Get("status"),
		Type:   r.URL.Query().Get("type"),
		Limit:  limit,
	})
	if err != nil {
		s.writeErr(w, err)
		return
	}
	if list == nil {
		list = []jobs.Job{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": list})
}

func (s *Server) handleRetryJob(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", "invalid job id")
		return
	}
	if err := s.Jobs.Retry(r.Context(), id); err != nil {
		writeJSONError(w, http.StatusConflict, "invalid_state", err.Error())
		return
	}
	s.audit(r, "job.retried", "job", id.String(), nil)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "status": "pending"})
}

func (s *Server) handleCancelJob(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", "invalid job id")
		return
	}
	if err := s.Jobs.Cancel(r.Context(), id); err != nil {
		writeJSONError(w, http.StatusConflict, "invalid_state", err.Error())
		return
	}
	s.audit(r, "job.cancelled", "job", id.String(), nil)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "status": "cancelled"})
}

func (s *Server) handleReconcile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Bucket string `json:"bucket"`
	}
	if r.Body != nil {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20+1))
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_request", "could not read request body")
			return
		}
		if len(raw) > 1<<20 {
			writeJSONError(w, http.StatusBadRequest, "invalid_request", "request body is too large")
			return
		}
		if strings.TrimSpace(string(raw)) != "" {
			if err := json.Unmarshal(raw, &req); err != nil {
				writeJSONError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
				return
			}
		}
	}
	var count int
	var err error
	if req.Bucket != "" {
		count, err = s.Core.ReconcileBucket(r.Context(), req.Bucket)
		if errors.Is(err, core.ErrBucketNotFound) {
			writeJSONError(w, http.StatusNotFound, "not_found", "bucket not found")
			return
		}
	} else {
		count, err = s.Core.EnqueueReconcileAll(r.Context())
	}
	if err != nil {
		s.writeErr(w, err)
		return
	}
	s.audit(r, "storage.reconcile_requested", "system", "reconcile", map[string]any{"bucket": req.Bucket, "enqueued": count})
	writeJSON(w, http.StatusAccepted, map[string]any{"enqueued": count})
}

func (s *Server) handlePauseUploads(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Paused *bool `json:"paused"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.Paused == nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", "paused boolean is required")
		return
	}
	if err := s.Core.SetUploadsPaused(r.Context(), *req.Paused, "management"); err != nil {
		s.writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"uploads_paused": *req.Paused})
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	events, err := s.Core.ListAuditEvents(r.Context(), limit)
	if err != nil {
		s.writeErr(w, err)
		return
	}
	if events == nil {
		events = []core.AuditEvent{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) handlePresign(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AccessKeyID    string `json:"access_key_id"`
		Method         string `json:"method"`
		Bucket         string `json:"bucket"`
		Key            string `json:"key"`
		ExpiresSeconds int    `json:"expires_seconds"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	req.AccessKeyID = strings.TrimSpace(req.AccessKeyID)
	req.Method = strings.ToUpper(strings.TrimSpace(req.Method))
	if req.Method == "" {
		req.Method = http.MethodGet
	}
	if req.AccessKeyID == "" || req.Bucket == "" || req.Key == "" {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", "access_key_id, bucket, and key are required")
		return
	}
	if len(req.Key) > 1024 {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", "object key is too long")
		return
	}
	if req.ExpiresSeconds == 0 {
		req.ExpiresSeconds = 3600
	}
	if req.ExpiresSeconds < 1 || req.ExpiresSeconds > 7*24*3600 {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", "expires_seconds must be between 1 and 604800")
		return
	}
	switch req.Method {
	case http.MethodGet, http.MethodPut, http.MethodHead, http.MethodDelete:
	default:
		writeJSONError(w, http.StatusBadRequest, "invalid_request", "method must be GET, PUT, HEAD, or DELETE")
		return
	}
	principal, err := s.Auth.SecretForAccessKey(r.Context(), req.AccessKeyID)
	if err != nil {
		if errors.Is(err, auth.ErrAccessDenied) {
			writeJSONError(w, http.StatusNotFound, "not_found", "active access key not found")
			return
		}
		s.writeErr(w, err)
		return
	}
	bucket, err := s.Core.GetBucket(r.Context(), req.Bucket)
	if err != nil {
		if errors.Is(err, core.ErrBucketNotFound) {
			writeJSONError(w, http.StatusNotFound, "not_found", "bucket not found")
			return
		}
		s.writeErr(w, err)
		return
	}
	if bucket.OwnerUserID == nil || *bucket.OwnerUserID != principal.UserID {
		writeJSONError(w, http.StatusForbidden, "forbidden", "access key does not own the bucket")
		return
	}
	endpoint, err := url.Parse(s.PublicS3Endpoint)
	if err != nil || endpoint.Host == "" {
		writeJSONError(w, http.StatusInternalServerError, "misconfigured", "PUBLIC_S3_ENDPOINT is not a valid URL")
		return
	}
	presigned, err := sigv4.Presign(sigv4.PresignInput{
		Method:      req.Method,
		Scheme:      endpoint.Scheme,
		Host:        endpoint.Host,
		Path:        "/" + req.Bucket + "/" + req.Key,
		AccessKeyID: req.AccessKeyID,
		SecretKey:   principal.SecretKey,
		Region:      s.Region,
		Service:     "s3",
		Expires:     time.Duration(req.ExpiresSeconds) * time.Second,
		Now:         time.Now().UTC(),
	})
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	s.audit(r, "presign.created", "object", req.Bucket+"/"+req.Key, map[string]any{
		"access_key_id": req.AccessKeyID, "method": req.Method, "expires_seconds": req.ExpiresSeconds,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"url":        presigned,
		"method":     req.Method,
		"expires_in": req.ExpiresSeconds,
		"expires_at": time.Now().UTC().Add(time.Duration(req.ExpiresSeconds) * time.Second),
	})
}
