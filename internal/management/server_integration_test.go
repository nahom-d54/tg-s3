package management_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nahom-d54/tg-s3/internal/testutil"
	"time"

	"github.com/google/uuid"

	"github.com/nahom-d54/tg-s3/internal/auth"
	"github.com/nahom-d54/tg-s3/internal/config"
	"github.com/nahom-d54/tg-s3/internal/database"
	"github.com/nahom-d54/tg-s3/internal/jobs"
	"github.com/nahom-d54/tg-s3/internal/management"
	"github.com/nahom-d54/tg-s3/internal/observability"
	"github.com/nahom-d54/tg-s3/internal/s3"
	"github.com/nahom-d54/tg-s3/internal/security"
	"github.com/nahom-d54/tg-s3/internal/storage/backend/filesystem"
	"github.com/nahom-d54/tg-s3/internal/storage/core"
	"github.com/nahom-d54/tg-s3/internal/storage/encryption"
)

func TestManagementAPI(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping management integration test")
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
	if _, err := pool.Exec(ctx, `TRUNCATE audit_events, jobs, upload_part_chunks, upload_parts, upload_sessions,
		object_chunks, objects, bucket_storage_bindings, storage_channels, buckets, access_keys, users, telegram_accounts CASCADE`); err != nil {
		t.Fatal(err)
	}
	_, _ = pool.Exec(ctx, `INSERT INTO system_settings (key, value) VALUES ('uploads_paused', 'false'::jsonb)
		ON CONFLICT (key) DO UPDATE SET value = 'false'::jsonb`)
	key := bytes.Repeat([]byte{11}, 32)
	secrets, _ := security.NewSecretBox(key)
	kr, _ := encryption.NewKeyring(encryption.Options{Enabled: true, Key: key})
	dir := t.TempDir()
	fs, err := filesystem.New(filepath.Join(dir, "objects"))
	if err != nil {
		t.Fatal(err)
	}
	q := jobs.NewQueue(pool)
	coreSvc, err := core.NewService(core.Options{
		DB: pool, Backend: fs, Keyring: kr, Jobs: q,
		ChunkSize: 1024, MinPartSize: 1500, MaxPartSize: 1 << 20, MaxObjectSize: 1 << 20,
		MaxParts: 100, MaxKeys: 100, BackendMaxAttempts: 2, BackendRetryBase: time.Millisecond,
		UploadSessionTTL: time.Hour, StagingDir: filepath.Join(dir, "staging"), StagingMaxBytes: 8 << 20, MaxConcurrentChunks: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	authSvc := auth.NewService(pool, secrets)
	metrics := observability.NewMetrics()

	s3Srv := httptest.NewServer(&s3.Server{Core: coreSvc, Auth: authSvc, Region: "us-east-1"})
	defer s3Srv.Close()

	const adminToken = "test-admin-token"
	mgmt := &management.Server{
		Pool: pool, Core: coreSvc, Auth: authSvc, Jobs: q, AdminToken: adminToken,
		PublicS3Endpoint: s3Srv.URL, Region: "us-east-1", BackendName: fs.Name(),
		EncryptionEnabled: true, EncryptionAlgorithm: config.EncryptionAlgorithmAES256GCM, EncryptionKeyID: kr.KeyID(),
		Metrics: metrics,
	}
	ts := httptest.NewServer(mgmt.Handler())
	defer ts.Close()

	doJSON := func(method, path, token string, body any) (int, []byte) {
		t.Helper()
		var rdr io.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			rdr = bytes.NewReader(raw)
		}
		req, err := http.NewRequest(method, ts.URL+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, raw
	}

	// Public endpoints.
	for _, path := range []string{"/healthz", "/readyz", "/metrics"} {
		status, body := doJSON(http.MethodGet, path, "", nil)
		if status != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", path, status, body)
		}
		if path == "/metrics" && !strings.Contains(string(body), "tgs3_http_requests_total") {
			t.Fatalf("metrics missing expected collector: %s", body)
		}
	}
	status, body := doJSON(http.MethodGet, "/", "", nil)
	if status != 200 || !strings.Contains(string(body), "operator console") {
		t.Fatalf("dashboard status=%d", status)
	}
	// API requires auth.
	if status, _ := doJSON(http.MethodGet, "/api/v1/status", "", nil); status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d", status)
	}
	if status, _ := doJSON(http.MethodGet, "/api/v1/status", "wrong", nil); status != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d", status)
	}
	status, body = doJSON(http.MethodGet, "/api/v1/status", adminToken, nil)
	if status != 200 {
		t.Fatalf("status endpoint = %d: %s", status, body)
	}
	var statusResp map[string]any
	_ = json.Unmarshal(body, &statusResp)
	enc := statusResp["storage_encryption"].(map[string]any)
	if enc["enabled"] != true || statusResp["backend"] != "filesystem" {
		t.Fatalf("unexpected status: %s", body)
	}

	// Create user and access key.
	status, body = doJSON(http.MethodPost, "/api/v1/users", adminToken, map[string]any{"email": "alice@example.com"})
	if status != http.StatusCreated {
		t.Fatalf("create user = %d: %s", status, body)
	}
	var user auth.User
	_ = json.Unmarshal(body, &user)
	if status, _ := doJSON(http.MethodPost, "/api/v1/users", adminToken, map[string]any{"email": "alice@example.com"}); status != http.StatusConflict {
		t.Fatalf("duplicate user = %d", status)
	}
	status, body = doJSON(http.MethodPost, "/api/v1/users/"+user.ID.String()+"/access-keys", adminToken, map[string]any{"description": "ci"})
	if status != http.StatusCreated {
		t.Fatalf("create key = %d: %s", status, body)
	}
	var createdKey auth.CreatedAccessKey
	_ = json.Unmarshal(body, &createdKey)
	if createdKey.AccessKeyID == "" || createdKey.SecretAccessKey == "" {
		t.Fatalf("missing key material: %s", body)
	}
	// Listing keys must not expose the secret.
	status, body = doJSON(http.MethodGet, "/api/v1/users/"+user.ID.String()+"/access-keys", adminToken, nil)
	if status != 200 || strings.Contains(string(body), createdKey.SecretAccessKey) {
		t.Fatalf("list keys status=%d body=%s", status, body)
	}

	// Create bucket + object owned by alice through the core, then presign via API.
	if _, err := coreSvc.CreateBucket(ctx, &user.ID, "alice-bucket", "us-east-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := coreSvc.PutObject(ctx, core.PutInput{
		BucketName: "alice-bucket", Key: "hello.txt", Body: strings.NewReader("hello management"), ContentLength: 16,
	}); err != nil {
		t.Fatal(err)
	}
	status, body = doJSON(http.MethodPost, "/api/v1/presign", adminToken, map[string]any{
		"access_key_id": createdKey.AccessKeyID, "method": "GET", "bucket": "alice-bucket", "key": "hello.txt", "expires_seconds": 300,
	})
	if status != http.StatusOK {
		t.Fatalf("presign = %d: %s", status, body)
	}
	var presignResp struct {
		URL string `json:"url"`
	}
	_ = json.Unmarshal(body, &presignResp)
	resp, err := http.Get(presignResp.URL)
	if err != nil {
		t.Fatal(err)
	}
	presignedBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(presignedBody) != "hello management" {
		t.Fatalf("presigned fetch status=%d body=%q url=%s", resp.StatusCode, presignedBody, presignResp.URL)
	}

	// A second user cannot presign another user's bucket.
	_, body = doJSON(http.MethodPost, "/api/v1/users", adminToken, map[string]any{"email": "bob@example.com"})
	var bob auth.User
	_ = json.Unmarshal(body, &bob)
	_, body = doJSON(http.MethodPost, "/api/v1/users/"+bob.ID.String()+"/access-keys", adminToken, map[string]any{})
	var bobKey auth.CreatedAccessKey
	_ = json.Unmarshal(body, &bobKey)
	status, _ = doJSON(http.MethodPost, "/api/v1/presign", adminToken, map[string]any{
		"access_key_id": bobKey.AccessKeyID, "bucket": "alice-bucket", "key": "hello.txt",
	})
	if status != http.StatusForbidden {
		t.Fatalf("cross-tenant presign = %d", status)
	}

	// Manifests export.
	status, body = doJSON(http.MethodGet, "/api/v1/manifests?bucket=alice-bucket", adminToken, nil)
	if status != 200 {
		t.Fatalf("manifests = %d: %s", status, body)
	}
	lines := strings.Split(strings.TrimSpace(string(body)), "\n")
	if len(lines) != 1 {
		t.Fatalf("manifest lines = %d: %s", len(lines), body)
	}
	var mf map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &mf); err != nil || mf["manifest_version"] != float64(1) || mf["object_key"] != "hello.txt" {
		t.Fatalf("manifest = %s err=%v", lines[0], err)
	}
	// Object inspection.
	obj, err := coreSvc.HeadObject(ctx, "alice-bucket", "hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	if status, body := doJSON(http.MethodGet, "/api/v1/objects/"+obj.ID.String(), adminToken, nil); status != 200 || !strings.Contains(string(body), "hello.txt") {
		t.Fatalf("get object status=%d body=%s", status, body)
	}
	if status, _ := doJSON(http.MethodGet, "/api/v1/objects/"+uuid.NewString(), adminToken, nil); status != http.StatusNotFound {
		t.Fatalf("missing object status = %d", status)
	}

	// Pause uploads.
	status, body = doJSON(http.MethodPost, "/api/v1/system/uploads-pause", adminToken, map[string]any{"paused": true})
	if status != 200 || !strings.Contains(string(body), "true") {
		t.Fatalf("pause = %d: %s", status, body)
	}
	if _, err := coreSvc.PutObject(ctx, core.PutInput{BucketName: "alice-bucket", Key: "blocked", Body: strings.NewReader("x"), ContentLength: 1}); err == nil {
		t.Fatal("upload should be paused")
	}
	status, _ = doJSON(http.MethodPost, "/api/v1/system/uploads-pause", adminToken, map[string]any{"paused": false})
	if status != 200 {
		t.Fatalf("resume = %d", status)
	}

	// Reconcile with empty body enqueues jobs.
	status, body = doJSON(http.MethodPost, "/api/v1/reconcile", adminToken, nil)
	if status != http.StatusAccepted {
		t.Fatalf("reconcile = %d: %s", status, body)
	}
	var recResp struct {
		Enqueued int `json:"enqueued"`
	}
	_ = json.Unmarshal(body, &recResp)
	if recResp.Enqueued < 1 {
		t.Fatalf("reconcile enqueued = %d", recResp.Enqueued)
	}
	status, body = doJSON(http.MethodPost, "/api/v1/reconcile", adminToken, map[string]any{"bucket": "alice-bucket"})
	if status != http.StatusAccepted {
		t.Fatalf("bucket reconcile = %d: %s", status, body)
	}
	// Jobs listing contains queued jobs.
	status, body = doJSON(http.MethodGet, "/api/v1/jobs", adminToken, nil)
	if status != 200 || !strings.Contains(string(body), "reconcile_bucket") {
		t.Fatalf("jobs = %d: %s", status, body)
	}
	// Retry a failed job.
	var failedJobID uuid.UUID
	if err := pool.QueryRow(ctx, `
		INSERT INTO jobs (job_type, payload, status, attempts, max_attempts, last_error)
		VALUES ('verify_object', '{}'::jsonb, 'failed', 3, 3, 'boom') RETURNING id`).Scan(&failedJobID); err != nil {
		t.Fatal(err)
	}
	if status, body := doJSON(http.MethodPost, "/api/v1/jobs/"+failedJobID.String()+"/retry", adminToken, nil); status != 200 {
		t.Fatalf("retry job = %d: %s", status, body)
	}

	// Disable user -> presign fails.
	status, _ = doJSON(http.MethodPatch, "/api/v1/users/"+user.ID.String(), adminToken, map[string]any{"status": "disabled"})
	if status != 200 {
		t.Fatalf("disable user = %d", status)
	}
	status, _ = doJSON(http.MethodPost, "/api/v1/presign", adminToken, map[string]any{
		"access_key_id": createdKey.AccessKeyID, "bucket": "alice-bucket", "key": "hello.txt",
	})
	if status != http.StatusNotFound {
		t.Fatalf("disabled user presign = %d", status)
	}
	doJSON(http.MethodPatch, "/api/v1/users/"+user.ID.String(), adminToken, map[string]any{"status": "active"})

	// Revoke key.
	if status, _ := doJSON(http.MethodDelete, "/api/v1/access-keys/"+createdKey.AccessKeyID, adminToken, nil); status != http.StatusNoContent {
		t.Fatalf("revoke key = %d", status)
	}
	if status, _ := doJSON(http.MethodDelete, "/api/v1/access-keys/"+createdKey.AccessKeyID, adminToken, nil); status != http.StatusNotFound {
		t.Fatalf("second revoke = %d", status)
	}

	// Audit events exist and never contain secret material.
	status, body = doJSON(http.MethodGet, "/api/v1/audit?limit=100", adminToken, nil)
	if status != 200 || !strings.Contains(string(body), "access_key.created") || !strings.Contains(string(body), "presign.created") {
		t.Fatalf("audit = %d: %s", status, body)
	}
	if strings.Contains(string(body), createdKey.SecretAccessKey) || strings.Contains(string(body), adminToken) {
		t.Fatal("audit events leaked a secret")
	}

	// Telegram endpoints gracefully report unavailable backend.
	status, body = doJSON(http.MethodGet, "/api/v1/telegram/accounts", adminToken, nil)
	if status != 200 || !strings.Contains(string(body), "filesystem") {
		t.Fatalf("telegram accounts = %d: %s", status, body)
	}
	status, _ = doJSON(http.MethodPost, "/api/v1/telegram/login/start", adminToken, map[string]any{"phone": "+15551234567"})
	if status != http.StatusServiceUnavailable {
		t.Fatalf("telegram login start = %d", status)
	}
}
