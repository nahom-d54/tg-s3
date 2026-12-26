package config

import (
	"encoding/base64"
	"strings"
	"testing"
)

func setBaseEnv(t *testing.T) {
	t.Helper()
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/tgs3")
	t.Setenv("STORAGE_BACKEND", "filesystem")
	t.Setenv("STORAGE_ENCRYPTION_ENABLED", "true")
	t.Setenv("STORAGE_ENCRYPTION_ALGORITHM", "AES-256-GCM")
	t.Setenv("STORAGE_ENCRYPTION_KEY", key)
	t.Setenv("MANAGEMENT_ADMIN_TOKEN", "admin-token")
}

func TestLoadEncryptionEnabled(t *testing.T) {
	setBaseEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !cfg.StorageEncryptionEnabled {
		t.Fatal("expected encryption enabled")
	}
	if cfg.StorageEncryptionAlgorithm != EncryptionAlgorithmAES256GCM {
		t.Fatalf("algorithm = %q", cfg.StorageEncryptionAlgorithm)
	}
	if len(cfg.StorageEncryptionKey) != 32 {
		t.Fatalf("key length = %d", len(cfg.StorageEncryptionKey))
	}
	if !cfg.SecretsKeyFallback || len(cfg.SecretsEncryptionKey) != 32 {
		t.Fatal("expected secrets key to fall back to storage key")
	}
	if cfg.ChunkSize != 16<<20 {
		t.Fatalf("default chunk size = %d", cfg.ChunkSize)
	}
}

func TestLoadEncryptionDisabled(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("STORAGE_ENCRYPTION_ENABLED", "false")
	t.Setenv("STORAGE_ENCRYPTION_KEY", "")
	secrets := base64.StdEncoding.EncodeToString([]byte("fedcba9876543210fedcba9876543210"))
	t.Setenv("SECRETS_ENCRYPTION_KEY", secrets)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.StorageEncryptionEnabled {
		t.Fatal("expected encryption disabled")
	}
	if len(cfg.StorageEncryptionKey) != 0 {
		t.Fatal("expected no storage key")
	}
	if len(cfg.SecretsEncryptionKey) != 32 {
		t.Fatal("expected secrets key")
	}
}

func TestDisableEncryptionByFlagOnly(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("STORAGE_ENCRYPTION_ENABLED", "false")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.StorageEncryptionEnabled {
		t.Fatal("expected encryption disabled")
	}
	if len(cfg.StorageEncryptionKey) != 32 {
		t.Fatal("existing STORAGE_ENCRYPTION_KEY should still load for legacy decryption and secrets derivation")
	}
	if !cfg.SecretsKeyFallback || len(cfg.SecretsEncryptionKey) != 32 {
		t.Fatal("SECRETS_ENCRYPTION_KEY fallback should still apply when only the enabled flag is flipped")
	}
}

func TestLoadEncryptionEnabledRequiresKey(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("STORAGE_ENCRYPTION_KEY", "")
	_, err := Load()
	if err == nil {
		t.Fatal("expected error when encryption enabled without key")
	}
	if !strings.Contains(err.Error(), "STORAGE_ENCRYPTION_KEY is required") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadRejectsUnknownAlgorithm(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("STORAGE_ENCRYPTION_ALGORITHM", "ROT13")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("expected unsupported algorithm error, got %v", err)
	}
}

func TestLoadRejectsBadKeyLength(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("STORAGE_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString([]byte("short")))
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "32 bytes") {
		t.Fatalf("expected key length error, got %v", err)
	}
}

func TestLoadTelegramRequiresCredentials(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("STORAGE_BACKEND", "telegram")
	_, err := Load()
	if err == nil {
		t.Fatal("expected error for missing telegram credentials")
	}
	if !strings.Contains(err.Error(), "TELEGRAM_API_ID") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestParseSize(t *testing.T) {
	tests := map[string]int64{
		"1024":  1024,
		"16MiB": 16 << 20,
		"5GiB":  5 << 30,
		"2kb":   2048,
	}
	for in, want := range tests {
		got, err := ParseSize(in)
		if err != nil {
			t.Fatalf("ParseSize(%q) error = %v", in, err)
		}
		if got != want {
			t.Fatalf("ParseSize(%q) = %d, want %d", in, got, want)
		}
	}
	if _, err := ParseSize("nope"); err == nil {
		t.Fatal("expected error")
	}
}
