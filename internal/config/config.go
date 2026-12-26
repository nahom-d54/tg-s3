// Package config loads and validates tg-s3 configuration from the environment.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	StorageBackendTelegram   = "telegram"
	StorageBackendFilesystem = "filesystem"

	EncryptionAlgorithmAES256GCM = "AES-256-GCM"
)

// Config holds all runtime settings for tg-s3.
type Config struct {
	Environment string

	LogLevel  string
	LogFormat string

	S3Addr                   string
	ManagementAddr           string
	PublicS3Endpoint         string
	PublicManagementEndpoint string
	S3Region                 string
	S3VirtualHostDomain      string

	HTTPReadHeaderTimeout time.Duration
	HTTPIdleTimeout       time.Duration
	ShutdownTimeout       time.Duration
	RequestTimeout        time.Duration

	DatabaseURL string
	DBMaxConns  int32

	StorageBackend      string
	StagingDir          string
	StagingMaxBytes     int64
	MaxConcurrentChunks int
	ChunkSize           int64
	MaxObjectSize       int64
	MaxPartSize         int64
	MinPartSize         int64
	MaxParts            int
	MaxKeys             int
	BackendMaxAttempts  int
	BackendRetryBase    time.Duration
	FilesystemDir       string

	// Optional application-level encryption of object data.
	StorageEncryptionEnabled      bool
	StorageEncryptionAlgorithm    string
	StorageEncryptionKey          []byte
	StorageEncryptionPreviousKeys [][]byte

	// Always-on secret protection for S3 secret keys and Telegram sessions.
	// Derived from STORAGE_ENCRYPTION_KEY when SECRETS_ENCRYPTION_KEY is unset.
	SecretsEncryptionKey []byte
	SecretsKeyFallback   bool

	ManagementAdminToken string

	TelegramAPIID                  int
	TelegramAPIHash                string
	TelegramMaxConcurrentTransfers int
	TelegramUploadThreads          int
	TelegramDownloadThreads        int

	UploadSessionTTL time.Duration

	WorkerConcurrency   int
	WorkerPollInterval  time.Duration
	JobLeaseDuration    time.Duration
	JobMaxAttempts      int
	ExpireSweepInterval time.Duration
	ReconcileInterval   time.Duration
}

// Load reads configuration from environment variables and validates common settings.
func Load() (*Config, error) {
	cfg := &Config{
		Environment: getEnv("APP_ENV", "development"),

		LogLevel:  getEnv("LOG_LEVEL", "info"),
		LogFormat: getEnv("LOG_FORMAT", "text"),

		S3Addr:                   getEnv("S3_ADDR", ":9000"),
		ManagementAddr:           getEnv("MANAGEMENT_ADDR", ":9001"),
		PublicS3Endpoint:         strings.TrimRight(getEnv("PUBLIC_S3_ENDPOINT", "http://localhost:9000"), "/"),
		PublicManagementEndpoint: strings.TrimRight(getEnv("PUBLIC_MANAGEMENT_ENDPOINT", "http://localhost:9001"), "/"),
		S3Region:                 getEnv("S3_REGION", "us-east-1"),
		S3VirtualHostDomain:      strings.ToLower(strings.TrimSpace(os.Getenv("S3_VIRTUAL_HOST_DOMAIN"))),

		DatabaseURL: mustEnv("DATABASE_URL"),

		StorageBackend: strings.ToLower(getEnv("STORAGE_BACKEND", StorageBackendTelegram)),
		StagingDir:     getEnv("STORAGE_STAGING_DIR", "./data/staging"),
		FilesystemDir:  getEnv("STORAGE_FILESYSTEM_DIR", "./data/objects"),

		StorageEncryptionAlgorithm: getEnv("STORAGE_ENCRYPTION_ALGORITHM", EncryptionAlgorithmAES256GCM),

		ManagementAdminToken: os.Getenv("MANAGEMENT_ADMIN_TOKEN"),

		TelegramAPIHash: os.Getenv("TELEGRAM_API_HASH"),
	}

	var errs []string
	collect := func(err error) {
		if err != nil {
			errs = append(errs, err.Error())
		}
	}

	var err error
	cfg.StorageEncryptionEnabled, err = parseBool("STORAGE_ENCRYPTION_ENABLED", true)
	collect(err)

	if v := strings.TrimSpace(os.Getenv("STORAGE_ENCRYPTION_KEY")); v != "" {
		key, err := parseKey("STORAGE_ENCRYPTION_KEY", v)
		if err != nil {
			collect(err)
		} else {
			cfg.StorageEncryptionKey = key
		}
	}
	if v := strings.TrimSpace(os.Getenv("STORAGE_ENCRYPTION_PREVIOUS_KEYS")); v != "" {
		for i, raw := range strings.Split(v, ",") {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			key, err := parseKey(fmt.Sprintf("STORAGE_ENCRYPTION_PREVIOUS_KEYS[%d]", i), raw)
			if err != nil {
				collect(err)
				continue
			}
			cfg.StorageEncryptionPreviousKeys = append(cfg.StorageEncryptionPreviousKeys, key)
		}
	}
	if v := strings.TrimSpace(os.Getenv("SECRETS_ENCRYPTION_KEY")); v != "" {
		key, err := parseKey("SECRETS_ENCRYPTION_KEY", v)
		if err != nil {
			collect(err)
		} else {
			cfg.SecretsEncryptionKey = key
		}
	} else if len(cfg.StorageEncryptionKey) == 32 {
		cfg.SecretsEncryptionKey = append([]byte(nil), cfg.StorageEncryptionKey...)
		cfg.SecretsKeyFallback = true
	}

	cfg.DBMaxConns, err = parseInt32("DATABASE_MAX_CONNS", 10)
	collect(err)
	cfg.StagingMaxBytes, err = parseSize("STORAGE_STAGING_MAX_BYTES", 2<<30)
	collect(err)
	cfg.MaxConcurrentChunks, err = parseInt("STORAGE_MAX_CONCURRENT_CHUNKS", 4)
	collect(err)
	cfg.ChunkSize, err = parseSize("STORAGE_CHUNK_SIZE_BYTES", 16<<20)
	collect(err)
	cfg.MaxObjectSize, err = parseSize("S3_MAX_OBJECT_SIZE_BYTES", 5<<40)
	collect(err)
	cfg.MaxPartSize, err = parseSize("S3_MAX_PART_SIZE_BYTES", 5<<30)
	collect(err)
	cfg.MinPartSize, err = parseSize("S3_MIN_PART_SIZE_BYTES", 5<<20)
	collect(err)
	cfg.MaxParts, err = parseInt("S3_MAX_PARTS", 10000)
	collect(err)
	cfg.MaxKeys, err = parseInt("S3_MAX_KEYS", 1000)
	collect(err)
	cfg.BackendMaxAttempts, err = parseInt("STORAGE_BACKEND_MAX_ATTEMPTS", 3)
	collect(err)
	cfg.BackendRetryBase, err = parseDuration("STORAGE_BACKEND_RETRY_BASE_DELAY", 500*time.Millisecond)
	collect(err)

	cfg.TelegramAPIID, err = parseInt("TELEGRAM_API_ID", 0)
	collect(err)
	cfg.TelegramMaxConcurrentTransfers, err = parseInt("TELEGRAM_MAX_CONCURRENT_TRANSFERS", 2)
	collect(err)
	cfg.TelegramUploadThreads, err = parseInt("TELEGRAM_UPLOAD_THREADS", 4)
	collect(err)
	cfg.TelegramDownloadThreads, err = parseInt("TELEGRAM_DOWNLOAD_THREADS", 2)
	collect(err)

	cfg.HTTPReadHeaderTimeout, err = parseDuration("HTTP_READ_HEADER_TIMEOUT", 10*time.Second)
	collect(err)
	cfg.HTTPIdleTimeout, err = parseDuration("HTTP_IDLE_TIMEOUT", 60*time.Second)
	collect(err)
	cfg.ShutdownTimeout, err = parseDuration("HTTP_SHUTDOWN_TIMEOUT", 20*time.Second)
	collect(err)
	cfg.RequestTimeout, err = parseDuration("S3_REQUEST_TIMEOUT", 0)
	collect(err)

	cfg.UploadSessionTTL, err = parseDuration("MULTIPART_UPLOAD_TTL", 7*24*time.Hour)
	collect(err)

	cfg.WorkerConcurrency, err = parseInt("WORKER_CONCURRENCY", 2)
	collect(err)
	cfg.WorkerPollInterval, err = parseDuration("WORKER_POLL_INTERVAL", 2*time.Second)
	collect(err)
	cfg.JobLeaseDuration, err = parseDuration("WORKER_JOB_LEASE_DURATION", 5*time.Minute)
	collect(err)
	cfg.JobMaxAttempts, err = parseInt("WORKER_JOB_MAX_ATTEMPTS", 5)
	collect(err)
	cfg.ExpireSweepInterval, err = parseDuration("WORKER_EXPIRE_SWEEP_INTERVAL", 5*time.Minute)
	collect(err)
	cfg.ReconcileInterval, err = parseDuration("WORKER_RECONCILE_INTERVAL", 24*time.Hour)
	collect(err)

	if err := cfg.Validate(); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("invalid configuration:\n  - %s", strings.Join(errs, "\n  - "))
	}
	return cfg, nil
}

// Validate checks settings common to every process that loads the config.
func (c *Config) Validate() error {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	if c.DatabaseURL == "" {
		add("DATABASE_URL is required")
	}
	if c.S3Addr == "" {
		add("S3_ADDR must not be empty")
	}
	if c.ManagementAddr == "" {
		add("MANAGEMENT_ADDR must not be empty")
	}
	if c.S3Region == "" {
		add("S3_REGION must not be empty")
	}
	if c.ChunkSize <= 0 {
		add("STORAGE_CHUNK_SIZE_BYTES must be positive")
	}
	if c.ChunkSize > 1<<30 {
		add("STORAGE_CHUNK_SIZE_BYTES must be at most 1 GiB")
	}
	if c.MaxObjectSize <= 0 || c.MaxObjectSize < c.ChunkSize {
		add("S3_MAX_OBJECT_SIZE_BYTES must be positive and at least STORAGE_CHUNK_SIZE_BYTES")
	}
	if c.MinPartSize < 0 {
		add("S3_MIN_PART_SIZE_BYTES must not be negative")
	}
	if c.MaxPartSize <= 0 {
		add("S3_MAX_PART_SIZE_BYTES must be positive")
	}
	if c.MaxParts < 1 || c.MaxParts > 10000 {
		add("S3_MAX_PARTS must be between 1 and 10000")
	}
	if c.MaxKeys < 1 || c.MaxKeys > 1000 {
		add("S3_MAX_KEYS must be between 1 and 1000")
	}
	if c.BackendMaxAttempts < 1 {
		add("STORAGE_BACKEND_MAX_ATTEMPTS must be at least 1")
	}
	if c.StagingMaxBytes <= 0 {
		add("STORAGE_STAGING_MAX_BYTES must be positive")
	}
	if c.MaxConcurrentChunks < 1 {
		add("STORAGE_MAX_CONCURRENT_CHUNKS must be at least 1")
	}
	if c.StagingDir == "" {
		add("STORAGE_STAGING_DIR must not be empty")
	}
	if c.TelegramMaxConcurrentTransfers < 1 {
		add("TELEGRAM_MAX_CONCURRENT_TRANSFERS must be at least 1")
	}
	if c.TelegramUploadThreads < 1 {
		add("TELEGRAM_UPLOAD_THREADS must be at least 1")
	}
	if c.TelegramDownloadThreads < 1 {
		add("TELEGRAM_DOWNLOAD_THREADS must be at least 1")
	}
	if c.UploadSessionTTL <= 0 {
		add("MULTIPART_UPLOAD_TTL must be positive")
	}

	// Object data encryption is optional but strictly validated when enabled.
	alg := strings.ToUpper(strings.TrimSpace(c.StorageEncryptionAlgorithm))
	if alg == "" {
		alg = EncryptionAlgorithmAES256GCM
		c.StorageEncryptionAlgorithm = alg
	}
	if alg != EncryptionAlgorithmAES256GCM {
		add("STORAGE_ENCRYPTION_ALGORITHM %q is not supported (supported: %s)", c.StorageEncryptionAlgorithm, EncryptionAlgorithmAES256GCM)
	} else {
		c.StorageEncryptionAlgorithm = alg
	}
	if len(c.StorageEncryptionKey) > 0 && len(c.StorageEncryptionKey) != 32 {
		add("STORAGE_ENCRYPTION_KEY must decode to exactly 32 bytes")
	}
	for i, key := range c.StorageEncryptionPreviousKeys {
		if len(key) != 32 {
			add("STORAGE_ENCRYPTION_PREVIOUS_KEYS[%d] must decode to exactly 32 bytes", i)
		}
	}
	if c.StorageEncryptionEnabled && len(c.StorageEncryptionKey) != 32 {
		add("STORAGE_ENCRYPTION_KEY is required when STORAGE_ENCRYPTION_ENABLED=true (base64-encoded 32 bytes); generate one with `tg-s3-keygen`, or set STORAGE_ENCRYPTION_ENABLED=false to store object data unencrypted")
	}
	if len(c.SecretsEncryptionKey) != 32 {
		add("SECRETS_ENCRYPTION_KEY is required (base64-encoded 32 bytes); it may be omitted when STORAGE_ENCRYPTION_KEY is set, in which case a derived key is used")
	}

	switch c.StorageBackend {
	case StorageBackendTelegram:
		if c.TelegramAPIID <= 0 {
			add("TELEGRAM_API_ID is required when STORAGE_BACKEND=telegram")
		}
		if strings.TrimSpace(c.TelegramAPIHash) == "" {
			add("TELEGRAM_API_HASH is required when STORAGE_BACKEND=telegram")
		}
	case StorageBackendFilesystem:
		if strings.TrimSpace(c.FilesystemDir) == "" {
			add("STORAGE_FILESYSTEM_DIR is required when STORAGE_BACKEND=filesystem")
		}
	default:
		add("STORAGE_BACKEND must be one of %q or %q", StorageBackendTelegram, StorageBackendFilesystem)
	}

	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// ValidateServer validates settings needed only by the HTTP server process.
func (c *Config) ValidateServer() error {
	var problems []string
	if strings.TrimSpace(c.ManagementAdminToken) == "" {
		problems = append(problems, "MANAGEMENT_ADMIN_TOKEN is required for the server process")
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// ValidateWorker validates settings needed only by the worker process.
func (c *Config) ValidateWorker() error {
	var problems []string
	if c.WorkerConcurrency < 1 {
		problems = append(problems, "WORKER_CONCURRENCY must be at least 1")
	}
	if c.WorkerPollInterval <= 0 {
		problems = append(problems, "WORKER_POLL_INTERVAL must be positive")
	}
	if c.JobLeaseDuration < time.Second {
		problems = append(problems, "WORKER_JOB_LEASE_DURATION must be at least 1s")
	}
	if c.JobMaxAttempts < 1 {
		problems = append(problems, "WORKER_JOB_MAX_ATTEMPTS must be at least 1")
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

func mustEnv(key string) string {
	return strings.TrimSpace(os.Getenv(key))
}

func getEnv(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		v = strings.TrimSpace(v)
		if v != "" {
			return v
		}
	}
	return def
}

func parseBool(key string, def bool) (bool, error) {
	raw, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(raw) == "" {
		return def, nil
	}
	v, err := strconv.ParseBool(strings.TrimSpace(raw))
	if err != nil {
		return false, fmt.Errorf("%s must be a boolean (true/false), got %q", key, raw)
	}
	return v, nil
}

func parseInt(key string, def int) (int, error) {
	raw, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(raw) == "" {
		return def, nil
	}
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer, got %q", key, raw)
	}
	return v, nil
}

func parseInt32(key string, def int32) (int32, error) {
	v, err := parseInt(key, int(def))
	if err != nil {
		return 0, err
	}
	return int32(v), nil
}

func parseDuration(key string, def time.Duration) (time.Duration, error) {
	raw, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(raw) == "" {
		return def, nil
	}
	v, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("%s must be a duration such as 30s or 5m, got %q", key, raw)
	}
	return v, nil
}

// parseSize accepts bytes as an integer or with binary/SI suffixes.
func parseSize(key string, def int64) (int64, error) {
	raw, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(raw) == "" {
		return def, nil
	}
	v, err := ParseSize(raw)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return v, nil
}

// ParseSize parses sizes like "1048576", "16MiB", "5GB".
func ParseSize(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("empty size")
	}
	if v, err := strconv.ParseInt(s, 10, 64); err == nil {
		return v, nil
	}
	upper := strings.ToUpper(s)
	units := []struct {
		suffix string
		mult   int64
	}{
		{"TIB", 1 << 40}, {"GIB", 1 << 30}, {"MIB", 1 << 20}, {"KIB", 1 << 10},
		{"TB", 1 << 40}, {"GB", 1 << 30}, {"MB", 1 << 20}, {"KB", 1 << 10}, {"B", 1},
	}
	for _, u := range units {
		if strings.HasSuffix(upper, u.suffix) {
			num := strings.TrimSpace(upper[:len(upper)-len(u.suffix)])
			f, err := strconv.ParseFloat(num, 64)
			if err != nil {
				return 0, fmt.Errorf("invalid size %q", raw)
			}
			return int64(f * float64(u.mult)), nil
		}
	}
	return 0, fmt.Errorf("invalid size %q", raw)
}

func parseKey(name, raw string) ([]byte, error) {
	decoders := []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding}
	for _, dec := range decoders {
		b, err := dec.DecodeString(raw)
		if err == nil {
			if len(b) != 32 {
				return nil, fmt.Errorf("%s must be base64 of exactly 32 bytes, got %d bytes", name, len(b))
			}
			return b, nil
		}
	}
	return nil, fmt.Errorf("%s must be valid base64", name)
}
