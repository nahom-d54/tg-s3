package database

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/nahom-d54/tg-s3/migrations"
)

const migrationLockID int64 = 0x74677333 // "tgs3"

// Migration describes a single versioned SQL migration.
type Migration struct {
	Version int
	Name    string
	Up      string
	Down    string
}

// AppliedMigration is a row from schema_migrations.
type AppliedMigration struct {
	Version   int
	Name      string
	AppliedAt time.Time
}

// LoadMigrations reads embedded migrations sorted by version.
func LoadMigrations() ([]Migration, error) {
	return loadMigrationsFrom(migrations.FS)
}

func loadMigrationsFrom(fsys fs.FS) ([]Migration, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, err
	}
	var out []Migration
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		parts := strings.SplitN(e.Name(), "_", 2)
		if len(parts) < 2 {
			return nil, fmt.Errorf("migration %q must be named NNNN_name.sql", e.Name())
		}
		version, err := strconv.Atoi(parts[0])
		if err != nil {
			return nil, fmt.Errorf("migration %q has invalid version: %w", e.Name(), err)
		}
		raw, err := fs.ReadFile(fsys, e.Name())
		if err != nil {
			return nil, err
		}
		up, down := splitMigration(string(raw))
		out = append(out, Migration{
			Version: version,
			Name:    strings.TrimSuffix(parts[1], ".sql"),
			Up:      strings.TrimSpace(up),
			Down:    strings.TrimSpace(down),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	for i := 1; i < len(out); i++ {
		if out[i].Version == out[i-1].Version {
			return nil, fmt.Errorf("duplicate migration version %d", out[i].Version)
		}
	}
	return out, nil
}

func splitMigration(raw string) (up, down string) {
	const marker = "-- +migrate Down"
	if idx := strings.Index(raw, marker); idx >= 0 {
		return raw[:idx], raw[idx+len(marker):]
	}
	return raw, ""
}

func ensureMigrationTable(ctx context.Context, pool *pgxpool.Pool) error {
	_, err := pool.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version    integer PRIMARY KEY,
			name       text NOT NULL,
			applied_at timestamptz NOT NULL DEFAULT now()
		)`)
	return err
}

// MigrateUp applies all pending migrations and returns the versions applied.
func MigrateUp(ctx context.Context, pool *pgxpool.Pool) ([]int, error) {
	migs, err := LoadMigrations()
	if err != nil {
		return nil, err
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", migrationLockID); err != nil {
		return nil, fmt.Errorf("acquire migration lock: %w", err)
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = conn.Exec(unlockCtx, "SELECT pg_advisory_unlock($1)", migrationLockID)
	}()

	if err := ensureMigrationTable(ctx, pool); err != nil {
		return nil, err
	}
	applied, err := appliedVersions(ctx, pool)
	if err != nil {
		return nil, err
	}

	var appliedNow []int
	for _, m := range migs {
		if applied[m.Version] {
			continue
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			return appliedNow, err
		}
		// Use the simple protocol via PgConn so multi-statement migrations work.
		if _, err := tx.Conn().PgConn().Exec(ctx, m.Up).ReadAll(); err != nil {
			_ = tx.Rollback(ctx)
			return appliedNow, fmt.Errorf("apply migration %04d_%s: %w", m.Version, m.Name, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version, name) VALUES ($1, $2)`, m.Version, m.Name); err != nil {
			_ = tx.Rollback(ctx)
			return appliedNow, fmt.Errorf("record migration %04d_%s: %w", m.Version, m.Name, err)
		}
		if err := tx.Commit(ctx); err != nil {
			return appliedNow, fmt.Errorf("commit migration %04d_%s: %w", m.Version, m.Name, err)
		}
		appliedNow = append(appliedNow, m.Version)
	}
	return appliedNow, nil
}

// MigrateDown reverts the latest applied migration(s). steps <= 0 means all.
func MigrateDown(ctx context.Context, pool *pgxpool.Pool, steps int) ([]int, error) {
	migs, err := LoadMigrations()
	if err != nil {
		return nil, err
	}
	byVersion := make(map[int]Migration, len(migs))
	for _, m := range migs {
		byVersion[m.Version] = m
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", migrationLockID); err != nil {
		return nil, err
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = conn.Exec(unlockCtx, "SELECT pg_advisory_unlock($1)", migrationLockID)
	}()
	if err := ensureMigrationTable(ctx, pool); err != nil {
		return nil, err
	}

	var reverted []int
	for steps <= 0 || len(reverted) < steps {
		var version int
		var name string
		err := pool.QueryRow(ctx, `SELECT version, name FROM schema_migrations ORDER BY version DESC LIMIT 1`).Scan(&version, &name)
		if err == pgx.ErrNoRows {
			break
		}
		if err != nil {
			return reverted, err
		}
		m, ok := byVersion[version]
		if !ok {
			return reverted, fmt.Errorf("applied migration %d (%s) has no local file", version, name)
		}
		if strings.TrimSpace(m.Down) == "" {
			return reverted, fmt.Errorf("migration %04d_%s has no down section", version, m.Name)
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			return reverted, err
		}
		if _, err := tx.Conn().PgConn().Exec(ctx, m.Down).ReadAll(); err != nil {
			_ = tx.Rollback(ctx)
			return reverted, fmt.Errorf("revert migration %04d_%s: %w", version, m.Name, err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM schema_migrations WHERE version = $1`, version); err != nil {
			_ = tx.Rollback(ctx)
			return reverted, err
		}
		if err := tx.Commit(ctx); err != nil {
			return reverted, err
		}
		reverted = append(reverted, version)
		if steps <= 0 {
			steps = 0
		}
	}
	return reverted, nil
}

// MigrationStatus reports applied and pending migrations.
func MigrationStatus(ctx context.Context, pool *pgxpool.Pool) (applied []AppliedMigration, pending []Migration, err error) {
	if err := ensureMigrationTable(ctx, pool); err != nil {
		return nil, nil, err
	}
	rows, err := pool.Query(ctx, `SELECT version, name, applied_at FROM schema_migrations ORDER BY version`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	appliedSet := map[int]bool{}
	for rows.Next() {
		var a AppliedMigration
		if err := rows.Scan(&a.Version, &a.Name, &a.AppliedAt); err != nil {
			return nil, nil, err
		}
		applied = append(applied, a)
		appliedSet[a.Version] = true
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	migs, err := LoadMigrations()
	if err != nil {
		return nil, nil, err
	}
	for _, m := range migs {
		if !appliedSet[m.Version] {
			pending = append(pending, m)
		}
	}
	return applied, pending, nil
}

func appliedVersions(ctx context.Context, pool *pgxpool.Pool) (map[int]bool, error) {
	rows, err := pool.Query(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int]bool{}
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out[v] = true
	}
	return out, rows.Err()
}

// loadMigrationsFromEmbedded is a helper for tests that want a custom FS.
var _ embed.FS
