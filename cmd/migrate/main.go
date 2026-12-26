// Command migrate applies, reverts, and reports PostgreSQL schema migrations.
package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/nahom-d54/tg-s3/internal/database"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "migrate:", err)
		os.Exit(1)
	}
}

func run() error {
	cmd := "up"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		return fmt.Errorf("DATABASE_URL is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pool, err := database.Open(ctx, dsn, 2)
	if err != nil {
		return err
	}
	defer pool.Close()

	switch cmd {
	case "up":
		applied, err := database.MigrateUp(ctx, pool)
		if err != nil {
			return err
		}
		if len(applied) == 0 {
			fmt.Println("database schema is up to date")
			return nil
		}
		fmt.Printf("applied %d migration(s): %v\n", len(applied), applied)
		return nil
	case "down":
		steps := 1
		if len(os.Args) > 2 {
			if os.Args[2] == "all" {
				steps = 0
			} else {
				n, err := strconv.Atoi(os.Args[2])
				if err != nil || n < 1 {
					return fmt.Errorf("down steps must be a positive integer or 'all'")
				}
				steps = n
			}
		}
		reverted, err := database.MigrateDown(ctx, pool, steps)
		if err != nil {
			return err
		}
		fmt.Printf("reverted %d migration(s): %v\n", len(reverted), reverted)
		return nil
	case "status":
		applied, pending, err := database.MigrationStatus(ctx, pool)
		if err != nil {
			return err
		}
		fmt.Printf("applied migrations (%d):\n", len(applied))
		for _, a := range applied {
			fmt.Printf("  %04d_%s  %s\n", a.Version, a.Name, a.AppliedAt.UTC().Format(time.RFC3339))
		}
		fmt.Printf("pending migrations (%d):\n", len(pending))
		for _, p := range pending {
			fmt.Printf("  %04d_%s\n", p.Version, p.Name)
		}
		if len(pending) > 0 {
			fmt.Println("run `tg-s3-migrate up` to apply pending migrations")
		}
		return nil
	default:
		return fmt.Errorf("usage: tg-s3-migrate [up|down [steps|all]|status]")
	}
}
