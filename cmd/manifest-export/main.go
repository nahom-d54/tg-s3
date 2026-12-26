// Command manifest-export exports versioned object manifests from PostgreSQL.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/nahom-d54/tg-s3/internal/database"
	"github.com/nahom-d54/tg-s3/internal/storage/manifest"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "manifest-export:", err)
		os.Exit(1)
	}
}

func run() error {
	bucket := flag.String("bucket", "", "only export live objects in this bucket")
	outPath := flag.String("out", "", "write JSONL to this file instead of stdout")
	flag.Parse()
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		return fmt.Errorf("DATABASE_URL is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	pool, err := database.Open(ctx, dsn, 2)
	if err != nil {
		return err
	}
	defer pool.Close()

	manifests, err := manifest.Load(ctx, pool, *bucket)
	if err != nil {
		return err
	}
	var w io.Writer = os.Stdout
	if *outPath != "" {
		f, err := os.OpenFile(*outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	if err := manifest.WriteJSONL(w, manifests); err != nil {
		return err
	}
	if *outPath != "" {
		fmt.Fprintf(os.Stderr, "exported %d manifest(s) to %s\n", len(manifests), *outPath)
	}
	return nil
}
