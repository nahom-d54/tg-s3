// Package migrations embeds the SQL migrations for tg-s3.
package migrations

import "embed"

// FS contains all migration files in lexical order.
//
//go:embed *.sql
var FS embed.FS
