// Package version exposes the build version for logs and management status.
package version

// Version is overridden at build time with -ldflags "-X ...".
var Version = "dev"
