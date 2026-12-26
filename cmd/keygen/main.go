// Command keygen prints freshly generated base64 keys for tg-s3 configuration.
package main

import (
	"fmt"
	"os"

	"github.com/nahom-d54/tg-s3/internal/security"
)

func main() {
	storageKey, err := security.GenerateBase64Key()
	if err != nil {
		fmt.Fprintln(os.Stderr, "keygen:", err)
		os.Exit(1)
	}
	secretsKey, err := security.GenerateBase64Key()
	if err != nil {
		fmt.Fprintln(os.Stderr, "keygen:", err)
		os.Exit(1)
	}
	fmt.Printf("STORAGE_ENCRYPTION_KEY=%s\n", storageKey)
	fmt.Printf("SECRETS_ENCRYPTION_KEY=%s\n", secretsKey)
}
