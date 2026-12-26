// Package chunking splits a byte stream into bounded application-level chunks.
package chunking

import (
	"errors"
	"fmt"
	"io"
)

// Read streams r and invokes fn for every application chunk in order. The
// buffer passed to fn is reused between calls and must not be retained.
// Empty input yields zero chunk callbacks.
func Read(r io.Reader, chunkSize int64, fn func(index int, data []byte) error) (total int64, chunks int, err error) {
	if chunkSize <= 0 {
		return 0, 0, errors.New("chunk size must be positive")
	}
	maxInt := int64(int(^uint(0) >> 1))
	if chunkSize > maxInt {
		return 0, 0, errors.New("chunk size exceeds platform limits")
	}
	buf := make([]byte, int(chunkSize))
	for {
		n, readErr := io.ReadFull(r, buf)
		if n > 0 {
			if cbErr := fn(chunks, buf[:n]); cbErr != nil {
				return total, chunks, fmt.Errorf("process chunk %d: %w", chunks, cbErr)
			}
			total += int64(n)
			chunks++
		}
		if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
			return total, chunks, nil
		}
		if readErr != nil {
			return total, chunks, fmt.Errorf("read input: %w", readErr)
		}
	}
}
