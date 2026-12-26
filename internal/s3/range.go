package s3

import (
	"errors"
	"strconv"
	"strings"
)

var errInvalidRange = errors.New("invalid byte range")

// byteRange is a resolved, inclusive-start, length-based byte range.
type byteRange struct {
	Offset int64
	Length int64
}

// parseRange parses a single HTTP Range header ("bytes=...") against an object
// of the given size. It returns errInvalidRange for malformed, multi-range, or
// unsatisfiable ranges.
func parseRange(header string, size int64) (byteRange, error) {
	header = strings.TrimSpace(header)
	if header == "" || !strings.HasPrefix(strings.ToLower(header), "bytes=") {
		return byteRange{}, errInvalidRange
	}
	spec := strings.TrimSpace(header[len("bytes="):])
	if spec == "" || strings.Contains(spec, ",") {
		return byteRange{}, errInvalidRange
	}
	if size <= 0 {
		return byteRange{}, errInvalidRange
	}
	parts := strings.SplitN(spec, "-", 2)
	if len(parts) != 2 {
		return byteRange{}, errInvalidRange
	}
	startStr := strings.TrimSpace(parts[0])
	endStr := strings.TrimSpace(parts[1])
	if startStr == "" {
		// Suffix range: last N bytes.
		n, err := strconv.ParseInt(endStr, 10, 64)
		if err != nil || n <= 0 {
			return byteRange{}, errInvalidRange
		}
		if n > size {
			n = size
		}
		return byteRange{Offset: size - n, Length: n}, nil
	}
	start, err := strconv.ParseInt(startStr, 10, 64)
	if err != nil || start < 0 || start >= size {
		return byteRange{}, errInvalidRange
	}
	if endStr == "" {
		return byteRange{Offset: start, Length: size - start}, nil
	}
	end, err := strconv.ParseInt(endStr, 10, 64)
	if err != nil || end < start {
		return byteRange{}, errInvalidRange
	}
	if end >= size {
		end = size - 1
	}
	return byteRange{Offset: start, Length: end - start + 1}, nil
}
