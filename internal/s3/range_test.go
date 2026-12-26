package s3

import "testing"

func TestParseRange(t *testing.T) {
	tests := []struct {
		name    string
		header  string
		size    int64
		want    byteRange
		wantErr bool
	}{
		{"full", "bytes=0-", 100, byteRange{0, 100}, false},
		{"middle", "bytes=10-19", 100, byteRange{10, 10}, false},
		{"end clamp", "bytes=90-200", 100, byteRange{90, 10}, false},
		{"single byte", "bytes=0-0", 100, byteRange{0, 1}, false},
		{"suffix", "bytes=-10", 100, byteRange{90, 10}, false},
		{"suffix larger than object", "bytes=-500", 100, byteRange{0, 100}, false},
		{"suffix all", "bytes=-100", 100, byteRange{0, 100}, false},
		{"empty", "", 100, byteRange{}, true},
		{"wrong unit", "items=0-1", 100, byteRange{}, true},
		{"multi-range", "bytes=0-1,5-6", 100, byteRange{}, true},
		{"reversed", "bytes=10-5", 100, byteRange{}, true},
		{"start beyond", "bytes=100-", 100, byteRange{}, true},
		{"empty object", "bytes=0-", 0, byteRange{}, true},
		{"zero suffix", "bytes=-0", 100, byteRange{}, true},
		{"negative start", "bytes=-5-10", 100, byteRange{}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseRange(tc.header, tc.size)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %+v want %+v", got, tc.want)
			}
		})
	}
}
