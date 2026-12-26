package chunking

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func collect(t *testing.T, input []byte, size int64) [][]byte {
	t.Helper()
	var out [][]byte
	total, chunks, err := Read(bytes.NewReader(input), size, func(i int, data []byte) error {
		if i != len(out) {
			t.Fatalf("index = %d, want %d", i, len(out))
		}
		out = append(out, append([]byte(nil), data...))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if total != int64(len(input)) || chunks != len(out) {
		t.Fatalf("total=%d chunks=%d", total, chunks)
	}
	return out
}

func TestReadChunkBoundaries(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
		size  int64
		want  []int
	}{
		{"empty", nil, 4, nil},
		{"smaller", []byte("abc"), 4, []int{3}},
		{"exact", []byte("abcd"), 4, []int{4}},
		{"two", []byte("abcdefgh"), 4, []int{4, 4}},
		{"remainder", []byte("abcdefghij"), 4, []int{4, 4, 2}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := collect(t, tc.input, tc.size)
			if len(got) != len(tc.want) {
				t.Fatalf("chunks = %d, want %d", len(got), len(tc.want))
			}
			var joined []byte
			for i, c := range got {
				if len(c) != tc.want[i] {
					t.Fatalf("chunk %d len=%d want=%d", i, len(c), tc.want[i])
				}
				joined = append(joined, c...)
			}
			if !bytes.Equal(joined, tc.input) {
				t.Fatal("reconstruction mismatch")
			}
		})
	}
}

func TestReadPropagatesCallbackAndReaderErrors(t *testing.T) {
	boom := errors.New("boom")
	_, _, err := Read(bytes.NewReader([]byte("data")), 2, func(int, []byte) error { return boom })
	if !errors.Is(err, boom) {
		t.Fatalf("expected callback error, got %v", err)
	}
	_, _, err = Read(io.MultiReader(bytes.NewReader([]byte("dat")), errReader{boom}), 2, func(int, []byte) error { return nil })
	if !errors.Is(err, boom) {
		t.Fatalf("expected reader error, got %v", err)
	}
	if _, _, err := Read(bytes.NewReader(nil), 0, func(int, []byte) error { return nil }); err == nil {
		t.Fatal("expected invalid chunk size error")
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }
