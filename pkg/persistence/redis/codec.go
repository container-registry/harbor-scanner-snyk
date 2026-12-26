package redis

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
)

// maxDecompressedSize limits the memory that a small, highly compressed value
// in Redis can make the adapter allocate.
const maxDecompressedSize = 64 << 20

// encode returns v as gzipped JSON.
func encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if err := json.NewEncoder(gw).Encode(v); err != nil {
		return nil, fmt.Errorf("encoding value: %w", err)
	}
	if err := gw.Close(); err != nil {
		return nil, fmt.Errorf("compressing value: %w", err)
	}
	return buf.Bytes(), nil
}

// decode reads a value written by encode into target.
func decode(value []byte, target any) error {
	gr, err := gzip.NewReader(bytes.NewReader(value))
	if err != nil {
		return fmt.Errorf("decompressing value: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(gr, maxDecompressedSize+1))
	if err != nil {
		return fmt.Errorf("decompressing value: %w", err)
	}
	if len(data) > maxDecompressedSize {
		return fmt.Errorf("decompressed value exceeds %d bytes", maxDecompressedSize)
	}
	if err := json.Unmarshal(data, target); err != nil {
		return fmt.Errorf("decoding value: %w", err)
	}
	return nil
}
