package model

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"
)

const maxStateBytes = 1 << 20

// checkJSON rejects ambiguous duplicate keys (including case aliases accepted
// by encoding/json), excessive nesting and null scalar fields.
func checkJSON(d *json.Decoder, depth int, field string) error {
	if depth > 32 {
		return fmt.Errorf("state JSON nesting exceeds limit")
	}
	token, err := d.Token()
	if err != nil {
		return err
	}
	if token == nil && field != "target" {
		return fmt.Errorf("state JSON contains a null field")
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		for d.More() {
			token, err := d.Token()
			if err != nil {
				return err
			}
			key, ok := token.(string)
			if !ok {
				return fmt.Errorf("state JSON object key must be a string")
			}
			folded := strings.ToLower(key)
			if seen[folded] {
				return fmt.Errorf("state JSON contains a duplicate key")
			}
			seen[folded] = true
			if err := checkJSON(d, depth+1, folded); err != nil {
				return err
			}
		}
		end, err := d.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return fmt.Errorf("invalid state JSON object")
		}
	case '[':
		for d.More() {
			if err := checkJSON(d, depth+1, field); err != nil {
				return err
			}
		}
		end, err := d.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return fmt.Errorf("invalid state JSON array")
		}
	default:
		return fmt.Errorf("unexpected state JSON delimiter")
	}
	return nil
}

// Load reads a bounded, unambiguous state document. It deliberately does not
// Validate: newly generated templates have blank deployment addresses. Python's
// schema1 documents (including UTF-8 BOMs) remain readable.
func Load(path string) (*State, error) {
	data, err := ReadState(path)
	if err != nil {
		return nil, err
	}
	return Decode(data)
}

// ReadState bounds the byte snapshot used by both the loader and the web cache.
func ReadState(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open state: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxStateBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read state: %w", err)
	}
	if len(data) > maxStateBytes {
		return nil, fmt.Errorf("state JSON exceeds 1 MiB")
	}
	return data, nil
}

func Decode(data []byte) (*State, error) {
	if len(data) > maxStateBytes {
		return nil, fmt.Errorf("state JSON exceeds 1 MiB")
	}
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("state JSON is not valid UTF-8")
	}
	scan := json.NewDecoder(bytes.NewReader(data))
	if err := checkJSON(scan, 0, ""); err != nil {
		return nil, fmt.Errorf("invalid state JSON: %w", err)
	}
	if _, err := scan.Token(); err != io.EOF {
		return nil, fmt.Errorf("state JSON must contain exactly one document")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var s State
	if err := decoder.Decode(&s); err != nil {
		return nil, fmt.Errorf("decode state JSON: %w", err)
	}
	return &s, nil
}

func Encode(s *State) ([]byte, error) {
	if s == nil {
		return nil, fmt.Errorf("state is required")
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode state JSON: %w", err)
	}
	if len(data)+1 > maxStateBytes {
		return nil, fmt.Errorf("state JSON exceeds 1 MiB")
	}
	return append(data, byte(10)), nil
}
