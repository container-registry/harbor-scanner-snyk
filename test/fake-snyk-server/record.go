package fakesnyk

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Request is one recorded request.
type Request struct {
	Method string
	Path   string // with the query
	Header http.Header
	Body   []byte // unpacked
	Err    error  // the body could not be read or unpacked
}

// Monitor reports whether the request asks Snyk to keep watching an image.
func (r Request) Monitor() bool {
	path, _, _ := strings.Cut(r.Path, "?")
	return strings.Contains(strings.ToLower(path), "monitor")
}

func record(r *http.Request) Request {
	rec := Request{Method: r.Method, Path: r.URL.RequestURI(), Header: r.Header.Clone()}
	for _, values := range rec.Header {
		for i, v := range values {
			values[i] = strings.ReplaceAll(v, Token, "[token]")
		}
	}
	body := io.Reader(r.Body)
	switch enc := r.Header.Get("Content-Encoding"); enc {
	case "", "identity":
	case "gzip":
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			rec.Err = err
			return rec
		}
		body = zr
	default:
		rec.Err = fmt.Errorf("unknown content encoding %q", enc)
		return rec
	}
	rec.Body, rec.Err = io.ReadAll(body)
	return rec
}

// AssertNothingPrivate fails the test when a forbidden string is anywhere in a
// recorded request: path, query, header or body, also when it is escaped or is
// inside a base64 value. Case does not matter. An empty record, an unreadable
// body and an empty forbidden string fail too, because they prove nothing.
func AssertNothingPrivate(t TB, requests []Request, forbidden ...string) {
	t.Helper()
	if len(requests) == 0 || len(forbidden) == 0 {
		t.Errorf("nothing to check: %d requests, %d forbidden strings", len(requests), len(forbidden))
	}
	for _, r := range requests {
		if r.Err != nil {
			t.Errorf("%s %s: unreadable body: %v", r.Method, r.Path, r.Err)
		}
	}
	for _, f := range forbidden {
		if f == "" {
			t.Errorf("empty forbidden string")
			continue
		}
		for _, r := range requests {
			if r.Contains(f) {
				t.Errorf("%s %s contains %q", r.Method, r.Path, f)
			}
		}
	}
}

// Contains reports whether s is anywhere in the request.
func (r Request) Contains(s string) bool {
	texts := []string{r.Path, string(r.Body)}
	if p, err := url.QueryUnescape(r.Path); err == nil {
		texts = append(texts, p)
	}
	for name, values := range r.Header {
		texts = append(texts, name)
		for _, v := range values {
			for _, word := range strings.Fields(v) {
				texts = append(texts, decoded(word)...)
			}
			texts = append(texts, v)
		}
	}
	// A body can hold one JSON value or several.
	for dec := json.NewDecoder(bytes.NewReader(r.Body)); ; {
		var v any
		if dec.Decode(&v) != nil {
			break
		}
		texts = append(texts, jsonStrings(v)...)
	}
	s = strings.ToLower(s)
	for _, text := range texts {
		if strings.Contains(strings.ToLower(text), s) {
			return true
		}
	}
	return false
}

func jsonStrings(v any) []string {
	var out []string
	switch v := v.(type) {
	case string:
		out = decoded(v)
	case []any:
		for _, e := range v {
			out = append(out, jsonStrings(e)...)
		}
	case map[string]any:
		for k, e := range v {
			out = append(append(out, k), jsonStrings(e)...)
		}
	}
	return out
}

// decoded returns s, and what s says if it is base64.
func decoded(s string) []string {
	out := []string{s}
	raw := strings.TrimRight(s, "=")
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(raw); err == nil {
			out = append(out, string(b))
		}
	}
	return out
}
