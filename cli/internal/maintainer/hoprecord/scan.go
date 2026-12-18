// SPDX-License-Identifier: AGPL-3.0-only

package hoprecord

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxJSONDepth = 48

var errStrict = errors.New("hoprecord: json is not strict")

// foldKey maps a key to a form shared by every key that differs from it only in
// case, in the sense encoding/json matches field names.
func foldKey(k string) string {
	return strings.Map(func(r rune) rune {
		m := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < m {
				m = f
			}
		}
		return m
	}, k)
}

// scanStrict refuses invalid UTF-8, a repeated key, two keys of one object that
// differ only in case, nesting deeper than maxJSONDepth, and anything after the
// first value. The decoder of the standard library keeps the last of a repeated
// key and matches names without regard to case; this walk closes both.
func scanStrict(b []byte) error {
	if !utf8.Valid(b) {
		return errStrict
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := scanValue(dec, 0); err != nil {
		return errStrict
	}
	if _, err := dec.Token(); err != io.EOF {
		return errStrict
	}
	return nil
}

func scanValue(dec *json.Decoder, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return errStrict
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	// depth counts the open containers: the limit is maxJSONDepth levels.
	if depth >= maxJSONDepth {
		return errStrict
	}
	seen := map[string]bool{}
	for dec.More() {
		if d == '{' {
			kt, err := dec.Token()
			k, isStr := kt.(string)
			if err != nil || !isStr || seen[foldKey(k)] {
				return errStrict
			}
			seen[foldKey(k)] = true
		}
		if err := scanValue(dec, depth+1); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil {
		return errStrict
	}
	return nil
}

// decodeGeneric decodes one scanned document into maps, slices, strings,
// json.Number and bool.
func decodeGeneric(b []byte) (any, error) {
	if err := scanStrict(b); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, errStrict
	}
	return v, nil
}

// canonicalJSON is sorted-key compact JSON without HTML escaping and without a
// trailing newline. A nil list stays null: the reader refuses it.
func canonicalJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(generic); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// keysExact reports whether every key of want (the typed reading of a document,
// marshalled back) is present under that exact spelling in got (the document):
// a case variant, which the standard decoder would read, is not.
func keysExact(want, got any) bool {
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			return false
		}
		for k, e := range w {
			ge, ok := g[k]
			if !ok || !keysExact(e, ge) {
				return false
			}
		}
	case []any:
		g, ok := got.([]any)
		if !ok || len(g) != len(w) {
			return false
		}
		for i := range w {
			if !keysExact(w[i], g[i]) {
				return false
			}
		}
	}
	return true
}
