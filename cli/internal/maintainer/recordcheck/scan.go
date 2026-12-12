// SPDX-License-Identifier: AGPL-3.0-only

package recordcheck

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

var errStrictJSON = errors.New("recordcheck: json is not strict")

// foldRune maps a rune to the smallest member of its case-folding orbit, so two
// keys that differ only in case (in the sense encoding/json matches field
// names) get the same folded form.
func foldRune(r rune) rune {
	m := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		if f < m {
			m = f
		}
	}
	return m
}

func foldKey(k string) string { return strings.Map(foldRune, k) }

// scanStrict walks every token of b and refuses invalid UTF-8, a repeated key
// in any object, two keys of one object that differ only in case, nesting
// deeper than maxJSONDepth, and anything after the first value. The decoder of
// the standard library keeps the last of a repeated key and matches field names
// without regard to case; this walk closes both.
func scanStrict(b []byte) error {
	if !utf8.Valid(b) {
		return errStrictJSON
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := scanValue(dec, 0); err != nil {
		return errStrictJSON
	}
	if _, err := dec.Token(); err != io.EOF {
		return errStrictJSON
	}
	return nil
}

func scanValue(dec *json.Decoder, depth int) error {
	if depth > maxJSONDepth {
		return errStrictJSON
	}
	tok, err := dec.Token()
	if err != nil {
		return errStrictJSON
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := map[string]bool{}
		folded := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return errStrictJSON
			}
			k, ok := kt.(string)
			if !ok || seen[k] || folded[foldKey(k)] {
				return errStrictJSON
			}
			seen[k] = true
			folded[foldKey(k)] = true
			if err := scanValue(dec, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := scanValue(dec, depth+1); err != nil {
				return err
			}
		}
	}
	if _, err := dec.Token(); err != nil {
		return errStrictJSON
	}
	return nil
}

// decodeGeneric decodes one scanned document into maps, slices, strings,
// json.Number and bool. Reading values by exact key from the result is what
// makes a case-variant key invisible.
func decodeGeneric(b []byte) (any, error) {
	if err := scanStrict(b); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, errStrictJSON
	}
	return v, nil
}

// canonicalJSON is sorted-key compact JSON without HTML escaping and without a
// trailing newline.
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

// reader reads values out of a generic document by exact key. The first
// problem sets bad; callers check it once at the end.
type reader struct{ bad bool }

func (r *reader) object(v any) map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		r.bad = true
	}
	return m
}

func (r *reader) field(m map[string]any, key string, required bool) (any, bool) {
	v, ok := m[key]
	if !ok {
		if required {
			r.bad = true
		}
		return nil, false
	}
	return v, true
}

func (r *reader) str(m map[string]any, key string, required bool) string {
	v, ok := r.field(m, key, required)
	if !ok {
		return ""
	}
	s, isStr := v.(string)
	if !isStr {
		r.bad = true
	}
	return s
}

func (r *reader) integer(m map[string]any, key string, required bool) int {
	v, ok := r.field(m, key, required)
	if !ok {
		return 0
	}
	n, isNum := v.(json.Number)
	if !isNum {
		r.bad = true
		return 0
	}
	i, err := n.Int64()
	if err != nil || i < 0 || i > 1<<31 {
		r.bad = true
		return 0
	}
	return int(i)
}

func (r *reader) boolean(m map[string]any, key string, required bool) bool {
	v, ok := r.field(m, key, required)
	if !ok {
		return false
	}
	b, isBool := v.(bool)
	if !isBool {
		r.bad = true
	}
	return b
}

func (r *reader) array(m map[string]any, key string, required bool) []any {
	v, ok := r.field(m, key, required)
	if !ok {
		return nil
	}
	a, isArr := v.([]any)
	if !isArr {
		r.bad = true
	}
	return a
}

func (r *reader) strings(m map[string]any, key string) []string {
	var out []string
	for _, e := range r.array(m, key, false) {
		s, ok := e.(string)
		if !ok {
			r.bad = true
			return nil
		}
		out = append(out, s)
	}
	return out
}
