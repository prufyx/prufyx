// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// maxCanonicalInt is 2^53: a whole number above it in absolute value is
// refused, since a double cannot hold it exactly. The bound is on the exact
// value as written, not on the double it rounds to.
const maxCanonicalInt = 1 << 53

// maxCanonicalValue is 2^53 as an exact number.
var maxCanonicalValue = new(big.Rat).SetInt64(maxCanonicalInt)

// canonicalJSON is the RFC 8785 (JSON Canonicalization Scheme) form of a
// JSON value: object members sorted by the code units of their UTF-16
// names, strings as a JavaScript engine writes them, every number as the
// shortest decimal form that reads back as the same IEEE 754 double. Four
// inputs are refused instead: text that is not valid UTF-8; a \u escape of a
// surrogate that is not part of a pair; a whole number above 2^53 in
// absolute value, however it is written; and an object that names a member
// twice.
func canonicalJSON(raw []byte) ([]byte, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("not valid UTF-8")
	}
	if loneSurrogate(raw) {
		return nil, errors.New("a string holds a \\u escape of a surrogate that is not part of a pair")
	}
	if repeatedMember(raw) {
		return nil, errors.New("an object names a member twice")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("not JSON: %w", err)
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data after the JSON value")
	}
	var b bytes.Buffer
	if err := writeCanonical(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// loneSurrogate reports whether the text holds a \u escape of a surrogate
// that is not part of a pair: a high surrogate must be followed at once by a
// low one, and a low one must follow a high one. The escapes are read from
// the text string by string: a genuine U+FFFD, as bytes or as an escape,
// hides none of them, and an escaped backslash before a u starts no escape.
// Text that is not JSON is left to the decoder.
func loneSurrogate(raw []byte) bool {
	unit := func(s []byte) (uint32, bool) {
		if len(s) < 4 {
			return 0, false
		}
		v, err := strconv.ParseUint(string(s[:4]), 16, 32)
		return uint32(v), err == nil
	}
	inString := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case !inString:
			inString = c == '"'
		case c == '"':
			inString = false
		case c != '\\':
		default:
			if i++; i >= len(raw) || raw[i] != 'u' {
				continue
			}
			u, ok := unit(raw[i+1:])
			if !ok {
				return false
			}
			switch {
			case u >= 0xdc00 && u <= 0xdfff:
				// A low surrogate that does not follow a high one: a high
				// one skips its low one below.
				return true
			case u >= 0xd800 && u <= 0xdbff:
				if i+6 >= len(raw) || raw[i+5] != '\\' || raw[i+6] != 'u' {
					return true
				}
				if v, ok := unit(raw[i+7:]); !ok || v < 0xdc00 || v > 0xdfff {
					return true
				}
				i += 6
			}
		}
	}
	return false
}

// repeatedMember reports whether an object of the JSON text names a member
// twice: a reader that keeps the last one would digest another value than
// the one written first. It walks the tokens with a stack of the names seen
// in each object. Text that is not JSON is left to the decoder.
func repeatedMember(raw []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	// stack holds the member names seen in each open object, nil for an
	// array; keys says for each open container whether its next token is a
	// member name.
	var stack []map[string]bool
	var keys []bool
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{', '[':
				stack, keys = append(stack, nil), append(keys, t == '{')
				if t == '{' {
					stack[len(stack)-1] = map[string]bool{}
				}
				continue
			}
			// A container closes: it was the value of a member of its
			// parent, when the parent is an object.
			stack, keys = stack[:len(stack)-1], keys[:len(keys)-1]
			if len(stack) == 0 {
				return false
			}
		case string:
			top := len(stack) - 1
			if top < 0 {
				return false
			}
			if keys[top] {
				if stack[top][t] {
					return true
				}
				stack[top][t] = true
				keys[top] = false
				continue
			}
		}
		// A scalar or a closed container is a value: in an object, a member
		// name follows.
		if top := len(stack) - 1; top >= 0 && stack[top] != nil {
			keys[top] = true
		}
	}
}

// writeCanonical writes the canonical form of a decoded JSON value.
func writeCanonical(b *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		writeCanonicalString(b, x)
	case json.Number:
		return writeCanonicalNumber(b, x)
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanonical(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return utf16Less(keys[i], keys[j]) })
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeCanonicalString(b, k)
			b.WriteByte(':')
			if err := writeCanonical(b, x[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("not a JSON value: %T", v)
	}
	return nil
}

// utf16Less orders two names by the code units of their UTF-16 form.
func utf16Less(a, b string) bool {
	x, y := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(x) && i < len(y); i++ {
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return len(x) < len(y)
}

// writeCanonicalString writes a string as a JavaScript engine does: only
// quote, backslash and the characters below 0x20 are escaped.
func writeCanonicalString(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\f':
			b.WriteString(`\f`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// exponentSpan is how far beyond the length of a number literal its exponent
// must reach before the number is never tested as a whole number (see
// wideExponent).
const exponentSpan = 400

// wideExponent reports whether the exponent of a number literal reaches
// further than the literal is long, by exponentSpan and more. Such a number
// is no whole number a double holds: with a positive exponent it is at the
// least 10^exponentSpan once its fraction digits are taken off, and they are
// as many as the literal is long; with a negative one it has more fraction
// shift than digits, so it is below one in absolute value. The rule for
// doubles refuses or passes it. What is left has an exponent no longer than
// its literal, so the test of the bound costs no more than the input.
func wideExponent(literal string) bool {
	i := strings.IndexAny(literal, "eE")
	if i < 0 {
		return false
	}
	// Leading zeros of the exponent say nothing.
	digits := strings.TrimLeft(literal[i+1:], "+-0")
	if digits == "" {
		return false
	}
	// More digits than an integer of 64 bits holds reach further than any
	// literal.
	if len(digits) > 19 {
		return true
	}
	e, err := strconv.ParseInt(literal[i+1:], 10, 64)
	span := int64(len(literal) + exponentSpan)
	return err != nil || e > span || e < -span
}

// wholeAboveBound reports whether a number literal is a whole number above
// 2^53 in absolute value, by its exact value as written. The exponent is
// read from the text first: a wide one is never computed, as 10^999999999
// would cost its exponent in time and memory, and says no whole number a
// double holds.
func wholeAboveBound(literal string) bool {
	if wideExponent(literal) {
		return false
	}
	r, ok := new(big.Rat).SetString(strings.ToLower(literal))
	return ok && r.IsInt() && r.Abs(r).Cmp(maxCanonicalValue) > 0
}

// writeCanonicalNumber writes a number in the shortest decimal form that
// reads back as the same double, by the rules of the ECMAScript
// Number::toString.
func writeCanonicalNumber(b *bytes.Buffer, n json.Number) error {
	literal := n.String()
	// The bound is on the exact value as written: a whole number above 2^53
	// in absolute value is refused, however it is written, 9007199254740993.0
	// and 1e17 alike, though the double it rounds to is 2^53 itself.
	if wholeAboveBound(literal) {
		return fmt.Errorf("number %s is a whole number above 2^53 in absolute value", literal)
	}
	x, err := n.Float64()
	if err != nil {
		return fmt.Errorf("number %s: %w", literal, err)
	}
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return fmt.Errorf("number %s is not finite", literal)
	}
	b.WriteString(formatDouble(x))
	return nil
}

// formatDouble is the ECMAScript Number::toString form of a finite double:
// with k digits and n the decimal exponent position, digits then n minus k
// zeros when k is at most n and n at most 21; a decimal point after n
// digits when n is above 0 and at most 21; `0.` then minus n zeros then
// the digits when n is above minus 6 and at most 0; otherwise a digit, a
// point, the digits, `e`, the sign and n minus 1.
func formatDouble(x float64) string {
	if x == 0 {
		return "0"
	}
	mantissa, exponent, _ := strings.Cut(strconv.FormatFloat(math.Abs(x), 'e', -1, 64), "e")
	digits := strings.Replace(mantissa, ".", "", 1)
	k := len(digits)
	n, _ := strconv.Atoi(exponent)
	n++
	out := ""
	switch {
	case k <= n && n <= 21:
		out = digits + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		out = digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		out = "0." + strings.Repeat("0", -n) + digits
	default:
		out = digits[:1]
		if k > 1 {
			out += "." + digits[1:]
		}
		out += "e" + signedExponent(n-1)
	}
	if math.Signbit(x) {
		return "-" + out
	}
	return out
}

// signedExponent is a decimal exponent with an explicit sign.
func signedExponent(e int) string {
	if e >= 0 {
		return "+" + strconv.Itoa(e)
	}
	return strconv.Itoa(e)
}

// digestOf is the "sha256:..." digest of a canonical JSON value.
func digestOf(canonical []byte) string {
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// canonicalDigest is the digest of a JSON value in its canonical form.
func canonicalDigest(raw []byte) (string, error) {
	canonical, err := canonicalJSON(raw)
	if err != nil {
		return "", err
	}
	return digestOf(canonical), nil
}

// mustDigest is the digest of a value that is known to be JSON, or "".
func mustDigest(raw []byte) string {
	d, err := canonicalDigest(raw)
	if err != nil {
		return ""
	}
	return d
}

// claimDigest is the digest of the whole claim object as the tool encodes it:
// the decoded claim marshaled again, in the canonical form. It is the digest
// of the bytes of the claim in the claims file only when that claim is
// written in the same form, which the loaders of a claims file require.
func claimDigest(c Claim) string {
	data, err := json.Marshal(c)
	if err != nil {
		return ""
	}
	return mustDigest(data)
}

// valuesDigest is the digest of the claim's values.
func valuesDigest(s Subject) string {
	return mustDigest(s.Values)
}

// seedDigest is the digest of the seed array, after flags included; of the
// empty array when the claim has none.
func seedDigest(s Subject) string {
	raws := make([]json.RawMessage, 0, len(s.Seed))
	raws = append(raws, s.Seed...)
	data, err := json.Marshal(raws)
	if err != nil {
		return ""
	}
	return mustDigest(data)
}

// probesDigest is the digest of the probes array in claim order; of the
// empty array when the claim has none.
func probesDigest(s Subject) string {
	probes := make([]HopProbe, 0, len(s.Probes))
	probes = append(probes, s.Probes...)
	data, err := json.Marshal(probes)
	if err != nil {
		return ""
	}
	return mustDigest(data)
}
