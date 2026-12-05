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
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// maxCanonicalInt is 2^53: an integer above it in absolute value is refused,
// since a double cannot hold it exactly.
const maxCanonicalInt = 1 << 53

// replacementEscape is the JSON escape of U+FFFD.
var replacementEscape = regexp.MustCompile(`\\u[fF]{3}[dD]`)

// canonicalJSON is the RFC 8785 (JSON Canonicalization Scheme) form of a
// JSON value: object members sorted by the code units of their UTF-16
// names, strings as a JavaScript engine writes them, every number as the
// shortest decimal form that reads back as the same IEEE 754 double. Three
// inputs are refused instead: text that is not valid UTF-8, a string that
// decodes to U+FFFD from a lone surrogate, and an integer whose absolute
// value is above 2^53.
func canonicalJSON(raw []byte) ([]byte, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("not valid UTF-8")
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
	if hasReplacement(v) && !bytes.Contains(raw, []byte{0xEF, 0xBF, 0xBD}) && !replacementEscape.Match(raw) {
		return nil, errors.New("a string holds a lone surrogate")
	}
	var b bytes.Buffer
	if err := writeCanonical(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// hasReplacement reports whether a decoded value holds U+FFFD in a string.
func hasReplacement(v any) bool {
	switch x := v.(type) {
	case string:
		return strings.ContainsRune(x, 0xFFFD)
	case []any:
		for _, e := range x {
			if hasReplacement(e) {
				return true
			}
		}
	case map[string]any:
		for k, e := range x {
			if hasReplacement(k) || hasReplacement(e) {
				return true
			}
		}
	}
	return false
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

// writeCanonicalNumber writes a number in the shortest decimal form that
// reads back as the same double, by the rules of the ECMAScript
// Number::toString.
func writeCanonicalNumber(b *bytes.Buffer, n json.Number) error {
	literal := n.String()
	if !strings.ContainsAny(literal, ".eE") {
		i, err := strconv.ParseInt(literal, 10, 64)
		if err != nil {
			return fmt.Errorf("integer %s is too large", literal)
		}
		if i > maxCanonicalInt || i < -maxCanonicalInt {
			return fmt.Errorf("integer %s is above 2^53 in absolute value", literal)
		}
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

// claimDigest is the digest of the whole claim object as it stands in the
// claims file.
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
