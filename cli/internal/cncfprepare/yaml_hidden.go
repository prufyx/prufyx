// SPDX-License-Identifier: AGPL-3.0-only

package cncfprepare

import "bytes"

// yamlHidesCharacters reports whether a YAML input holds, anywhere after an
// opening byte order mark, a character that is not seen in the text and that
// can make a key or a line differ from what stands there: a byte order mark, a
// NUL, one of the line breaks U+0085, U+2028 and U+2029, or a carriage return
// that no line feed follows. A reader that finds one does not read the input.
func yamlHidesCharacters(raw []byte) bool {
	text := bytes.TrimPrefix(raw, []byte("\ufeff"))
	return bytes.ContainsAny(text, "\ufeff\x00\u0085\u2028\u2029") ||
		bytes.Count(text, []byte("\r")) != bytes.Count(text, []byte("\r\n"))
}
