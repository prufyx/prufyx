// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Two closed forms of jsonnet source are read, without evaluating anything:
// a library that only wraps definition files in imports (importWrapper), and
// a literal fragment that appends versions to a definition
// (versionsFragment). Everything else is refused.

type jToken struct {
	// kind is 'i' identifier, 's' string, 'n' number, 'p' punctuation.
	kind byte
	text string
}

const (
	maxJsonnetTokens = 2_000_000
	maxJsonnetDepth  = 200
)

func (t jToken) is(punct string) bool { return t.kind == 'p' && t.text == punct }

func (t jToken) word(id string) bool { return t.kind == 'i' && t.text == id }

// lexJsonnet splits the source into tokens, comments left out. Text blocks
// and verbatim strings are refused.
func lexJsonnet(data []byte) ([]jToken, error) {
	if len(data) > MaxFileBytes {
		return nil, errors.New("too large")
	}
	var out []jToken
	s := string(data)
	isIdent := func(c byte, first bool) bool {
		return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || !first && c >= '0' && c <= '9'
	}
	digit := func(c byte) bool { return c >= '0' && c <= '9' }
	for i := 0; i < len(s); {
		if len(out) > maxJsonnetTokens {
			return nil, errors.New("too many tokens")
		}
		c := s[i]
		rest := s[i:]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			i++
		case c == '#' || strings.HasPrefix(rest, "//"):
			n := strings.IndexByte(rest, '\n')
			if n < 0 {
				n = len(rest)
			}
			i += n
		case strings.HasPrefix(rest, "/*"):
			n := strings.Index(rest[2:], "*/")
			if n < 0 {
				return nil, errors.New("an unterminated comment")
			}
			i += n + 4
		case strings.HasPrefix(rest, "|||"):
			return nil, errors.New("a text block")
		case c == '@':
			return nil, errors.New("a verbatim string")
		case c == '\'' || c == '"':
			text, n, err := jsonnetString(rest)
			if err != nil {
				return nil, err
			}
			out = append(out, jToken{'s', text})
			i += n
		case isIdent(c, true):
			j := i + 1
			for j < len(s) && isIdent(s[j], false) {
				j++
			}
			out = append(out, jToken{'i', s[i:j]})
			i = j
		case digit(c):
			j := i + 1
			for j < len(s) && (digit(s[j]) || s[j] == '.' || s[j] == 'e' || s[j] == 'E' || (s[j] == '+' || s[j] == '-') && (s[j-1] == 'e' || s[j-1] == 'E')) {
				j++
			}
			if _, err := strconv.ParseFloat(s[i:j], 64); err != nil {
				return nil, errors.New("a number that is not read")
			}
			out = append(out, jToken{'n', s[i:j]})
			i = j
		default:
			p := rest[:1]
			for _, op := range []string{"+:::", "+::", "+:", ":::", "::"} {
				if strings.HasPrefix(rest, op) {
					p = op
					break
				}
			}
			out = append(out, jToken{'p', p})
			i += len(p)
		}
	}
	return out, nil
}

// jsonnetString reads the quoted string at the start of s and returns its
// value and length in the source.
func jsonnetString(s string) (string, int, error) {
	q := s[0]
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		if c == q {
			return b.String(), i + 1, nil
		}
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		if i++; i >= len(s) {
			break
		}
		switch s[i] {
		case '\\', '\'', '"', '/':
			b.WriteByte(s[i])
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'u':
			if i+4 >= len(s) {
				return "", 0, errors.New("a short escape")
			}
			n, err := strconv.ParseUint(s[i+1:i+5], 16, 32)
			if err != nil || n >= 0xd800 && n <= 0xdfff {
				return "", 0, errors.New("an escape that is not read")
			}
			b.WriteRune(rune(n))
			i += 4
		default:
			return "", 0, errors.New("an escape that is not read")
		}
	}
	return "", 0, errors.New("an unterminated string")
}

// wrapped is one field of a wrapper: the definition file it imports and the
// fragment it may add under a condition ("" none).
type wrapped struct {
	base, fragment string
}

// plainFileName is a file beside the wrapper.
func plainFileName(s string) bool {
	return s != "" && !strings.HasPrefix(s, ".") && !strings.ContainsAny(s, "/\\\x00")
}

// importWrapper reads a source in which every mention of the definition kind
// lies in the name of a field whose value is
//
//	import 'f.json'
//	(import 'f.json') + if X then (import 'g.libsonnet') else {}
//
// with X a dotted name. No other import, no field or string named versions,
// served or storage, and no spec+: may appear anywhere in the source. The
// rest of the source is not evaluated: an override that does not name the
// kind is not seen.
func importWrapper(data []byte) ([]wrapped, error) {
	toks, err := lexJsonnet(data)
	if err != nil {
		return nil, err
	}
	at := func(i int) jToken {
		if i < 0 || i >= len(toks) {
			return jToken{}
		}
		return toks[i]
	}
	var out []wrapped
	named, imports := 0, 0
	seen := map[string]bool{}
	for i, t := range toks {
		if (t.kind == 's' || t.kind == 'i') && (t.text == "versions" || t.text == "served" || t.text == "storage") {
			return nil, fmt.Errorf("it names %s", t.text)
		}
		if t.text == "spec" && (at(i+1).is("+:") || at(i+1).is("+::") || at(i+1).is("+:::")) {
			return nil, errors.New("it adds to a spec")
		}
		if t.word("import") || t.word("importstr") || t.word("importbin") {
			imports++
		}
		n := len(wordRE.FindAllStringIndex(t.text, -1))
		if n == 0 {
			continue
		}
		if (t.kind != 's' && t.kind != 'i') || !(at(i-1).is("{") || at(i-1).is(",")) || !at(i+1).is(":") {
			return nil, errors.New("the kind is named outside a field name")
		}
		named += n
		w, end, ok := wrappedValue(at, i+2)
		if !ok || !(at(end).is(",") || at(end).is("}")) {
			return nil, errors.New("a field of the kind holds another value than an import")
		}
		for _, f := range []string{w.base, w.fragment} {
			if f == "" {
				continue
			}
			if !plainFileName(f) || seen[f] {
				return nil, fmt.Errorf("import %q is not a file beside it, imported once", f)
			}
			seen[f] = true
		}
		if !strings.HasSuffix(w.base, ".json") || w.fragment != "" && !strings.HasSuffix(w.fragment, ".libsonnet") {
			return nil, errors.New("an imported file has another form")
		}
		out = append(out, w)
	}
	switch {
	case len(out) == 0:
		return nil, errors.New("no field imports a definition")
	case named != len(wordRE.FindAllIndex(data, -1)):
		return nil, errors.New("the kind is also named in a comment or elsewhere")
	case imports != len(seen):
		return nil, errors.New("it imports something else too")
	}
	return out, nil
}

// wrappedValue reads one of the two value shapes from token i and returns
// the token after it.
func wrappedValue(at func(int) jToken, i int) (wrapped, int, bool) {
	var w wrapped
	if at(i).word("import") && at(i+1).kind == 's' {
		w.base = at(i + 1).text
		return w, i + 2, true
	}
	if !(at(i).is("(") && at(i+1).word("import") && at(i+2).kind == 's' && at(i+3).is(")") && at(i+4).is("+") && at(i+5).word("if") && at(i+6).kind == 'i') {
		return w, 0, false
	}
	w.base = at(i + 2).text
	i += 7
	for at(i).is(".") && at(i+1).kind == 'i' {
		i += 2
	}
	if !(at(i).word("then") && at(i+1).is("(") && at(i+2).word("import") && at(i+3).kind == 's' && at(i+4).is(")") && at(i+5).word("else") && at(i+6).is("{") && at(i+7).is("}")) {
		return w, 0, false
	}
	w.fragment = at(i + 3).text
	return w, i + 8, true
}

// literalParser reads jsonnet literals: strings, numbers, booleans, null,
// lists and objects with plain ":" fields, trailing commas allowed.
type literalParser struct {
	toks []jToken
	i    int
}

var errNotLiteral = errors.New("not a literal")

func (p *literalParser) peek() jToken {
	if p.i >= len(p.toks) {
		return jToken{}
	}
	return p.toks[p.i]
}

func (p *literalParser) next() jToken {
	t := p.peek()
	p.i++
	return t
}

func (p *literalParser) value(depth int) (any, error) {
	if depth > maxJsonnetDepth {
		return nil, errNotLiteral
	}
	t := p.next()
	switch {
	case t.kind == 's':
		return t.text, nil
	case t.kind == 'n':
		return jNumber(t.text), nil
	case t.is("-") && p.peek().kind == 'n':
		return jNumber("-" + p.next().text), nil
	case t.word("true"):
		return true, nil
	case t.word("false"):
		return false, nil
	case t.word("null"):
		return nil, nil
	case t.is("["):
		list := []any{}
		for !p.peek().is("]") {
			v, err := p.value(depth + 1)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
			if !p.peek().is(",") {
				break
			}
			p.i++
		}
		if !p.next().is("]") {
			return nil, errNotLiteral
		}
		return list, nil
	case t.is("{"):
		obj := map[string]any{}
		for !p.peek().is("}") {
			k := p.next()
			if (k.kind != 's' && k.kind != 'i') || !p.next().is(":") {
				return nil, errNotLiteral
			}
			if _, dup := obj[k.text]; dup {
				return nil, errNotLiteral
			}
			v, err := p.value(depth + 1)
			if err != nil {
				return nil, err
			}
			obj[k.text] = v
			if !p.peek().is(",") {
				break
			}
			p.i++
		}
		if !p.next().is("}") {
			return nil, errNotLiteral
		}
		return obj, nil
	}
	return nil, errNotLiteral
}

type jNumber string

var fragmentVersionKeys = []string{"additionalPrinterColumns", "deprecated", "deprecationWarning", "name", "schema", "selectableFields", "served", "storage", "subresources"}

// versionsFragment reads the literal { spec+: { versions+: [ ... ] } }. No
// added version may be the stored one.
func versionsFragment(data []byte) ([]CRDVersion, error) {
	if bytes.Contains(data, []byte(crdKind)) {
		return nil, errors.New("it names the kind")
	}
	toks, err := lexJsonnet(data)
	if err != nil {
		return nil, err
	}
	p := &literalParser{toks: toks}
	open := func(name string) bool {
		if !p.next().is("{") {
			return false
		}
		k := p.next()
		return (k.kind == 's' || k.kind == 'i') && k.text == name && p.next().is("+:")
	}
	end := func() bool {
		if p.peek().is(",") {
			p.i++
		}
		return p.next().is("}")
	}
	if !open("spec") || !open("versions") || !p.peek().is("[") {
		return nil, errors.New("not { spec+: { versions+: [...] } }")
	}
	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	if !end() || !end() || p.i != len(p.toks) {
		return nil, errors.New("it holds more than the added versions")
	}
	items := v.([]any)
	if len(items) == 0 || len(items) > MaxVersionsPerCRD {
		return nil, errors.New("no version, or too many")
	}
	var out []CRDVersion
	seen := map[string]bool{}
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			return nil, errors.New("a version is not a mapping")
		}
		for _, k := range sortedKeys(m) {
			if !slices.Contains(fragmentVersionKeys, k) {
				return nil, fmt.Errorf("a version has key %q", k)
			}
		}
		name, _ := m["name"].(string)
		served, sok := m["served"].(bool)
		storage, tok := m["storage"].(bool)
		if !versionRE.MatchString(name) || len(name) > maxVersionNameByte || !sok || !tok || storage || seen[name] {
			return nil, fmt.Errorf("version %q is not a new, unstored version with stated flags", name)
		}
		seen[name] = true
		out = append(out, CRDVersion{Name: name, Served: served})
	}
	return out, nil
}
