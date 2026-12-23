// SPDX-License-Identifier: AGPL-3.0-only

package valuechecks

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

// Only one refusal is read from a schema: an object closed with
// "additionalProperties": false that does not list a key.

type verdict int

const (
	admits verdict = iota
	refuses
	unclear
)

type valuesSchema map[string]any

func readSchema(data []byte) (valuesSchema, bool) {
	var out valuesSchema
	if len(data) > MaxFileBytes || json.Unmarshal(data, &out) != nil || out == nil {
		return nil, false
	}
	return out, true
}

var notFollowed = []string{
	"allOf", "anyOf", "oneOf", "not", "if", "dependencies", "dependentSchemas",
	"unevaluatedProperties", "$dynamicRef", "$recursiveRef",
}

// resolve follows local references; nil when one cannot be followed.
func (s valuesSchema) resolve(node any) any {
	for range 20 {
		m, ok := node.(map[string]any)
		if !ok {
			return node
		}
		target, ok := m["$ref"]
		if !ok {
			return node
		}
		ref, ok := target.(string)
		if !ok || !strings.HasPrefix(ref, "#/") {
			return nil
		}
		// Newer drafts also apply what stands beside a reference.
		for _, beside := range append([]string{"properties", "patternProperties", "additionalProperties"}, notFollowed...) {
			if _, ok := m[beside]; ok {
				return nil
			}
		}
		node = map[string]any(s)
		for _, part := range strings.Split(ref[2:], "/") {
			part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
			object, ok := node.(map[string]any)
			if !ok {
				return nil
			}
			node = object[part]
		}
	}
	return nil
}

// maxPatterns bounds the different patterns of one schema that are compiled.
const maxPatterns = 100

// verdict says whether the schema admits the names of a key path. compiled
// keeps the patterns of the schema between calls; a pattern that does not
// compile is kept as nil.
func (s valuesSchema) verdict(path []string, compiled map[string]*regexp.Regexp) verdict {
	var node any = map[string]any(s)
	for depth, part := range path {
		node = s.resolve(node)
		if node == true {
			return admits
		}
		object, ok := node.(map[string]any)
		if !ok {
			return unclear
		}
		if _, ok := object["$id"]; ok && depth > 0 {
			return unclear
		}
		for _, keyword := range notFollowed {
			if _, ok := object[keyword]; ok {
				return unclear
			}
		}
		properties, ok := members(object, "properties")
		if !ok {
			return unclear
		}
		if next, ok := properties[part]; ok {
			node = next
			continue
		}
		patterns, ok := members(object, "patternProperties")
		if !ok {
			return unclear
		}
		if len(patterns) > maxPatterns {
			return unclear
		}
		names := make([]string, 0, len(patterns))
		for name := range patterns {
			names = append(names, name)
		}
		slices.Sort(names)
		matched := false
		for _, name := range names {
			pattern, seen := compiled[name]
			if !seen {
				if len(compiled) >= maxPatterns {
					return unclear
				}
				pattern, _ = regexp.Compile(name)
				compiled[name] = pattern
			}
			if pattern == nil {
				return unclear
			}
			if pattern.MatchString(part) {
				node, matched = patterns[name], true
				break
			}
		}
		if matched {
			continue
		}
		switch extra := object["additionalProperties"].(type) {
		case nil:
			return admits
		case bool:
			if extra {
				return admits
			}
			return refuses
		case map[string]any:
			node = extra
		default:
			return unclear
		}
	}
	return admits
}

// members reads an object valued keyword; absent is empty.
func members(object map[string]any, keyword string) (map[string]any, bool) {
	value, ok := object[keyword]
	if !ok {
		return nil, true
	}
	out, ok := value.(map[string]any)
	return out, ok
}
