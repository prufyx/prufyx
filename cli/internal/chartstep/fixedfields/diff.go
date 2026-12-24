// SPDX-License-Identifier: AGPL-3.0-only

package fixedfields

import (
	"encoding/json"
	"math/big"
	"reflect"
	"regexp"
	"slices"
	"strings"
)

// difference orders what two values say about the field the server holds.
type difference int

const (
	// same: nothing differs.
	same difference = iota
	// unsure: the renders differ only where the value the server compares is
	// not known from the bytes.
	unsure
	// changed: at least one difference holds whatever the server fills in.
	changed
)

// reading says which maps and members of a field have no server default, so
// that writing or leaving out one of their entries is a change.
type reading struct {
	// freeForm names maps whose entries are user data. An entry written
	// without a value is the empty string on the server.
	freeForm map[string]bool
	// named names members whose addition or removal the rule itself refuses.
	named map[string]bool
	// unasked names members that are no part of what the field asks for.
	unasked map[string]bool
}

var (
	plainReading = reading{freeForm: map[string]bool{
		"matchLabels": true, "labels": true, "annotations": true,
		"parameters": true, "data": true, "binaryData": true,
	}, named: map[string]bool{"matchLabels": true, "matchExpressions": true, "labels": true, "annotations": true}}
	// claimReading is for claim templates: the rule names size, storage class,
	// labels, adding and removing.
	claimReading = reading{freeForm: map[string]bool{
		"matchLabels": true, "labels": true, "annotations": true, "requests": true, "limits": true,
	}, named: map[string]bool{"matchLabels": true, "matchExpressions": true, "labels": true, "annotations": true,
		"requests": true, "limits": true, "storageClassName": true},
		unasked: map[string]bool{"status": true, "creationTimestamp": true}}
)

// emptyCollection reports a sequence without items, which the server compares
// as equal to one that is left out.
func emptyCollection(value any) bool {
	items, ok := value.([]any)
	return ok && len(items) == 0
}

func emptyMap(value any) bool {
	object, ok := value.(map[string]any)
	return ok && len(object) == 0
}

// below returns keys with name appended, in storage of its own.
func below(keys []string, name string) []string {
	return append(slices.Clip(keys), name)
}

// isQuantity reports whether the value at keys is one the server reads as a
// resource quantity. The same names elsewhere hold plain strings.
func isQuantity(keys []string) bool {
	n := len(keys)
	if n < 2 {
		return false
	}
	last, parent := keys[n-1], keys[n-2]
	switch {
	case parent == "overhead":
		return true
	case parent == "emptyDir":
		return last == "sizeLimit"
	case parent == "resourceFieldRef":
		return last == "divisor"
	case parent == "requests" || parent == "limits":
		return n >= 3 && keys[n-3] == "resources"
	}
	return false
}

// compare compares the value at keys (the mapping keys that lead to it) in two
// renders. A nil value stands for a field that is null or not written.
func (r reading) compare(keys []string, a, b any) difference {
	key := ""
	if len(keys) > 0 {
		key = keys[len(keys)-1]
	}
	switch {
	case a == nil && b == nil:
		return same
	case a == nil || b == nil:
		present := a
		if a == nil {
			present = b
		}
		if emptyCollection(present) || (emptyMap(present) && (r.freeForm[key] || r.named[key])) {
			return same
		}
		if r.named[key] || r.freeForm[key] {
			return changed
		}
		return unsure
	}
	switch left := a.(type) {
	case map[string]any:
		right, ok := b.(map[string]any)
		if !ok {
			return unsure
		}
		result := same
		for name, value := range left {
			other, found := right[name]
			result = max(result, r.entry(keys, name, value, other, true, found))
		}
		for name, value := range right {
			if _, seen := left[name]; !seen {
				result = max(result, r.entry(keys, name, nil, value, false, true))
			}
		}
		return result
	case []any:
		right, ok := b.([]any)
		if !ok {
			return unsure
		}
		if len(left) != len(right) {
			return changed
		}
		result := same
		for index := range left {
			result = max(result, r.compare(keys, left[index], right[index]))
		}
		return result
	}
	return scalar(isQuantity(keys), a, b)
}

// entry compares the member name of the map at keys. inA and inB say whether
// each render writes the member, with or without a value.
func (r reading) entry(keys []string, name string, a, b any, inA, inB bool) difference {
	parent := ""
	if len(keys) > 0 {
		parent = keys[len(keys)-1]
	}
	child := below(keys, name)
	if r.freeForm[parent] {
		switch {
		case inA != inB:
			return changed
		case parent == "requests" || parent == "limits":
			if a == nil && b == nil {
				return same
			}
			if a == nil || b == nil {
				return unsure
			}
			return scalar(isQuantity(child), a, b)
		}
		// The entry's own name is user data: it selects no other reading.
		if a == nil {
			a = ""
		}
		if b == nil {
			b = ""
		}
		if parent == "binaryData" {
			a, b = unbroken(a), unbroken(b)
		}
		return scalar(false, a, b)
	}
	result := r.compare(child, a, b)
	if r.unasked[name] && result == changed {
		return unsure
	}
	return result
}

// unbroken removes the line breaks the server's base64 decoder skips.
func unbroken(value any) any {
	if written, ok := value.(string); ok {
		return strings.NewReplacer("\r", "", "\n", "").Replace(written)
	}
	return value
}

var (
	decimalRE  = regexp.MustCompile(`^-?(0|[1-9][0-9]{0,30})(\.[0-9]{1,30})?$`)
	quantityRE = regexp.MustCompile(`^([+-]?(?:[0-9]{1,30}(?:\.[0-9]{0,30})?|\.[0-9]{1,30}))([numkMGTPE]|[KMGTPE]i|[eE][+-]?[0-9]{1,2})?$`)
)

// quantity reads a resource quantity as an exact number.
func quantity(text string) (*big.Rat, bool) {
	match := quantityRE.FindStringSubmatch(text)
	if match == nil {
		return nil, false
	}
	value, ok := new(big.Rat).SetString(match[1])
	if !ok {
		return nil, false
	}
	suffix := match[2]
	base, exponent := int64(10), 0
	switch {
	case suffix == "":
	case len(suffix) == 2 && suffix[1] == 'i':
		base, exponent = 1024, strings.IndexByte("KMGTPE", suffix[0])+1
	case len(suffix) == 1:
		exponent = map[string]int{"n": -9, "u": -6, "m": -3, "k": 3, "M": 6, "G": 9, "T": 12, "P": 15, "E": 18}[suffix]
	default:
		parsed, ok := new(big.Int).SetString(strings.TrimPrefix(suffix[1:], "+"), 10)
		if !ok {
			return nil, false
		}
		exponent = int(parsed.Int64())
	}
	size := exponent
	if size < 0 {
		size = -size
	}
	factor := new(big.Rat).SetInt(new(big.Int).Exp(big.NewInt(base), big.NewInt(int64(size)), nil))
	if exponent < 0 {
		return value.Quo(value, factor), true
	}
	return value.Mul(value, factor), true
}

// boolWords are plain scalars that YAML 1.1, which the server's reader
// follows, takes as booleans and the local reader takes as text.
var boolWords = map[string]bool{
	"y": true, "Y": true, "yes": true, "Yes": true, "YES": true, "n": true, "N": true, "no": true, "No": true, "NO": true,
	"on": true, "On": true, "ON": true, "off": true, "Off": true, "OFF": true,
}

// quantityText returns a written quantity as text. A number spelled with a
// leading zero or in another base is not read the same way by every YAML
// reader, so it has no text.
func quantityText(value any) (string, bool) {
	switch typed := value.(type) {
	case string:
		return typed, true
	case json.Number:
		return typed.String(), decimalRE.MatchString(typed.String())
	}
	return "", false
}

// scalar compares two written scalars. asQuantity says the field holds a
// resource quantity.
func scalar(asQuantity bool, a, b any) difference {
	if reflect.DeepEqual(a, b) {
		return same
	}
	if asQuantity {
		left, leftText := quantityText(a)
		right, rightText := quantityText(b)
		if !leftText || !rightText {
			return unsure
		}
		x, xok := quantity(left)
		y, yok := quantity(right)
		if !xok || !yok {
			return unsure
		}
		if x.Cmp(y) == 0 {
			return same
		}
		return changed
	}
	switch left := a.(type) {
	case string:
		right, ok := b.(string)
		switch {
		case !ok:
			return unsure
		case boolWords[left] || boolWords[right]:
			return unsure
		}
		return changed
	case bool:
		if _, ok := b.(bool); !ok {
			return unsure
		}
		return changed
	case json.Number:
		right, ok := b.(json.Number)
		if !ok {
			return unsure
		}
		// Other spellings (hexadecimal, a leading zero, .inf) are not read
		// the same way by every YAML reader.
		if !decimalRE.MatchString(left.String()) || !decimalRE.MatchString(right.String()) {
			return unsure
		}
		x, xok := new(big.Rat).SetString(left.String())
		y, yok := new(big.Rat).SetString(right.String())
		if !xok || !yok {
			return unsure
		}
		if x.Cmp(y) == 0 {
			return same
		}
		return changed
	}
	return unsure
}
