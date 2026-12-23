// SPDX-License-Identifier: AGPL-3.0-only

package fixedfields

import (
	"encoding/json"
	"math/big"
	"reflect"
	"regexp"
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
	// freeForm names maps whose entries are user data.
	freeForm map[string]bool
	// named names members whose addition or removal the rule itself refuses.
	named map[string]bool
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
		"requests": true, "limits": true, "storageClassName": true}}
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

// compare compares the value under key in two renders. A nil value stands for
// a field that is null or not written.
func (r reading) compare(key string, a, b any) difference {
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
			result = max(result, r.entry(key, name, value, right[name]))
		}
		for name, value := range right {
			if _, seen := left[name]; !seen {
				result = max(result, r.entry(key, name, nil, value))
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
			result = max(result, r.compare(key, left[index], right[index]))
		}
		return result
	}
	return scalar(key, a, b)
}

// entry compares the member name of the map under parent.
func (r reading) entry(parent, name string, a, b any) difference {
	var result difference
	resources := parent == "requests" || parent == "limits"
	switch {
	case a == nil && b == nil:
		return same
	case (a == nil) != (b == nil) && r.freeForm[parent]:
		result = changed
	case resources && a != nil && b != nil:
		return scalar(parent, a, b)
	case r.freeForm[parent]:
		// The entry's own name is user data: it must not select a quantity
		// or named reading.
		return scalar("", a, b)
	default:
		result = r.compare(name, a, b)
	}
	// Neither is part of what a claim template asks for.
	if (name == "status" || name == "creationTimestamp") && result == changed {
		return unsure
	}
	return result
}

// quantityKeys name values the server reads as quantities.
var quantityKeys = map[string]bool{"requests": true, "limits": true, "sizeLimit": true, "divisor": true, "storage": true}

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

func text(value any) (string, bool) {
	switch typed := value.(type) {
	case string:
		return typed, true
	case json.Number:
		return typed.String(), true
	}
	return "", false
}

// scalar compares two written scalars found under key.
func scalar(key string, a, b any) difference {
	if reflect.DeepEqual(a, b) {
		return same
	}
	if quantityKeys[key] {
		left, leftText := text(a)
		right, rightText := text(b)
		if leftText && rightText {
			if left == right {
				return same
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
	}
	switch left := a.(type) {
	case string:
		right, ok := b.(string)
		switch {
		case !ok:
			return unsure
		case left == right:
			return same
		case boolWords[left] || boolWords[right]:
			return unsure
		}
		return changed
	case bool:
		right, ok := b.(bool)
		switch {
		case !ok:
			return unsure
		case left == right:
			return same
		}
		return changed
	case json.Number:
		right, ok := b.(json.Number)
		if !ok {
			return unsure
		}
		if left == right {
			return same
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
