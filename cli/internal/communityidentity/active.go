// SPDX-License-Identifier: AGPL-3.0-only

package communityidentity

import (
	_ "embed"
)

//go:embed identities.json
var shippedRaw []byte

// shipped is the list compiled into the program. A file that does not parse
// stops the program at start: there is no fallback to an empty list.
var shipped = mustParse(shippedRaw)

func mustParse(raw []byte) List {
	l, err := Parse(raw)
	if err != nil {
		panic("communityidentity: embedded identities.json: " + err.Error())
	}
	return l
}

// Shipped returns the list compiled into the program.
func Shipped() List { return shipped }

// Active is the list every decision reads: the shipped list. A program built
// with the synthetic-knowledge tag can replace it (see active_synthetic.go);
// no other program holds a way to.
func Active() List { return active() }

// IsListed reports whether slug is the slug of a listed project. It is the
// internal name: it is not an input name (see SlugOf).
func IsListed(slug string) bool {
	_, ok := Active().Lookup(slug)
	return ok
}

// Lookup returns the listed project of a slug.
func Lookup(slug string) (Identity, bool) { return Active().Lookup(slug) }

// SlugOf resolves what a user typed to the internal slug: only an
// owner/repository name of a listed project resolves, in any letter case. The
// slug itself and a project without a row do not.
func SlugOf(input string) (string, bool) {
	row, ok := Active().ByDisplay(input)
	if !ok {
		return "", false
	}
	return row.Slug, true
}

// DisplayOf is the owner/repository name of a listed slug, as the row spells
// it.
func DisplayOf(slug string) (string, bool) {
	row, ok := Active().Lookup(slug)
	if !ok {
		return "", false
	}
	return row.Display(), true
}

// Canonical returns the owner/repository name as the row spells it, for any
// letter case of input. A name without a row is returned unchanged.
func Canonical(input string) string {
	row, ok := Active().ByDisplay(input)
	if !ok {
		return input
	}
	return row.Display()
}
