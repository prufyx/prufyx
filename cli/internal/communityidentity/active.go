// SPDX-License-Identifier: AGPL-3.0-only

package communityidentity

import (
	_ "embed"
	"sync/atomic"
	"testing"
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

var override atomic.Pointer[List]

// Active is the list every decision reads: the shipped list. A test binary can
// replace it with Use; no other program can.
func Active() List {
	if l := override.Load(); l != nil {
		return *l
	}
	return shipped
}

// Use replaces the active list until the returned function runs. It is for
// tests that need a non-empty list (the shipped file holds no row) and stops
// any program that is not a test binary.
func Use(l List) (restore func()) {
	if !testing.Testing() {
		panic("communityidentity: Use is for test binaries only")
	}
	previous := override.Swap(&l)
	return func() { override.Store(previous) }
}

// IsListed reports whether slug is the slug of a listed project. It is the
// internal name: it is not an input name (see SlugOf).
func IsListed(slug string) bool {
	_, ok := Active().Lookup(slug)
	return ok
}

// Lookup returns the listed project of a slug.
func Lookup(slug string) (Identity, bool) { return Active().Lookup(slug) }

// SlugOf resolves what a user typed to the internal slug: only an
// owner/repository name of a listed project resolves. The slug itself, any
// other spelling, and a project without a row do not.
func SlugOf(input string) (string, bool) {
	row, ok := Active().ByDisplay(input)
	if !ok {
		return "", false
	}
	return row.Slug, true
}

// DisplayOf is the owner/repository name of a listed slug.
func DisplayOf(slug string) (string, bool) {
	row, ok := Active().Lookup(slug)
	if !ok {
		return "", false
	}
	return row.Display(), true
}
