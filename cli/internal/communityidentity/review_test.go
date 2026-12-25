// SPDX-License-Identifier: AGPL-3.0-only

package communityidentity

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

const kelvin = "\u212a" // folds to the letter k under Unicode case folding, and is not ASCII

// A name with a byte outside ASCII resolves to nothing: no non-ASCII letter is
// ever folded onto an ASCII one, when a row is built, found, or compared with
// another source.
func TestNonAsciiNameResolvesToNothing(t *testing.T) {
	l := listOf(t, identityFor(t, "kube", "state-metrics", 11))
	if _, ok := l.ByDisplay("kube/state-metrics"); !ok {
		t.Fatal("the control name does not resolve")
	}
	for _, name := range []string{kelvin + "ube/state-metrics", "kube/state-metric" + "\u017f", "kube/state-metrics" + kelvin} {
		if row, ok := l.ByDisplay(name); ok {
			t.Errorf("%q resolved to %s", name, row.Slug)
		}
	}
	// A slug is computed from ASCII letters and digits only.
	if slug, refusal := ComputeSlug(kelvin+"ube", "state-metrics"); refusal == nil {
		t.Errorf("a slug %q was computed from a non-ASCII owner", slug)
	}
	taken := NewTaken()
	taken.AddComponent("landscape", "pkg:github/kube/state-metrics")
	if source, held := taken.Components()["pkg:github/"+kelvin+"ube/state-metrics"]; held {
		t.Errorf("a non-ASCII component was found held by %s", source)
	}
	if clashes := listOf(t, identityFor(t, "kube", "state-metrics", 11)).Clashes(taken); len(clashes) == 0 {
		t.Error("the ASCII component is not held")
	}
}

// Keys that differ only in case are one key to the decoder, which keeps the
// last: the file is refused.
func TestKeysDifferingOnlyInCaseAreRefused(t *testing.T) {
	row := `{"slug":"kube-state-metrics","Slug":"other","repository":"https://github.com/kube/state-metrics","repositoryId":11,"license":"Apache-2.0","licenseSource":"https://github.com/kube/state-metrics/blob/` + testCommit + `/LICENSE"}`
	wantKind(t, fileOf(row), KindDuplicateKey)
	top := []byte(`{"schema":"x","Schema":"y","projects":[]}`)
	if _, err := Parse(top); err == nil {
		t.Fatal("a document with two spellings of one key was accepted")
	} else {
		var refusal *Refusal
		if !errors.As(err, &refusal) || refusal.Kind != KindDuplicateKey {
			t.Fatalf("refusal %v, want the duplicate key kind", err)
		}
	}
}

// The zero value of Taken cannot panic: it holds nothing and takes what it is
// given.
func TestZeroTakenDoesNotPanic(t *testing.T) {
	var taken Taken
	if _, held := taken.SlugSource("a"); held {
		t.Fatal("a zero set holds a slug")
	}
	if _, held := taken.Components()["pkg:github/a/b"]; held {
		t.Fatal("a zero set holds a component")
	}
	taken.AddSlug("landscape", "a-b")
	taken.AddComponent("landscape", "pkg:github/a/b")
	if source, held := taken.SlugSource("a-b"); !held || source != "landscape" {
		t.Fatalf("slug source %q %v", source, held)
	}
	if source, held := taken.Components()["pkg:github/a/b"]; !held || source != "landscape" {
		t.Fatalf("component source %q %v", source, held)
	}
	l := listOf(t, identityFor(t, "a", "b", 5))
	var empty Taken
	if clashes := l.Clashes(empty); len(clashes) != 0 {
		t.Fatalf("a zero set clashes: %v", clashes)
	}
	if clashes := l.Clashes(taken); len(clashes) != 2 {
		t.Fatalf("a held slug and component give %d clashes, want 2", len(clashes))
	}
}

// The decoder folds names with Unicode simple folding: the long s and the
// Kelvin sign are the same key as s and k.
func TestKeysFoldedLikeTheDecoderAreRefused(t *testing.T) {
	for _, second := range []string{"\u017flug", "SLUG"} {
		row := `{"slug":"kube-state-metrics","` + second + `":"other","repository":"https://github.com/kube/state-metrics","repositoryId":11,"license":"Apache-2.0","licenseSource":"https://github.com/kube/state-metrics/blob/` + testCommit + `/LICENSE"}`
		wantKind(t, fileOf(row), KindDuplicateKey)
	}
	wantKind(t, fileOf(`{"slug":"a","repository":"x","repositoryId":1,"license":"y","licenseSource":"z","`+kelvin+`":"1","k":"2"}`), KindDuplicateKey)
}

// An object with more keys than the format has is refused, so the comparison
// of keys cannot be made long by a file of the largest size.
func TestObjectWithTooManyKeysIsRefused(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"schema":"x"`)
	for i := 0; i <= maxObjectKeys; i++ {
		fmt.Fprintf(&b, `,"k%d":1`, i)
	}
	b.WriteString(`,"projects":[]}`)
	if _, err := Parse([]byte(b.String())); err == nil {
		t.Fatal("an object with too many keys was accepted")
	} else {
		var refusal *Refusal
		if !errors.As(err, &refusal) || refusal.Kind != KindDecode || !strings.Contains(refusal.Error(), "keys") {
			t.Fatalf("refusal %v", err)
		}
	}
}
