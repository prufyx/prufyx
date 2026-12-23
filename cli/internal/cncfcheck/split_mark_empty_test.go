// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"errors"
	"testing"
)

// An empty base capability (baseCapabilityDigest returns "" on an error)
// refuses the build; an index is never published without the mark in silence.
func TestEmptyBaseCapabilityRefusesThePublication(t *testing.T) {
	t.Parallel()
	base, err := load()
	if err != nil {
		t.Fatal(err)
	}
	var document externalIndexDocument
	if err := markBaseCapability(&document, base, func(bundle) string { return "" }); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("an empty base capability: %v", err)
	}
	if document.BaseCapabilityDigest != "" {
		t.Fatalf("a refused mark was still set: %q", document.BaseCapabilityDigest)
	}
	if err := markBaseCapability(&document, base, baseCapabilityDigest); err != nil || document.BaseCapabilityDigest == "" {
		t.Fatalf("the compiled base capability: %v %q", err, document.BaseCapabilityDigest)
	}
}
