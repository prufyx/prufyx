// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import "errors"

// LinesRepin is a re-pin of the release lines built from tag listings.
type LinesRepin struct {
	// Pin is the new pinned snapshot.
	Pin []byte
	// Canonical is the union of Pin and the additions file.
	Canonical []byte
	// Refreshed and Added are the pinned projects that moved to the capture
	// date and the catalogue projects that were added, sorted.
	Refreshed, Added []string
	// Kept maps a slug with a listing that changed nothing to the reason.
	Kept map[string]string
}

// RepinLines builds a re-pin of the tree's pinned snapshot.
func RepinLines(tree Tree, listings map[string][]byte, capturedOn string) (LinesRepin, error) {
	return LinesRepin{}, errors.New("not implemented")
}
