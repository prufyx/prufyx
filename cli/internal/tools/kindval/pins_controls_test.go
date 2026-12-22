// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"strings"
	"testing"
)

var allCRDKinds = map[string]bool{KindCRDVersion: true, KindCRDRemoval: true, KindCRDPair: true, KindCRDField: true}

// generatedCRDControls is what `kindval claims --schema v2|v4` appends for the
// custom-resource kinds.
func generatedCRDControls(t *testing.T, schema string) []Claim {
	t.Helper()
	controls := reviewedControls(mustControls(), []string{"1.31", "1.32"}, allCRDKinds)
	if len(controls) == 0 {
		t.Fatalf("%s: no custom-resource control", schema)
	}
	for _, c := range controls {
		if c.Control == "" || !allCRDKinds[c.Kind] {
			t.Fatalf("%s: %s is not a custom-resource control", schema, c.ID)
		}
	}
	return controls
}

func TestReviewedControlsKeepWorkingUnderPins(t *testing.T) {
	for _, schema := range []string{ClaimsSchemaV2, ClaimsSchemaV4} {
		controls := generatedCRDControls(t, schema)
		claims := Claims{Schema: schema, Lines: []string{"1.31", "1.32"}, Claims: controls}
		pins, err := claims.ManifestPins()
		if err != nil {
			t.Fatalf("%s: reviewed controls refused: %v", schema, err)
		}
		fetch := pinnedFetcher(func(context.Context, string, string, string) ([]byte, error) {
			return []byte("not the pinned bytes"), nil
		}, pins)
		for _, c := range controls {
			rels, err := citedReleases(c)
			if err != nil {
				t.Fatalf("%s: %v", c.ID, err)
			}
			for _, rel := range rels {
				for _, file := range rel.Files {
					if _, ok := pins[manifestKey{c.Subject.Repo, rel.Commit, file}]; !ok {
						t.Errorf("%s: file %s of %s has no pin", c.ID, file, rel.Tag)
					}
					// A pinned file is refused for its digest, never for lack of a pin.
					_, err := fetch(context.Background(), c.Subject.Repo, rel.Commit, file)
					if err == nil || strings.Contains(err.Error(), "no pin") {
						t.Errorf("%s: %s: err %v", c.ID, file, err)
					}
				}
			}
		}
	}
}

func TestControlWithAFileOutsideTheControlsIsRefused(t *testing.T) {
	controls := generatedCRDControls(t, ClaimsSchemaV2)
	for i, c := range controls {
		if c.Kind != KindCRDPair {
			continue
		}
		to, err := releaseSubject(c.Subject.To)
		if err != nil {
			t.Fatal(err)
		}
		to.Files = append(append([]string(nil), to.Files...), "evil.yaml")
		controls[i].Subject.To = rawObject(to)
		if _, err := (Claims{Schema: ClaimsSchemaV2, Claims: controls}).ManifestPins(); err == nil {
			t.Fatal("a control citing a file the controls file does not pin was accepted")
		}
		return
	}
	t.Skip("no crd-pair control")
}
