// SPDX-License-Identifier: AGPL-3.0-only

package extractcli

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

var identityDerivedAt = time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)

// noUpstream lists no tag and refuses every read, so a run derives no pair
// and still records its identity.
type noUpstream struct{}

func (noUpstream) Tags(extract.RepoRef) ([]extract.Tag, error) { return nil, nil }
func (noUpstream) Read(extract.RepoRef, string, string) ([]byte, error) {
	return nil, errors.New("no upstream")
}
func (noUpstream) List(extract.RepoRef, string, string) ([]extract.TreeEntry, error) {
	return nil, errors.New("no upstream")
}

// The gate refuses a record on Identity before it derives anything, so
// Identity must be exactly the identity a derivation records, for every
// registered extractor.
func TestIdentityIsWhatADerivationRecords(t *testing.T) {
	cat := Catalog()
	if len(cat) == 0 {
		t.Fatal("empty catalog")
	}
	for id, spec := range cat {
		repo, err := extract.ParseRepo(spec.Repo)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		got, err := Identity(spec.New(1))
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		run, err := Derive(context.Background(), spec.New(1), noUpstream{}, noUpstream{}, extract.Options{Repo: repo, DerivedAt: identityDerivedAt})
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if got != run.Manifest.Extractor {
			t.Errorf("%s: Identity %+v, a derivation records %+v", id, got, run.Manifest.Extractor)
		}
		if got.ID != id {
			t.Errorf("%s: Identity names %s", id, got.ID)
		}
	}
}
