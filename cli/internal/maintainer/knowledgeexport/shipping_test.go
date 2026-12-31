// SPDX-License-Identifier: AGPL-3.0-only

package knowledgeexport

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
)

// The export is what gets signed, so it runs the publish check of a release: a
// refusal writes nothing and reports no exclusions.
func TestWriteRunsTheShippingCheck(t *testing.T) {
	output := filepath.Join(t.TempDir(), "targets")
	refusal := errors.New("refused by the check")
	excluded := cncfcheck.PublishExclusions{ListedAttestations: -1}
	called := false
	err := Write(Options{Revision: "73", Output: output, OldestClient: pinnedClient, Exclusions: &excluded,
		listedCheck: func(index []byte, targets [][]byte, oldest string) error {
			called = len(index) > 0 && len(targets) > 0 && oldest == pinnedClient
			return refusal
		}})
	if !called || !errors.Is(err, ErrRejected) || !errors.Is(err, refusal) {
		t.Fatalf("called=%v err=%v", called, err)
	}
	if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("refused export left output: %v", err)
	}
	if excluded.ListedAttestations != -1 {
		t.Fatal("a refused export reported exclusions")
	}
	if err := Write(Options{Revision: "73", Output: output, OldestClient: pinnedClient, Exclusions: &excluded}); err != nil {
		t.Fatal(err)
	}
	if excluded.ListedAttestations < 0 {
		t.Fatal("no exclusions reported")
	}
}
