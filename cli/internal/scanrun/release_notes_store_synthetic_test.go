// SPDX-License-Identifier: AGPL-3.0-only

//go:build prufyx_synthetic_knowledge

package scanrun

// Run with: go test -tags prufyx_synthetic_knowledge ./internal/scanrun/

import (
	"encoding/json"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/cncfknowledge"
	"github.com/prufyx/prufyx/cli/internal/relnotes"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// A knowledge database that holds the release notes record answers like the
// embedded knowledge does, in either layout, with the real signed import and
// the real store behind it; a step whose start is missing, equal to its end or
// after it names nothing and says nothing wrong.
func TestReleaseNotesFromTheKnowledgeDatabase(t *testing.T) {
	record := notesRecordAt(t, clockDay(t), "3.4.1", "3.5.0", "3.5.1", "3.6.0")
	section, err := relnotes.Marshal([]relnotes.Record{record})
	if err != nil {
		t.Fatal(err)
	}
	restore, err := cncfcheck.UseSyntheticRecords(nil, nil, cncfcheck.SyntheticRecords{ReleaseNotes: json.RawMessage(section)})
	if err != nil {
		t.Fatalf("the pack with the record is not admissible: %v", err)
	}
	t.Cleanup(restore)
	// Only the per-project layout carries the section: the single-target
	// layout is retired and cannot hold it.
	for _, layout := range []string{cncfknowledge.LayoutPerProject} {
		t.Run(layout, func(t *testing.T) {
			fixture := newStoreFixture(t, layout, kubernetesSlug, nSlug)
			fixture.client = cncfcheck.ReleaseNotesFloor
			fixture.importPack(nil, "5")
			opened, err := OpenStore(fixture.store, []string{kubernetesSlug, nSlug})
			if err != nil {
				t.Fatal(err)
			}
			moved := *opened
			moved.info.EvaluatedAt = clockDay(t)
			store := &moved
			if got, ok := store.ReleaseNotesFor(nComponent); !ok || len(got.Releases) != 4 {
				t.Fatalf("the store does not return the record: %+v %v", got, ok)
			}
			dir, _ := files(t, map[string]string{"cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: m}\n"})
			inDir(t, dir, func() {
				result := mustScan(t, store, storeArgs([]string{"cm.yaml"}, "--from", nSlug+"=3.4.1", "--to", nSlug+"=3.6.0")...)
				if result.Exit != scanreport.ExitUnknown || len(result.Report.ReleaseNotes) != 1 || len(result.Report.ReleaseNotes[0].Releases) != 3 {
					t.Fatalf("exit %d sections %+v gaps %v", result.Exit, result.Report.ReleaseNotes, gapReasons(result.Report))
				}
				for name, step := range map[string][]string{
					"start missing":   {"--to", nSlug + "=3.6.0"},
					"start is end":    {"--from", nSlug + "=3.6.0", "--to", nSlug + "=3.6.0"},
					"start after":     {"--from", nSlug + "=3.6.0", "--to", nSlug + "=3.4.1"},
					"end missing":     {"--from", nSlug + "=3.4.1"},
					"start not x.y.z": {"--from", nSlug + "=3.4", "--to", nSlug + "=3.6.0"},
				} {
					requireNamesNothing(t, name, store, storeArgs([]string{"cm.yaml"}, step...))
				}
			})
		})
	}
}
