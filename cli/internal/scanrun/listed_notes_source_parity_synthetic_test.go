// SPDX-License-Identifier: AGPL-3.0-only

//go:build prufyx_synthetic_knowledge

package scanrun

// Run with: go test -tags prufyx_synthetic_knowledge ./internal/scanrun/

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/cncfknowledge"
	"github.com/prufyx/prufyx/cli/internal/relnotes"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// A listed project that holds only a release notes record answers the same
// from the embedded knowledge and from a local knowledge database: the same
// exit, the same verdict, the same release notes section, never a PASS and
// never BLOCKED. Without a record both name nothing and answer the same.
func TestListedProjectReleaseNotesSameFromEmbeddedAndDatabase(t *testing.T) {
	day := clockDay(t)
	repository := "https://github.com/acme-labs/widget"
	record := notesRecordFor(t, idComponent, repository, day, "3.4.1", "3.5.0", "3.5.1", "3.6.0")
	section, err := relnotes.Marshal([]relnotes.Record{record})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]cncfcheck.SyntheticRecords{
		"with a record":    {ReleaseNotes: json.RawMessage(section)},
		"without a record": {},
	}
	for name, records := range cases {
		t.Run(name, func(t *testing.T) {
			embedded := installIdentity(t, records)
			want := idScanResult(t, embedded)

			fixture := newStoreFixture(t, cncfknowledge.LayoutPerProject, idSlug, kubernetesSlug)
			fixture.client = cncfcheck.ReleaseNotesFloor
			fixture.importPack(nil, "5")
			opened, err := OpenStore(fixture.store, []string{idSlug})
			if err != nil {
				t.Fatal(err)
			}
			moved := *opened
			instant, _ := time.Parse(time.RFC3339, testNow)
			moved.info.EvaluatedAt = instant
			_, paths := files(t, map[string]string{"cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: m}\n"})
			got := mustScan(t, &moved, storeArgs(paths, "--from", idName+"=3.4.1", "--to", idName+"=3.6.0")...)

			if got.Exit == scanreport.ExitBlocked || got.Report.Verdict == scanreport.VerdictPass {
				t.Fatalf("a listed project is never PASS and never BLOCKED: exit %d verdict %s", got.Exit, got.Report.Verdict)
			}
			if got.Exit != want.Exit || got.Report.Verdict != want.Report.Verdict {
				t.Fatalf("database exit %d verdict %s, embedded exit %d verdict %s", got.Exit, got.Report.Verdict, want.Exit, want.Report.Verdict)
			}
			if !reflect.DeepEqual(got.Report.ReleaseNotes, want.Report.ReleaseNotes) {
				t.Fatalf("release notes differ:\ndatabase: %+v\nembedded: %+v", got.Report.ReleaseNotes, want.Report.ReleaseNotes)
			}
			if name == "with a record" && len(got.Report.ReleaseNotes) != 1 {
				t.Fatalf("the record is not named from either source: %+v", got.Report.ReleaseNotes)
			}
			if name == "without a record" && len(got.Report.ReleaseNotes) != 0 {
				t.Fatalf("a section without a record: %+v", got.Report.ReleaseNotes)
			}
			for _, c := range got.Report.ReleaseNotes {
				if c.Component != idName {
					t.Fatalf("the section names %q, not the owner/repository %q", c.Component, idName)
				}
			}
		})
	}
}

func idScanResult(t *testing.T, k Knowledge) Result {
	t.Helper()
	_, paths := files(t, map[string]string{"cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: m}\n"})
	return mustScan(t, k, args(paths, "--from", idName+"=3.4.1", "--to", idName+"=3.6.0")...)
}
