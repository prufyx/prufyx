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

// Knowledge from a local database answers like the embedded knowledge: the
// same exit, verdict and release notes section for a catalog project that
// holds a release notes record, and the same exit, verdict and path for a
// listed project that holds change-list records. A listed project that holds
// a release notes record and nothing else stays an unknown project in both
// (a record of addresses is not data to evaluate).
func TestReleaseNotesAndListedProjectsSameFromEmbeddedAndDatabase(t *testing.T) {
	openStore := func(t *testing.T, projects ...string) *Store {
		t.Helper()
		fixture := newStoreFixture(t, cncfknowledge.LayoutPerProject, projects...)
		fixture.client = cncfcheck.ReleaseNotesFloor
		fixture.importPack(nil, "5")
		opened, err := OpenStore(fixture.store, projects)
		if err != nil {
			t.Fatal(err)
		}
		moved := *opened
		instant, _ := time.Parse(time.RFC3339, testNow)
		moved.info.EvaluatedAt = instant
		return &moved
	}
	manifest := map[string]string{"cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: m}\n"}

	t.Run("a catalog project with a release notes record", func(t *testing.T) {
		record := notesRecordAt(t, clockDay(t), "3.4.1", "3.5.0", "3.5.1", "3.6.0")
		section, err := relnotes.Marshal([]relnotes.Record{record})
		if err != nil {
			t.Fatal(err)
		}
		restore, err := cncfcheck.UseSyntheticRecords(nil, nil, cncfcheck.SyntheticRecords{ReleaseNotes: json.RawMessage(section)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(restore)
		embedded, err := LoadEmbedded()
		if err != nil {
			t.Fatal(err)
		}
		_, paths := files(t, manifest)
		want := mustScan(t, embedded, args(paths, "--from", nSlug+"=3.4.1", "--to", nSlug+"=3.6.0")...)
		store := openStore(t, kubernetesSlug, nSlug)
		got := mustScan(t, store, storeArgs(paths, "--from", nSlug+"=3.4.1", "--to", nSlug+"=3.6.0")...)
		if got.Exit != want.Exit || got.Report.Verdict != want.Report.Verdict {
			t.Fatalf("database exit %d verdict %s, embedded exit %d verdict %s", got.Exit, got.Report.Verdict, want.Exit, want.Report.Verdict)
		}
		if len(want.Report.ReleaseNotes) != 1 || !reflect.DeepEqual(got.Report.ReleaseNotes, want.Report.ReleaseNotes) {
			t.Fatalf("release notes differ:\ndatabase: %+v\nembedded: %+v", got.Report.ReleaseNotes, want.Report.ReleaseNotes)
		}
	})

	t.Run("a listed project with change-list records", func(t *testing.T) {
		embedded := installIdentity(t, idRecords(t))
		_, paths := files(t, manifest)
		want := mustScan(t, embedded, args(paths, "--from", idName+"=3.5.0", "--to", idName+"=3.6.0")...)
		store := openStore(t, idSlug, kubernetesSlug)
		got := mustScan(t, store, storeArgs(paths, "--from", idName+"=3.5.0", "--to", idName+"=3.6.0")...)
		if got.Exit == scanreport.ExitBlocked || got.Report.Verdict == scanreport.VerdictPass {
			t.Fatalf("a listed project is never PASS and never BLOCKED: exit %d verdict %s", got.Exit, got.Report.Verdict)
		}
		if got.Exit != want.Exit || got.Report.Verdict != want.Report.Verdict {
			t.Fatalf("database exit %d verdict %s, embedded exit %d verdict %s", got.Exit, got.Report.Verdict, want.Exit, want.Report.Verdict)
		}
		jumpOf := func(report scanreport.Report) *scanreport.Jump {
			for _, path := range report.Paths {
				if path.Component == idName {
					return path.Jump
				}
			}
			return nil
		}
		if jumpOf(want.Report) == nil || !reflect.DeepEqual(jumpOf(got.Report), jumpOf(want.Report)) {
			t.Fatalf("the path differs:\ndatabase: %+v\nembedded: %+v", jumpOf(got.Report), jumpOf(want.Report))
		}
		if !reflect.DeepEqual(got.Report.ReleaseNotes, want.Report.ReleaseNotes) {
			t.Fatalf("release notes differ:\ndatabase: %+v\nembedded: %+v", got.Report.ReleaseNotes, want.Report.ReleaseNotes)
		}
	})
}
