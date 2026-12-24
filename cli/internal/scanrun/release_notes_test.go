// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/relnotes"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// A project Prufyx holds no definitions and no change list for: scan names the
// upstream release pages inside the step by address, evaluates nothing, and
// stays UNKNOWN with exit 11.

// The project of these tests is the first catalog project of github components
// that has no custom-resource definitions: with no change-list record for it the scan holds
// nothing else for it.
var nSlug, nComponent, nRepo = freeProject()

func freeProject() (slug, component, repository string) {
	embedded, err := LoadEmbedded()
	if err != nil {
		panic(err)
	}
	for _, s := range embedded.Projects() {
		c, ok := embedded.Component(s)
		if !ok || !strings.HasPrefix(c, "pkg:github/") || strings.ToLower(c) != c || strings.Count(c, "/") != 2 || c == "pkg:github/kubernetes/kubernetes" {
			continue
		}
		if _, crd := customresources.ProjectFor(s); crd {
			continue
		}
		if !strings.ContainsAny(s, "_.") {
			return s, c, "https://github.com/" + strings.TrimPrefix(c, "pkg:github/")
		}
	}
	panic("no catalog project without definitions and change list")
}

type notesKnowledge struct {
	Knowledge
	record relnotes.Record
}

func (k notesKnowledge) HoldsAttestation(component string, families ...string) bool {
	holder, ok := k.Knowledge.(attestationHolder)
	return !ok || holder.HoldsAttestation(component, families...)
}

func (k notesKnowledge) ReleaseNotesFor(component string) (relnotes.Record, bool) {
	if component == k.record.Component {
		return k.record, true
	}
	return relnotes.Record{}, false
}

// notesRecordFor is a record of the component read on the given day.
func notesRecordFor(t *testing.T, component, repository string, readAt time.Time, versions ...string) relnotes.Record {
	t.Helper()
	r := relnotes.Record{
		Component: component, Repository: repository, Derivation: relnotes.Derivation,
		ReadAt: readAt.Format("2006-01-02"), ValidUntil: readAt.AddDate(0, 0, relnotes.ValidityDays).Format("2006-01-02"),
	}
	for _, v := range versions {
		rel := relnotes.Release{Version: v, Tag: "v" + v, Commit: notesCommit(v), Text: relnotes.TextPresent, TextDigest: "sha256:" + strings.Repeat("d", 64)}
		if v == "3.5.0" {
			rel.Text, rel.TextDigest = relnotes.TextNone, ""
		}
		r.Releases = append(r.Releases, rel)
	}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	return r
}

func notesRecordAt(t *testing.T, readAt time.Time, versions ...string) relnotes.Record {
	return notesRecordFor(t, nComponent, nRepo, readAt, versions...)
}

func notesCommit(version string) string { return jumpCommit(nSlug + " " + version) }

func clockDay(t *testing.T) time.Time {
	t.Helper()
	now, err := time.Parse(time.RFC3339, testNow)
	if err != nil {
		t.Fatal(err)
	}
	return time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
}

func notesScan(t *testing.T, record relnotes.Record, from, to string) Result {
	t.Helper()
	k := notesKnowledge{Knowledge: newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"}), record: record}
	_, paths := files(t, map[string]string{"cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: m}\n"})
	return mustScan(t, k, args(paths, "--from", nSlug+"="+from, "--to", nSlug+"="+to)...)
}

func renderEveryFormat(t *testing.T, report scanreport.Report) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, format := range scanreport.Formats() {
		raw, err := scanreport.Render(report, format, scanreport.RenderOptions{})
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		out[format] = string(raw)
	}
	return out
}

// requireNoForbidden: the words the answer never uses, in every format.
func requireNoForbidden(t *testing.T, rendered map[string]string) {
	t.Helper()
	for format, text := range rendered {
		for _, word := range []string{"upgrade notes", "breaking", "nothing found", "no changes"} {
			if strings.Contains(strings.ToLower(text), word) {
				t.Errorf("%s output has %q", format, word)
			}
		}
	}
}

func TestReleaseNotesStepAcrossThreeReleasesOneWithoutText(t *testing.T) {
	// The recorded releases: 3.4.1 before the step, then 3.5.0 (no text),
	// 3.5.1 and 3.6.0 inside it, 3.6.1 after it.
	record := notesRecordAt(t, clockDay(t), "3.4.1", "3.5.0", "3.5.1", "3.6.0", "3.6.1")
	result := notesScan(t, record, "3.4.1", "3.6.0")
	report := result.Report
	if result.Exit != scanreport.ExitUnknown || report.Verdict != scanreport.VerdictUnknown || len(report.Findings) != 0 || len(report.Passes) != 0 {
		t.Fatalf("exit %d verdict %s findings %d passes %d", result.Exit, report.Verdict, len(report.Findings), len(report.Passes))
	}
	if len(report.ReleaseNotes) != 1 {
		t.Fatalf("slug %s component %s sections %+v gaps %v paths %d inventory %+v", nSlug, nComponent, report.ReleaseNotes, gapReasons(report), len(report.Paths), report.Inventory)
	}
	notes := report.ReleaseNotes[0]
	if notes.Component != nSlug || notes.From != "3.4.1" || notes.To != "3.6.0" || len(notes.Releases) != 3 || notes.WithText() != 2 || notes.BeforeOldest != "" || notes.AfterNewest != "" || notes.NotReadAgain {
		t.Fatalf("section %+v", notes)
	}
	for i, want := range []string{"3.5.0", "3.5.1", "3.6.0"} {
		r := notes.Releases[i]
		if r.Version != want || r.Address != nRepo+"/releases/tag/v"+want || r.Commit != notesCommit(want) || r.ReadAt != record.ReadAt {
			t.Fatalf("release %d: %+v", i, r)
		}
	}
	if notes.Releases[0].Text != relnotes.TextNone || notes.Releases[1].Text != relnotes.TextPresent {
		t.Fatalf("texts %+v", notes.Releases)
	}
	// The project's own gap holds the verdict.
	if !hasComponentGap(report, nSlug, scanreport.ReasonComponentNotCovered, "") {
		t.Fatalf("gaps %v", gapReasons(report))
	}
	rendered := renderEveryFormat(t, report)
	requireNoForbidden(t, rendered)
	human := rendered["human"]
	for _, want := range []string{
		nSlug + " 3.4.1 -> 3.6.0: UNKNOWN. Prufyx evaluated nothing for this project",
		"Upstream published release notes for 2 of the 3 releases inside this step. Read them before upgrading:",
		"3.5.0  " + nRepo + "/releases/tag/v3.5.0  (commit " + notesCommit("3.5.0") + ", read on " + record.ReadAt + ")  upstream published no release text for this release",
		"3.5.1  " + nRepo + "/releases/tag/v3.5.1  (commit " + notesCommit("3.5.1") + ", read on " + record.ReadAt + ")\n",
		"next: open the addresses",
	} {
		if !strings.Contains(human, want) {
			t.Errorf("human output lacks %q:\n%s", want, human)
		}
	}
	for _, release := range []string{"3.4.1", "3.6.1"} {
		if strings.Contains(human, "releases/tag/v"+release) {
			t.Errorf("a release outside the step is named: %s", release)
		}
	}
	for _, format := range []string{"markdown", "json"} {
		if !strings.Contains(rendered[format], nRepo+"/releases/tag/v3.5.1") {
			t.Errorf("%s output lacks the address", format)
		}
	}
	// SARIF and CSV carry the gap and not the addresses.
	for _, format := range []string{"sarif", "csv"} {
		if strings.Contains(rendered[format], "/releases/tag/") || strings.Contains(rendered[format], "releaseNotes") {
			t.Errorf("%s output carries the section", format)
		}
	}
	// The addresses are never mixed with change-list entries.
	for _, path := range report.Paths {
		if path.Jump == nil {
			continue
		}
		for _, hop := range path.Jump.Hops {
			if len(hop.Entries) > 0 {
				t.Fatalf("change-list entries beside the addresses: %+v", hop)
			}
		}
	}
}

func TestReleaseNotesStepOutsideTheWindowAtBothEnds(t *testing.T) {
	record := notesRecordAt(t, clockDay(t), "3.5.0", "3.5.1", "3.6.0")
	both := notesScan(t, record, "3.0.0", "3.9.0").Report.ReleaseNotes
	if len(both) != 1 || both[0].BeforeOldest != "3.5.0" || both[0].AfterNewest != "3.6.0" || len(both[0].Releases) != 3 {
		t.Fatalf("both ends: %+v", both)
	}
	text := strings.Join(scanreport.NotesLines(both[0]), "\n")
	for _, want := range []string{
		"The step begins before the oldest recorded release (3.5.0): the releases before it inside this step are not known.",
		"The step ends after the newest recorded release (3.6.0): the releases after it inside this step are not known.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("lacks %q", want)
		}
	}
	start := notesScan(t, record, "3.0.0", "3.5.1").Report.ReleaseNotes
	if len(start) != 1 || start[0].BeforeOldest != "3.5.0" || start[0].AfterNewest != "" {
		t.Fatalf("start only: %+v", start)
	}
	end := notesScan(t, record, "3.5.1", "3.9.0").Report.ReleaseNotes
	if len(end) != 1 || end[0].BeforeOldest != "" || end[0].AfterNewest != "3.6.0" || len(end[0].Releases) != 1 {
		t.Fatalf("end only: %+v", end)
	}
	// A step wholly before the recorded releases names none and says why.
	before := notesScan(t, record, "3.0.0", "3.1.0").Report.ReleaseNotes
	if len(before) != 1 || len(before[0].Releases) != 0 || before[0].BeforeOldest != "3.5.0" {
		t.Fatalf("wholly before: %+v", before)
	}
	if text := strings.Join(scanreport.NotesLines(before[0]), "\n"); !strings.Contains(text, "The record Prufyx holds lists no release inside this step.") {
		t.Fatalf("wholly before: %s", text)
	}
	// Inside the window with every end known: nothing is flagged.
	whole := notesScan(t, record, "3.5.0", "3.6.0").Report.ReleaseNotes
	if len(whole) != 1 || whole[0].BeforeOldest != "" || whole[0].AfterNewest != "" {
		t.Fatalf("inside: %+v", whole)
	}
}

func TestReleaseNotesExpiredRecordSaysNotReadAgain(t *testing.T) {
	read := clockDay(t).AddDate(0, 0, -relnotes.ValidityDays-5)
	record := notesRecordAt(t, read, "3.5.0", "3.5.1", "3.6.0")
	result := notesScan(t, record, "3.5.0", "3.6.0")
	if result.Exit != scanreport.ExitUnknown || len(result.Report.ReleaseNotes) != 1 || !result.Report.ReleaseNotes[0].NotReadAgain {
		t.Fatalf("exit %d sections %+v", result.Exit, result.Report.ReleaseNotes)
	}
	rendered := renderEveryFormat(t, result.Report)
	requireNoForbidden(t, rendered)
	want := "Not read again since " + record.ReadAt
	if !strings.Contains(rendered["human"], want) || !strings.Contains(rendered["markdown"], want) {
		t.Fatalf("the date of the last read is not stated:\n%s", rendered["human"])
	}
	// The address is still shown, never silently.
	if !strings.Contains(rendered["human"], "releases/tag/v3.5.1") {
		t.Fatal("the address of an expired record is not shown")
	}
	// A current record says nothing of the kind.
	fresh := notesScan(t, notesRecordAt(t, clockDay(t), "3.5.0", "3.5.1", "3.6.0"), "3.5.0", "3.6.0")
	if strings.Contains(renderEveryFormat(t, fresh.Report)["human"], "Not read again") {
		t.Fatal("a current record is called stale")
	}
}

// A component with a change list never gets the addresses beside its entries,
// even when a record names it.
func TestReleaseNotesNeverBesideAChangeList(t *testing.T) {
	r35, r36 := clRecords()
	base := clKnowledge{Knowledge: newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"}), index: lineattest.NewIndex([]lineattest.LineAttestation{r35, r36})}
	record := notesRecordFor(t, clComponent, "https://github.com/etcd-io/etcd", clockDay(t), "3.5.0", "3.5.1", "3.6.0")
	k := notesKnowledge{Knowledge: base, record: record}
	_, paths := files(t, map[string]string{"cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: m}\n"})
	result := mustScan(t, k, args(paths, "--from", "etcd=3.5.0", "--to", "etcd=3.6.0")...)
	requireClUnchanged(t, result)
	if len(result.Report.ReleaseNotes) != 0 {
		t.Fatalf("addresses beside a change list: %+v", result.Report.ReleaseNotes)
	}
	if _, jump := clJump(t, result.Report); jump == nil || jump.Status != scanreport.JumpAttention {
		t.Fatalf("the change-list answer changed: %+v", jump)
	}
	if strings.Contains(renderEveryFormat(t, result.Report)["human"], "releases/tag/") {
		t.Fatal("an address is printed beside a change list")
	}
}

// Without a record for the project every answer is byte-identical to the one
// of knowledge that cannot name records at all.
func TestReleaseNotesAbsentChangesNothing(t *testing.T) {
	plain := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	other := notesRecordFor(t, "pkg:github/someone/else", "https://github.com/someone/else", clockDay(t), "1.0.0")
	_, paths := files(t, map[string]string{"cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: m}\n"})
	command := args(paths, "--from", nSlug+"=3.4.0", "--to", nSlug+"=3.6.0")
	want := renderEveryFormat(t, mustScan(t, plain, command...).Report)
	got := renderEveryFormat(t, mustScan(t, notesKnowledge{Knowledge: plain, record: other}, command...).Report)
	for format, text := range want {
		if got[format] != text {
			t.Errorf("%s differs without a record for the project", format)
		}
	}
	if strings.Contains(want["json"], "releaseNotes") || strings.Contains(want["human"], "Prufyx evaluated nothing") {
		t.Fatal("the section is named without a record")
	}
}

// The only-blocked views leave the section out.
func TestReleaseNotesOnlyBlocked(t *testing.T) {
	result := notesScan(t, notesRecordAt(t, clockDay(t), "3.5.0", "3.5.1", "3.6.0"), "3.5.0", "3.6.0")
	for _, format := range []string{"human", "markdown"} {
		raw, err := scanreport.Render(result.Report, format, scanreport.RenderOptions{OnlyBlocked: true})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "releases/tag/") {
			t.Errorf("%s: the only-blocked view lists an address", format)
		}
	}
}

// requireNamesNothing runs a scan that may be refused or answered, and accepts
// only an answer without the section and without its sentences.
func requireNamesNothing(t *testing.T, name string, knowledge Knowledge, command []string) {
	t.Helper()
	result, err := scan(t, knowledge, command...)
	if err != nil {
		return // the step is refused: nothing is printed
	}
	if len(result.Report.ReleaseNotes) != 0 {
		t.Errorf("%s: sections %+v", name, result.Report.ReleaseNotes)
	}
	for format, text := range renderEveryFormat(t, result.Report) {
		for _, sentence := range []string{"Prufyx evaluated nothing for this project", "Upstream published release notes", "inside this step"} {
			if strings.Contains(text, sentence) {
				t.Errorf("%s: %s output says %q", name, format, sentence)
			}
		}
	}
}

// A step whose start is missing, equal to its end or after it, or whose ends
// are not final x.y.z, names nothing and says nothing wrong.
func TestReleaseNotesDegenerateSteps(t *testing.T) {
	record := notesRecordAt(t, clockDay(t), "3.4.1", "3.5.0", "3.5.1", "3.6.0")
	k := notesKnowledge{Knowledge: newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"}), record: record}
	_, paths := files(t, map[string]string{"cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: m}\n"})
	for name, step := range map[string][]string{
		"start missing":   {"--to", nSlug + "=3.6.0"},
		"start is end":    {"--from", nSlug + "=3.6.0", "--to", nSlug + "=3.6.0"},
		"start after":     {"--from", nSlug + "=3.6.0", "--to", nSlug + "=3.4.1"},
		"end missing":     {"--from", nSlug + "=3.4.1"},
		"start not x.y.z": {"--from", nSlug + "=3.4", "--to", nSlug + "=3.6.0"},
		"end prerelease":  {"--from", nSlug + "=3.4.1", "--to", nSlug + "=3.6.0-rc.1"},
	} {
		requireNamesNothing(t, name, k, args(paths, step...))
	}
}

// A record read after the scan's own date was not read yet: nothing is named.
func TestReleaseNotesReadInTheFutureNamesNothing(t *testing.T) {
	record := notesRecordAt(t, clockDay(t).AddDate(0, 0, 3), "3.5.0", "3.5.1", "3.6.0")
	result := notesScan(t, record, "3.5.0", "3.6.0")
	if len(result.Report.ReleaseNotes) != 0 || result.Exit != scanreport.ExitUnknown {
		t.Fatalf("exit %d sections %+v", result.Exit, result.Report.ReleaseNotes)
	}
}
