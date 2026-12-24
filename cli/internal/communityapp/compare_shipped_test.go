// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/optionsrecord/shipped"
)

// The records of these tests are made up: no real program is meant. They stand
// in for the records in the program through compareShipped, which no flag and
// no variable of the environment reaches.

func shippedFile(t *testing.T, records ...map[string]any) []byte {
	t.Helper()
	entries := []any{}
	for _, record := range records {
		entries = append(entries, map[string]any{"basis": shipped.BasisReleased, "record": record, "seen": []any{
			map[string]any{"platform": "linux/amd64", "digest": record["image"].(map[string]any)["digest"], "date": "2026-01-02"},
			map[string]any{"platform": "linux/arm64", "digest": "sha256:" + strings.Repeat("a", 64), "date": "2026-01-03"},
		}})
	}
	raw, err := json.Marshal(map[string]any{"records": entries, "schema": shipped.Schema})
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n')
}

func plantShipped(t *testing.T, records ...map[string]any) {
	t.Helper()
	raw := shippedFile(t, records...)
	compareShipped = func() (*shipped.Set, error) { return shipped.Parse(raw) }
	t.Cleanup(func() { compareShipped = nil })
}

// runShipped is runOptions without --option-records.
func runShipped(t *testing.T, old, next string, args ...string) optionsAnswer {
	t.Helper()
	switchCompare(t)
	code, report, out := compareReport(t, old, "", next, append(slices.Clone(compareBase), args...)...)
	check := report.Checks[checkOf(t, report, "options")]
	var noted struct {
		Checks []struct {
			ID    string   `json:"id"`
			Notes []string `json:"notes"`
		} `json:"checks"`
	}
	if err := json.Unmarshal([]byte(out), &noted); err != nil {
		t.Fatal(err)
	}
	answer := optionsAnswer{code: code, out: out, done: check.Done, reasons: strings.Join(check.Reasons, "\n"), report: report}
	for _, each := range noted.Checks {
		if each.ID == "options" {
			answer.notes = strings.Join(each.Notes, "\n")
		}
	}
	for _, finding := range check.Findings {
		answer.findings = append(answer.findings, finding.Field)
		answer.blocked = append(answer.blocked, finding.Blocked)
	}
	if strings.Contains(out, userValue) || strings.Contains(out, "PASS") {
		t.Fatalf("a value of the input or a pass is written:\n%s", out)
	}
	return answer
}

// The program carries no record yet: no check is shown as run, and the report
// says that options were not checked.
func TestCompareShippedEmptySetSaysNotChecked(t *testing.T) {
	if compareShipped != nil {
		t.Fatal("the records in the program are replaced")
	}
	switchCompare(t)
	_, report, out := compareReport(t, oldDemo(t), "", newDemo(t, "--gone=1"), compareBase...)
	for _, check := range report.Checks {
		if check.ID == "options" {
			t.Fatalf("a check ran without any record:\n%s", out)
		}
	}
	if !strings.Contains(out, "this version of prufyx carries no such record") || strings.Contains(out, "not built yet)\",\"the app") ||
		strings.Contains(out, "PASS") || strings.Contains(out, "against the program's record") {
		t.Fatalf("%s", out)
	}
}

func TestCompareShippedBlocksAndNamesBasisAndDates(t *testing.T) {
	plantShipped(t, oldRecord(), newRecord())
	got := runShipped(t, oldDemo(t), newDemo(t, "--gone="+userValue))
	if got.code != ExitBlocked || !got.done || !slices.Equal(got.blocked, []bool{true}) {
		t.Fatalf("%d\n%s", got.code, got.out)
	}
	const basis = "shipped with prufyx, not signed, seen by starting the released program on linux/amd64 (2026-01-02) and linux/arm64 (2026-01-03)"
	// Both records are used, in the notes and in the source of the finding.
	for _, release := range []string{"demo 1.0.0", "demo 2.0.0"} {
		if !strings.Contains(got.notes, release+", record sha256:") || !strings.Contains(got.out, "option record of "+release+" (sha256:") {
			t.Fatalf("%s is not named:\n%s", release, got.out)
		}
	}
	if strings.Count(got.notes, basis) != 2 || strings.Count(got.out, basis) != 4 {
		t.Fatalf("%d %d\n%s", strings.Count(got.notes, basis), strings.Count(got.out, basis), got.out)
	}
}

// A name a record holds neither as accepted nor as refused is never BLOCKED.
func TestCompareShippedAbsenceNeverBlocks(t *testing.T) {
	silent := newRecord()
	silent["refused"] = []any{}
	plantShipped(t, oldRecord(), silent)
	got := runShipped(t, oldDemo(t), newDemo(t, "--gone="+userValue))
	if got.code != ExitUnknown || got.done || len(got.findings) != 0 || !strings.Contains(got.reasons, "neither as accepted nor as refused") {
		t.Fatalf("%d\n%s", got.code, got.out)
	}
}

func TestCompareShippedNoMatchingRecordIsNotChecked(t *testing.T) {
	plantShipped(t, oldRecord(), newRecord())
	for name, test := range map[string]struct{ image, reason string }{
		"another release": {"registry.example/demo:v9.9.9", "no linux/amd64 record is of this image repository and version tag"},
		"another program": {"registry.example/other:v2.0.0", "no container of the new render is of a program with a shipped record"},
	} {
		next := demoRender(t, map[string]any{"name": "other", "image": test.image, "args": []any{"serve", "--gone=1"}})
		got := runShipped(t, oldDemo(t), next)
		if got.done || got.code != ExitUnknown || len(got.findings) != 0 || !strings.Contains(got.reasons, test.reason) ||
			!strings.Contains(got.reasons, "or give your own records with --option-records DIR") || strings.Contains(got.reasons, "add the record") {
			t.Fatalf("%s: %d\n%s", name, got.code, got.out)
		}
	}
}

// One container with a record does not make the check done for another one
// without.
func TestCompareShippedAContainerWithoutARecordIsNotDone(t *testing.T) {
	plantShipped(t, oldRecord(), newRecord())
	two := func(tag string) string {
		return strings.Replace(demoRender(t, map[string]any{"image": "registry.example/demo:" + tag, "args": []any{"serve", "--kept=1"}}),
			`"containers":[`, `"containers":[{"name":"side","image":"registry.example/other:v1","args":["--x=1"]},`, 1)
	}
	got := runShipped(t, two("v1.0.0"), two("v2.0.0"))
	if got.done || got.code != ExitUnknown || !strings.Contains(got.reasons, "1 container(s) are of no program with a shipped record") {
		t.Fatalf("%d\n%s", got.code, got.out)
	}
}

// A directory replaces the records in the program: none of them is used.
func TestCompareShippedIsReplacedByTheDirectory(t *testing.T) {
	plantShipped(t, oldRecord(), newRecord())
	for name, records := range map[string]string{"no record": writeRecords(t), "the new one only": writeRecords(t, newRecord())} {
		got := runOptions(t, records, oldDemo(t), newDemo(t, "--gone=1"))
		if got.code != ExitUnknown || slices.Contains(got.blocked, true) || strings.Contains(got.out, "shipped with prufyx") {
			t.Fatalf("%s: %d\n%s", name, got.code, got.out)
		}
	}
	got := runOptions(t, writeRecords(t, oldRecord(), newRecord()), oldDemo(t), newDemo(t, "--gone=1"))
	if got.code != ExitBlocked || !strings.Contains(got.notes, "from --option-records, not signed, no basis or date stated") {
		t.Fatalf("%d\n%s", got.code, got.out)
	}
}

// Records in the program that are not accepted stop the command: no report.
func TestCompareShippedRefusedIsAnIntegrityFailure(t *testing.T) {
	switchCompare(t)
	compareShipped = func() (*shipped.Set, error) { return nil, errors.Join(shipped.ErrShipped, errors.New("planted")) }
	t.Cleanup(func() { compareShipped = nil })
	old, next := renderFile(t, "old.yaml", oldDemo(t)), renderFile(t, "new.yaml", newDemo(t, "--gone=1"))
	for _, format := range []string{"human", "json"} {
		code, stdout, stderr := compareRun(t, append([]string{"--old", old, "--new", next, "--format", format}, compareBase...)...)
		if code != ExitIntegrity || stdout != "" || stderr == "" {
			t.Fatalf("%s: %d %q %q", format, code, stdout, stderr)
		}
	}
}

func TestCompareHelpSaysWhichRecordsAreUsed(t *testing.T) {
	for _, want := range []string{"[--option-records DIR]", "the records this version carries, if any", "replace", "not checked"} {
		if !strings.Contains(compareHelp, want) {
			t.Errorf("the help lacks %q:\n%s", want, compareHelp)
		}
	}
}
