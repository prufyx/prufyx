// SPDX-License-Identifier: AGPL-3.0-only

package coveragereport

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

const kwLines = `{"schema":"prufyx.io/coverage-lines/v1","capturedOn":"2026-12-01","projects":{` +
	`"widget":{"component":"pkg:github/example/widget","lines":["3.1","3.2","3.3","3.4","3.5","3.6"]},` +
	`"other":{"lines":["1.1","1.2"]}}}`

type kwRow struct {
	id, component, line, patchFrom, patchTo, kMin, kMax, kind, state, until string
}

func (r kwRow) json() string {
	if r.component == "" {
		r.component = "pkg:github/example/widget"
	}
	if r.patchFrom == "" {
		r.patchFrom = r.line + ".0"
	}
	if r.kind == "" {
		r.kind = "supported"
	}
	if r.state == "" {
		r.state = "active"
	}
	if r.until == "" {
		r.until = "2027-02-01T00:00:00Z"
	}
	return fmt.Sprintf(`{"project":%q,"rule":{"id":%q,"subject":{"component":%q,"line":%q,"patchFrom":%q,"patchTo":%q},"window":{"kMin":%q,"kMax":%q,"statementKind":%q},"evidence":{"state":%q,"reviewedAt":"2026-12-01T00:00:00Z","validUntil":%q}}}`,
		r.component, r.id, r.component, r.line, r.patchFrom, r.patchTo, r.kMin, r.kMax, r.kind, r.state, r.until)
}

func kwPack(rows ...kwRow) []byte {
	parts := make([]string, 0, len(rows))
	for _, r := range rows {
		parts = append(parts, r.json())
	}
	return []byte(`{"entries":[` + strings.Join(parts, ",") + `]}`)
}

func kwInput() Input {
	return Input{Lines: []byte(kwLines), Now: time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)}
}

func TestEmptyKubernetesWindowPackIsTheZeroCountAndReadsNothing(t *testing.T) {
	for _, pack := range [][]byte{nil, []byte(""), []byte(`{"entries":[]}`)} {
		// The inputs are deliberately unusable: an empty pack must not read them.
		counts, err := CountKubernetesWindow(Input{Lines: []byte("not json")}, pack)
		if err != nil || counts.Rows != 0 || counts.Lines != 0 || counts.FollowWindowLines != 0 || len(counts.Unmatched) != 0 {
			t.Fatalf("an empty pack is the zero count: %+v %v", counts, err)
		}
		text, err := RenderKubernetesWindowRow(counts)
		if err != nil || text != "" {
			t.Fatalf("an empty pack renders nothing: %q %v", text, err)
		}
	}
}

func TestKubernetesWindowCountsLinesNotPairs(t *testing.T) {
	counts, err := CountKubernetesWindow(kwInput(), kwPack(
		kwRow{id: "a", line: "3.5", kMin: "1.27", kMax: "1.30"},
		kwRow{id: "b", line: "3.4", kMin: "1.26", kMax: "1.29", kind: "upstream-tested"},
		kwRow{id: "c", line: "3.3", kMin: "1.25", kind: "required"},
		// Not whole-line, stale, withdrawn, max only, outside the follow window:
		kwRow{id: "d", line: "3.6", patchFrom: "3.6.3", kMin: "1.27", kMax: "1.30"},
		kwRow{id: "e", line: "3.2", kMin: "1.27", kMax: "1.30", until: "2026-12-10T00:00:00Z"},
		kwRow{id: "f", line: "3.2", patchFrom: "3.2.0", patchTo: "3.2.4", kMin: "1.27", kMax: "1.30", state: "withdrawn"},
		kwRow{id: "g", line: "3.1", kMax: "1.30"},
	))
	if err != nil {
		t.Fatal(err)
	}
	// 6 lines of widget plus 2 of other.
	want := KubernetesWindowCounts{Rows: 7, FollowWindowLines: 8, Lines: 3, Supported: 1, UpstreamCI: 1, MinOnly: 1}
	if counts.Rows != want.Rows || counts.FollowWindowLines != want.FollowWindowLines || counts.Lines != want.Lines || counts.Supported != 1 || counts.UpstreamCI != 1 || counts.MinOnly != 1 || len(counts.Unmatched) != 0 {
		t.Fatalf("got %+v want %+v", counts, want)
	}
	text, err := RenderKubernetesWindowRow(counts)
	if err != nil || !strings.Contains(text, "3 of 8 lines of the follow window") {
		t.Fatalf("the row must count lines of the follow window: %q %v", text, err)
	}
}

func TestKubernetesWindowRowOnALineMissingFromTheSnapshotIsUnmatched(t *testing.T) {
	counts, err := CountKubernetesWindow(kwInput(), kwPack(
		kwRow{id: "line-missing", line: "9.9", kMin: "1.27", kMax: "1.30"},
		kwRow{id: "component-missing", component: "pkg:github/example/unknown", line: "3.5", kMin: "1.27", kMax: "1.30"},
		kwRow{id: "fine", line: "3.5", kMin: "1.27", kMax: "1.30"},
	))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(counts.Unmatched, ","); got != "component-missing,line-missing" {
		t.Fatalf("unmatched rows: %q", got)
	}
	if counts.Lines != 1 {
		t.Fatalf("an unmatched row is never counted: %+v", counts)
	}
}

func TestKubernetesWindowTwoProjectsOneComponentAttributeNothing(t *testing.T) {
	lines := `{"schema":"prufyx.io/coverage-lines/v1","capturedOn":"2026-12-01","projects":{` +
		`"widget":{"component":"pkg:github/example/widget","lines":["3.5"]},"widget2":{"component":"pkg:github/example/widget","lines":["3.5"]}}}`
	in := kwInput()
	in.Lines = []byte(lines)
	counts, err := CountKubernetesWindow(in, kwPack(kwRow{id: "a", line: "3.5", kMin: "1.27", kMax: "1.30"}))
	if err != nil || counts.Lines != 0 || len(counts.Unmatched) != 1 {
		t.Fatalf("a component two projects claim attributes nothing: %+v %v", counts, err)
	}
}

func TestKubernetesWindowRefusesUnusableInputsWithRows(t *testing.T) {
	row := kwPack(kwRow{id: "a", line: "3.5", kMin: "1.27", kMax: "1.30"})
	bad := kwInput()
	bad.Lines = []byte("not json")
	if _, err := CountKubernetesWindow(bad, row); err == nil {
		t.Fatal("unreadable lines must fail")
	}
	noClock := kwInput()
	noClock.Now = time.Time{}
	if _, err := CountKubernetesWindow(noClock, row); err == nil {
		t.Fatal("no clock must fail")
	}
	all := kwInput()
	all.All = true
	if _, err := CountKubernetesWindow(all, row); err == nil {
		t.Fatal("the ALL window must fail")
	}
	if _, err := CountKubernetesWindow(kwInput(), []byte("{")); err == nil {
		t.Fatal("an unreadable pack must fail")
	}
}

func TestKubernetesWindowRowWording(t *testing.T) {
	counts := KubernetesWindowCounts{Rows: 3, FollowWindowLines: 8, Lines: 3, Supported: 1, UpstreamCI: 1, MinOnly: 1}
	text, err := RenderKubernetesWindowRow(counts)
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"tested", "deep", "full", "configuration-aware", "safe", "verified", "pass"} {
		if kubernetesWindowBannedWord.MatchString(banned) == false {
			t.Errorf("the banned list must catch %q", banned)
		}
		if strings.Contains(strings.ToLower(text), banned) {
			t.Errorf("the row says %q: %s", banned, text)
		}
	}
	for _, line := range []string{"not reproduced by Prufyx", "not production fidelity", "upstream"} {
		if !strings.Contains(text, line) {
			t.Errorf("the row must say %q: %s", line, text)
		}
	}
	// Inconsistent counts never render.
	for _, bad := range []KubernetesWindowCounts{
		{Rows: 1, FollowWindowLines: 8, Lines: 4, Supported: 1},
		{Rows: 1, FollowWindowLines: 2, Lines: 3, Supported: 3},
		{Rows: 1, FollowWindowLines: 0, Lines: 0},
	} {
		if _, err := RenderKubernetesWindowRow(bad); err == nil {
			t.Errorf("inconsistent counts rendered: %+v", bad)
		}
	}
}

func TestKubernetesWindowBannedWordsCatchTheForbiddenForms(t *testing.T) {
	for _, text := range []string{"deep coverage", "a full window", "configuration-aware", "it is safe", "tested on 1.30", "verified", "passes"} {
		if !kubernetesWindowBannedWord.MatchString(text) {
			t.Errorf("%q must be caught", text)
		}
	}
	if kubernetesWindowBannedWord.MatchString("upstream CI ran on these versions") {
		t.Error("the allowed wording must not be caught")
	}
}

func TestBaselineKubernetesWindowFloor(t *testing.T) {
	base := `{"decidedPairs":1,"crdPublishedProjects":1,"projectPairs":{},"withdrawals":[]`
	plain, err := ParseBaseline([]byte(base + `}`))
	if err != nil || plain.KubernetesWindow != nil {
		t.Fatalf("a baseline without the member holds no window floor: %v", err)
	}
	if err := CheckKubernetesWindowBaseline(plain, KubernetesWindowCounts{}); err != nil {
		t.Fatalf("no floor, no failure: %v", err)
	}
	floor, err := ParseBaseline([]byte(base + `,"kubernetesWindow":{"lines":3}}`))
	if err != nil || floor.KubernetesWindow == nil || floor.KubernetesWindow.Lines != 3 {
		t.Fatalf("the optional member must parse: %v", err)
	}
	if err := CheckKubernetesWindowBaseline(floor, KubernetesWindowCounts{Lines: 2}); err == nil {
		t.Fatal("a count below the window floor must fail")
	}
	if err := CheckKubernetesWindowBaseline(floor, KubernetesWindowCounts{Lines: 3}); err != nil {
		t.Fatalf("a count at the floor passes: %v", err)
	}
	// The window floor is its own: it adds nothing to the pair floors.
	if err := CheckBaseline(floor, 1, 1, map[string]int{}); err != nil {
		t.Fatalf("the other floors do not read the window floor: %v", err)
	}
	for _, text := range []string{`,"kubernetesWindow":{"lines":0}}`, `,"kubernetesWindow":{"lines":-1}}`, `,"kubernetesWindow":{"lines":1,"x":1}}`} {
		if _, err := ParseBaseline([]byte(base + text)); err == nil {
			t.Errorf("must refuse %s", text)
		}
	}
	// Ratchet: lowered or removed fails; raised passes.
	if err := CheckBaselineMove(floor, plain); err == nil {
		t.Error("removing the window floor must fail")
	}
	lower, _ := ParseBaseline([]byte(base + `,"kubernetesWindow":{"lines":2}}`))
	if err := CheckBaselineMove(floor, lower); err == nil {
		t.Error("lowering the window floor must fail")
	}
	higher, _ := ParseBaseline([]byte(base + `,"kubernetesWindow":{"lines":4}}`))
	if err := CheckBaselineMove(floor, higher); err != nil {
		t.Errorf("raising the window floor passes: %v", err)
	}
	if err := CheckBaselineMove(plain, floor); err != nil {
		t.Errorf("the first window floor is a raise: %v", err)
	}
}

// K-1b writes no window floor: the committed baseline has no such member.
func TestCommittedBaselineHasNoWindowFloorYet(t *testing.T) {
	raw, err := os.ReadFile("testdata/readme-baseline.json")
	if err != nil {
		t.Fatal(err)
	}
	b, err := ParseBaseline(raw)
	if err != nil || b.KubernetesWindow != nil {
		t.Fatalf("the committed baseline must carry no window floor: %v", err)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		t.Fatal(err)
	}
	if _, ok := members["kubernetesWindow"]; ok {
		t.Fatal("kubernetesWindow in the committed baseline")
	}
}
