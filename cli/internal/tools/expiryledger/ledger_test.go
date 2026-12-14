// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)

// The approval-keys fixtures are written at test time: a committed file with
// that name would be trust material for the knowledge gate.
var keyFixtures = map[string]string{
	"ok": `{"schema": "synthetic", "keys": [
  {"keyId": "sha256:aaaa", "notAfter": "2027-01-23T18:48:29Z"},
  {"keyId": "sha256:bbbb", "notAfter": "2027-10-16T00:00:00Z"},
  {"keyId": "sha256:cccc"}
]}
`,
	"bad": `{"keys": [{"keyId": "k1", "notAfter": "tomorrow"}, 7`,
}

// fixtureRoot copies testdata/<name> into a temporary directory, adds the
// approval-keys file and returns the new root.
func fixtureRoot(t *testing.T, name string) string {
	t.Helper()
	root := t.TempDir()
	if err := copyTree(filepath.Join("testdata", name), root); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "cli", "knowledge", "trust")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "web-approval-keys.json"), []byte(keyFixtures[name]), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func find(t *testing.T, led Ledger, kind, id string) Item {
	t.Helper()
	for _, it := range led.Items {
		if it.Kind == kind && it.ID == id {
			return it
		}
	}
	t.Fatalf("no item %s %s in %+v", kind, id, led.Items)
	return Item{}
}

func days(it Item) int {
	if it.DaysLeft == nil {
		return -999
	}
	return *it.DaysLeft
}

func TestRowsFromSyntheticCheckout(t *testing.T) {
	led := Build(Options{Root: fixtureRoot(t, "ok"), Now: testNow, HorizonDays: 21})

	w2 := find(t, led, KindRuleEvidence, "2027-W02")
	if w2.Count != 2 || w2.EarliestID != "alpha.rule-a" || w2.Ends != "2027-01-13" {
		t.Fatalf("week 2 group: %+v", w2)
	}
	if !strings.HasSuffix(w2.Source, "#entries[].rule.evidence.validUntil") || !strings.Contains(w2.Source, "cncfcheck/data/rules.json") {
		t.Fatalf("source: %q", w2.Source)
	}
	w1 := find(t, led, KindRuleEvidence, "2027-W01")
	if w1.Count != 1 || w1.EarliestID != "alpha.rule-c" {
		t.Fatalf("week 1 group: %+v", w1)
	}
	// The project rules file has its own row for its week.
	var projectRow bool
	for _, it := range led.Items {
		if it.Kind == KindRuleEvidence && strings.Contains(it.Source, "projectcheck") && it.EarliestID == "beta.rule-a" {
			projectRow = true
		}
	}
	if !projectRow {
		t.Fatal("no row for the project rules file")
	}
	// A rule far past the horizon stays ok; a rule with no end is named.
	far := find(t, led, KindRuleEvidence, "2028-W22")
	if far.State != StateOK {
		t.Fatalf("far rule: %+v", far)
	}
	if none := find(t, led, KindRuleEvidence, "alpha.rule-none"); none.State != StateNoEndDate || none.Ends != "" {
		t.Fatalf("no end: %+v", none)
	}

	soon := find(t, led, KindLineAttestation, "2026-W51")
	if soon.State != StateDueSoon || days(soon) != 7 || soon.EarliestID != "pkg:github/example/widgets 1.2 crd.custom_resource_versions" {
		t.Fatalf("attestation due soon: %+v", soon)
	}
	stale := find(t, led, KindLineAttestation, "2026-W50")
	if stale.State != StateExpired || days(stale) != -3 {
		t.Fatalf("stale attestation: %+v", stale)
	}
	if got := find(t, led, KindServedAPI, "2027-W03"); got.State != StateOK {
		t.Fatalf("served api: %+v", got)
	}
	if got := find(t, led, KindPathPolicy, "2027-W09"); got.State != StateOK {
		t.Fatalf("path policy: %+v", got)
	}

	keyA := find(t, led, KindApprovalKey, "sha256:aaaa")
	if keyA.Ends != "2027-01-23" || days(keyA) != 41 || keyA.State != StateOK ||
		keyA.Source != "cli/knowledge/trust/web-approval-keys.json#keys[].notAfter" {
		t.Fatalf("key: %+v", keyA)
	}
	if got := find(t, led, KindApprovalKey, "sha256:cccc"); got.State != StateNoEndDate {
		t.Fatalf("key without end: %+v", got)
	}
	root := find(t, led, KindTUFRoot, "root")
	if root.Ends != "2027-10-30" || root.State != StateOK {
		t.Fatalf("root: %+v", root)
	}
	for _, role := range []string{"timestamp", "snapshot", "targets"} {
		if got := find(t, led, KindTUFRole, role); got.State != StateNotReadable || got.Ends != "" {
			t.Fatalf("%s: %+v", role, got)
		}
	}
	if got := find(t, led, KindPolicyBundle, "policy-bundle"); got.State != StateNotYetBuilt {
		t.Fatalf("policy bundle: %+v", got)
	}
}

func TestBeyondHorizonIsNotDue(t *testing.T) {
	led := Build(Options{Root: fixtureRoot(t, "ok"), Now: testNow, HorizonDays: 21})
	for _, it := range led.Items {
		if it.DaysLeft != nil && *it.DaysLeft > 21 && it.State != StateOK {
			t.Fatalf("past horizon but %s: %+v", it.State, it)
		}
		if it.State == StateDueSoon && days(it) > 21 {
			t.Fatalf("due-soon beyond horizon: %+v", it)
		}
	}
}

func TestBoundaryDays(t *testing.T) {
	cases := []struct {
		name      string
		now, end  string
		horizon   int
		wantDays  int
		wantState string
	}{
		{"exactly at horizon", "2026-12-13T10:00:00Z", "2027-01-03T09:00:00Z", 21, 21, StateDueSoon},
		{"one day before horizon", "2026-12-13T10:00:00Z", "2027-01-02T09:00:00Z", 21, 20, StateDueSoon},
		{"one day after horizon", "2026-12-13T10:00:00Z", "2027-01-04T09:00:00Z", 21, 22, StateOK},
		{"end later today", "2026-12-13T10:00:00Z", "2026-12-13T23:00:00Z", 21, 0, StateDueSoon},
		{"end earlier today", "2026-12-13T10:00:00Z", "2026-12-13T09:59:59Z", 21, 0, StateExpired},
		{"end equals now", "2026-12-13T10:00:00Z", "2026-12-13T10:00:00Z", 21, 0, StateExpired},
		{"yesterday", "2026-12-13T10:00:00Z", "2026-12-12T23:59:59Z", 21, -1, StateExpired},
		{"leap day before", "2028-02-20T00:00:00Z", "2028-02-29T00:00:00Z", 21, 9, StateDueSoon},
		{"across leap day", "2028-02-28T08:00:00Z", "2028-03-01T08:00:00Z", 1, 2, StateOK},
		{"leap day at horizon", "2028-02-28T08:00:00Z", "2028-02-29T08:00:00Z", 1, 1, StateDueSoon},
		{"year change", "2026-12-31T23:00:00Z", "2027-01-01T01:00:00Z", 21, 1, StateDueSoon},
		{"year change expired", "2027-01-01T00:30:00Z", "2026-12-31T23:00:00Z", 21, -1, StateExpired},
		{"zero horizon today", "2026-12-13T10:00:00Z", "2026-12-13T12:00:00Z", 0, 0, StateDueSoon},
		{"zero horizon tomorrow", "2026-12-13T10:00:00Z", "2026-12-14T12:00:00Z", 0, 1, StateOK},
		{"offset end", "2026-12-13T10:00:00Z", "2027-01-03T23:30:00-02:00", 21, 22, StateOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now, err := time.Parse(time.RFC3339, tc.now)
			if err != nil {
				t.Fatal(err)
			}
			led := Build(Options{Root: t.TempDir(), Now: now, HorizonDays: tc.horizon,
				Tokens: []Token{{Name: "t", End: tc.end}}})
			got := find(t, led, KindToken, "t")
			if days(got) != tc.wantDays || got.State != tc.wantState {
				t.Fatalf("got days %d state %s, want %d %s (%+v)", days(got), got.State, tc.wantDays, tc.wantState, got)
			}
		})
	}
}

func TestMalformedRecordsAreUnreadableNotOmitted(t *testing.T) {
	led := Build(Options{Root: fixtureRoot(t, "bad"), Now: testNow, HorizonDays: 21,
		Tokens: []Token{{Name: "broken", End: "soon"}}})
	if got := find(t, led, KindRuleEvidence, "bad.time"); got.State != StateUnreadable {
		t.Fatalf("bad.time: %+v", got)
	}
	if got := find(t, led, KindRuleEvidence, "bad.type"); got.State != StateUnreadable {
		t.Fatalf("bad.type: %+v", got)
	}
	if got := find(t, led, KindRuleEvidence, "cli/internal/cncfcheck/data/rules.json#entries[3]"); got.State != StateUnreadable {
		t.Fatalf("non-object entry: %+v", got)
	}
	if got := find(t, led, KindRuleEvidence, "cli/internal/cncfcheck/data/rules.json#entries[4]"); got.State != StateUnreadable {
		t.Fatalf("entry without id: %+v", got)
	}
	// The valid record next to the bad ones is still listed.
	if got := find(t, led, KindRuleEvidence, "2027-W02"); got.EarliestID != "ok.rule" {
		t.Fatalf("valid record lost: %+v", got)
	}
	if got := find(t, led, KindLineAttestation, "pkg:github/example/widgets 1.2 f"); got.State != StateUnreadable {
		t.Fatalf("attestation bad end: %+v", got)
	}
	if got := find(t, led, KindLineAttestation, "cli/internal/cncfcheck/data/rules.json#lineAttestations[1]"); got.State != StateUnreadable {
		t.Fatalf("attestation bad type: %+v", got)
	}
	if got := find(t, led, KindApprovalKey, "cli/knowledge/trust/web-approval-keys.json"); got.State != StateUnreadable {
		t.Fatalf("truncated key file: %+v", got)
	}
	if got := find(t, led, KindTUFRoot, "root"); got.State != StateUnreadable {
		t.Fatalf("root: %+v", got)
	}
	if got := find(t, led, KindRuleEvidence, "cli/internal/projectcheck/data/rules.json"); got.State != StateUnreadable {
		t.Fatalf("missing file: %+v", got)
	}
	if got := find(t, led, KindToken, "broken"); got.State != StateUnreadable {
		t.Fatalf("token: %+v", got)
	}
}

func TestSummaryCountsEveryItem(t *testing.T) {
	led := Build(Options{Root: fixtureRoot(t, "bad"), Now: testNow, HorizonDays: 21})
	byKind, byState, recs := 0, 0, 0
	for _, n := range led.Summary.ByKind {
		byKind += n
	}
	for _, n := range led.Summary.ByState {
		byState += n
	}
	for _, it := range led.Items {
		if it.Count > 0 {
			recs += it.Count
		} else {
			recs++
		}
	}
	if byKind != recs || byState != recs || led.Summary.Records != recs || led.Summary.Rows != len(led.Items) {
		t.Fatalf("summary %+v for %d rows, %d records", led.Summary, len(led.Items), recs)
	}
}

func runOnce(t *testing.T, args ...string) (string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr, func() time.Time { return testNow })
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	return stdout.String(), stderr.String()
}

func TestStableBytesAndOrder(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.json"), filepath.Join(dir, "b.json")
	args := []string{"--root", fixtureRoot(t, "ok"), "--now", "2026-12-13T10:00:00Z", "--token", "z=2027-01-02T00:00:00Z", "--token", "y=2027-01-02T00:00:00Z"}
	outA, _ := runOnce(t, append(args, "--out", a)...)
	outB, _ := runOnce(t, append(args, "--out", b)...)
	if outA != outB {
		t.Fatal("stdout differs between runs")
	}
	rawA, _ := os.ReadFile(a)
	rawB, _ := os.ReadFile(b)
	if !bytes.Equal(rawA, rawB) {
		t.Fatal("JSON differs between runs")
	}
	var led Ledger
	if err := json.Unmarshal(rawA, &led); err != nil {
		t.Fatal(err)
	}
	if led.Schema != Schema || led.RunAt != "2026-12-13T10:00:00Z" || led.HorizonDays != 21 {
		t.Fatalf("header: %+v", led)
	}
	prev := ""
	seenNoEnd := false
	for _, it := range led.Items {
		if it.Ends == "" {
			seenNoEnd = true
			continue
		}
		if seenNoEnd {
			t.Fatalf("dated item after an undated one: %+v", it)
		}
		if it.Ends < prev {
			t.Fatalf("not sorted by end date: %s after %s", it.Ends, prev)
		}
		prev = it.Ends
	}
	// Ties are ordered by kind then id: token y before token z.
	var order []string
	for _, it := range led.Items {
		if it.Kind == KindToken {
			order = append(order, it.ID)
		}
	}
	if strings.Join(order, ",") != "y,z" {
		t.Fatalf("tie order %v", order)
	}
	if !strings.Contains(outA, "KIND") || !strings.Contains(outA, "run 2026-12-13T10:00:00Z horizon 21d rows") {
		t.Fatalf("table:\n%s", outA)
	}
}

func TestDefaultClockReadsOnce(t *testing.T) {
	reads := 0
	var stdout, stderr bytes.Buffer
	out := filepath.Join(t.TempDir(), "l.json")
	code := run([]string{"--root", fixtureRoot(t, "ok"), "--out", out}, &stdout, &stderr, func() time.Time { reads++; return testNow })
	if code != 0 || reads != 1 {
		t.Fatalf("code %d reads %d: %s", code, reads, stderr.String())
	}
}

func TestBadFlagsFailClosed(t *testing.T) {
	out := filepath.Join(t.TempDir(), "l.json")
	for _, args := range [][]string{
		{},
		{"--root", fixtureRoot(t, "ok")},
		{"--out", out},
		{"--root", fixtureRoot(t, "ok"), "--out", out, "--now", "yesterday"},
		{"--root", fixtureRoot(t, "ok"), "--out", out, "--horizon-days", "-1"},
		{"--root", fixtureRoot(t, "ok"), "--out", out, "--token", "novalue"},
		{"--root", fixtureRoot(t, "ok"), "--out", out, "--token", "=2027-01-01T00:00:00Z"},
		{"--root", fixtureRoot(t, "ok"), "--out", out, "--token", "t=garbage"},
		{"--root", fixtureRoot(t, "ok"), "--out", out, "extra"},
		{"--nope"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr, func() time.Time { return testNow }); code != 2 {
			t.Errorf("args %v: exit %d", args, code)
		}
		if _, err := os.Stat(out); err == nil {
			t.Errorf("args %v wrote output", args)
		}
	}
}

func TestReadOnlyTree(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file modes")
	}
	root := t.TempDir()
	if err := copyTree(fixtureRoot(t, "ok"), root); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, root)
	// Make every directory and file read-only.
	var paths []string
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err == nil {
			paths = append(paths, p)
		}
		return nil
	})
	for i := len(paths) - 1; i >= 0; i-- {
		info, _ := os.Stat(paths[i])
		mode := os.FileMode(0o444)
		if info.IsDir() {
			mode = 0o555
		}
		if err := os.Chmod(paths[i], mode); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, p := range paths {
			_ = os.Chmod(p, 0o755)
		}
	})
	out := filepath.Join(t.TempDir(), "l.json")
	runOnce(t, "--root", root, "--out", out)
	after := snapshot(t, root)
	if before != after {
		t.Fatal("the checkout changed")
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatal(err)
	}
	// Leftover temp files must not remain next to the output.
	entries, _ := os.ReadDir(filepath.Dir(out))
	if len(entries) != 1 {
		t.Fatalf("output directory: %v", entries)
	}
}

func TestUnwritableOutputFails(t *testing.T) {
	var stdout, stderr bytes.Buffer
	out := filepath.Join(t.TempDir(), "missing-dir", "l.json")
	if code := run([]string{"--root", fixtureRoot(t, "ok"), "--out", out}, &stdout, &stderr, func() time.Time { return testNow }); code != 1 {
		t.Fatalf("exit %d", code)
	}
}

func snapshot(t *testing.T, root string) string {
	t.Helper()
	var sb strings.Builder
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		sb.WriteString(p)
		sb.WriteString(info.ModTime().String())
		if !info.IsDir() {
			data, _ := os.ReadFile(p)
			sb.Write(data)
		}
		return nil
	})
	return sb.String()
}

func copyTree(src, dst string) error {
	return filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
}

// rulesRoot writes a synthetic rules file with one rule per end time and
// returns the checkout root.
func rulesRoot(t *testing.T, ends ...string) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "cli", "internal", "cncfcheck", "data")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	var entries []string
	for i, e := range ends {
		entries = append(entries, `{"rule":{"id":"r`+string(rune('a'+i))+`","evidence":{"validUntil":"`+e+`"}}}`)
	}
	doc := `{"entries":[` + strings.Join(entries, ",") + `]}`
	if err := os.WriteFile(filepath.Join(dir, "rules.json"), []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestGroupedISOYearEdge(t *testing.T) {
	root := rulesRoot(t,
		"2026-12-31T00:00:00Z", // Thursday, 2026-W53
		"2027-01-01T12:00:00Z", // Friday, still 2026-W53
		"2027-01-03T23:00:00Z", // Sunday, 2026-W53
		"2027-01-04T00:00:00Z", // Monday, 2027-W01
	)
	led := Build(Options{Root: root, Now: testNow, HorizonDays: 21})
	w53 := find(t, led, KindRuleEvidence, "2026-W53")
	if w53.Count != 3 || w53.EarliestID != "ra" || w53.Ends != "2026-12-31" {
		t.Fatalf("2026-W53: %+v", w53)
	}
	w1 := find(t, led, KindRuleEvidence, "2027-W01")
	if w1.Count != 1 || w1.EarliestID != "rd" {
		t.Fatalf("2027-W01: %+v", w1)
	}
}

func TestMixedStateGroup(t *testing.T) {
	root := rulesRoot(t,
		"2026-12-30T00:00:00Z", // 2026-W53, due-soon at horizon 18
		"2027-01-02T00:00:00Z", // 2026-W53, ok at horizon 18
		"2026-12-11T00:00:00Z", // 2026-W50, expired
		"2026-12-13T23:00:00Z", // 2026-W50, due-soon
	)
	led := Build(Options{Root: root, Now: testNow, HorizonDays: 18})
	if g := find(t, led, KindRuleEvidence, "2026-W53"); g.State != StateDueSoon || g.Count != 2 {
		t.Fatalf("W53: %+v", g)
	}
	if g := find(t, led, KindRuleEvidence, "2026-W50"); g.State != StateExpired || g.Count != 2 || g.EarliestID != "rc" {
		t.Fatalf("W50: %+v", g)
	}
	// Records keep their own state in the summary even inside a group.
	if got := led.Summary.ByState[StateOK]; got != 1 {
		t.Fatalf("ok records %d in %+v", got, led.Summary)
	}
	if got := led.Summary.ByState[StateDueSoon]; got != 2 {
		t.Fatalf("due-soon records %d in %+v", got, led.Summary)
	}
	if got := led.Summary.ByState[StateExpired]; got != 1 {
		t.Fatalf("expired records %d in %+v", got, led.Summary)
	}
	// Four rules plus the one unreadable row of the absent project rules file.
	if led.Summary.ByKind[KindRuleEvidence] != 5 {
		t.Fatalf("summary %+v", led.Summary)
	}
}

func TestAttestationWindowLongerThanMaxIsUnreadable(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "cli", "internal", "cncfcheck", "data")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	doc := `{"entries":[],"lineAttestations":[
	 {"component":"pkg:github/example/long","line":"1.0","factFamily":"f","evidence":{"reviewedAt":"2026-12-01T00:00:00Z","validUntil":"2027-06-01T00:00:00Z"}},
	 {"component":"pkg:github/example/backwards","line":"1.0","factFamily":"f","evidence":{"reviewedAt":"2026-12-01T00:00:00Z","validUntil":"2026-11-30T00:00:00Z"}}]}`
	if err := os.WriteFile(filepath.Join(dir, "rules.json"), []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	led := Build(Options{Root: root, Now: testNow, HorizonDays: 21})
	for _, id := range []string{"pkg:github/example/long 1.0 f", "pkg:github/example/backwards 1.0 f"} {
		if got := find(t, led, KindLineAttestation, id); got.State != StateUnreadable {
			t.Fatalf("%s: %+v", id, got)
		}
	}
}
