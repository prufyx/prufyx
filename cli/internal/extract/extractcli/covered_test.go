// SPDX-License-Identifier: AGPL-3.0-only

package extractcli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

const coveredExtractor = "k8s.feature-gate-removal"

func runWithPacks(existing []string, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Main(args, existing, func() time.Time { return time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC) }, &out, &errb)
	return code, out.String(), errb.String()
}

// baseRules runs the extractor with no published packs and returns its rule
// objects by id and the sorted ids.
func baseRules(t *testing.T) (map[string]map[string]any, []string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "base")
	if code, out, errs := run("run", "--extractor", coveredExtractor, "--fixture", fixture, "--out", dir, "--derived-at", "2026-10-02T00:00:00Z"); code != 0 {
		t.Fatalf("base run: %d %s %s", code, out, errs)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "candidates.json"))
	if err != nil {
		t.Fatal(err)
	}
	var entries []struct {
		Rule map[string]any `json:"rule"`
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		t.Fatal(err)
	}
	rules := map[string]map[string]any{}
	var ids []string
	for _, e := range entries {
		id, _ := e.Rule["id"].(string)
		rules[id] = e.Rule
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if len(ids) != 15 {
		t.Fatalf("base run has %d rules, want 15", len(ids))
	}
	return rules, ids
}

// twinOf copies a rule with another evidence shape; differentKey also changes
// the operator, so the engine's constraint key differs.
func twinOf(rule map[string]any, state, basis, extractor string, differentKey bool) map[string]any {
	out := map[string]any{}
	for k, v := range rule {
		out[k] = v
	}
	ev := map[string]any{"state": state}
	if basis != "" {
		ev["basis"] = basis
	}
	if extractor != "" {
		ev["extractor"] = map[string]any{"id": extractor}
	}
	out["evidence"] = ev
	if differentKey {
		out["operator"] = "forbid_other_operator"
	}
	return out
}

func writePack(t *testing.T, name string, rules ...map[string]any) string {
	t.Helper()
	var entries []map[string]any
	for _, r := range rules {
		entries = append(entries, map[string]any{"rule": r})
	}
	raw, err := json.Marshal(map[string]any{"entries": entries})
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func runDerive(pack []string, dir string) (int, string, string) {
	return runWithPacks(pack, "run", "--extractor", coveredExtractor, "--fixture", fixture, "--out", dir, "--derived-at", "2026-10-02T00:00:00Z")
}

func verifyDir(pack []string, dir string) (int, string, string) {
	return runWithPacks(pack, "verify", "--extractor", coveredExtractor, "--fixture", fixture, "--out", dir)
}

func readJSON(t *testing.T, path string, v any) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestCoveredSkipsReviewedAndWithdrawnTwins(t *testing.T) {
	rules, ids := baseRules(t)
	reviewedID, withdrawnID, reviewedNoBasisID := ids[0], ids[1], ids[2]
	packs := []string{
		writePack(t, "a.json",
			twinOf(rules[reviewedID], "active", "reviewed", "", false),
			twinOf(rules[withdrawnID], "withdrawn", "mechanical", "other.ext", false),
			// An empty basis is a reviewed rule.
			twinOf(rules[reviewedNoBasisID], "active", "", "", false)),
	}
	dir := filepath.Join(t.TempDir(), "out")
	code, out, errs := runDerive(packs, dir)
	if code != 0 {
		t.Fatalf("run: %d %s %s", code, out, errs)
	}
	for _, want := range []string{
		"3 pairs (3 derived, 0 withheld), 12 rules, 36 vectors",
		"skipped " + reviewedID, "ALREADY_COVERED_BY_REVIEWED",
		"skipped " + withdrawnID, "ALREADY_WITHDRAWN",
		"skipped " + reviewedNoBasisID,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("run report lacks %q:\n%s", want, out)
		}
	}
	// The skipped rules are not in the candidates, the vectors or any pair.
	var cands []struct {
		Rule struct {
			ID string `json:"id"`
		} `json:"rule"`
	}
	readJSON(t, filepath.Join(dir, "candidates.json"), &cands)
	if len(cands) != 12 {
		t.Fatalf("candidates: %d, want 12", len(cands))
	}
	vecRaw, _ := os.ReadFile(filepath.Join(dir, "vectors.json"))
	var man struct {
		Pairs []struct {
			Rules []string `json:"rules"`
		} `json:"pairs"`
		Outputs map[string]string `json:"outputs"`
		Totals  struct{ Rules, Vectors int }
	}
	manRaw := readJSON(t, filepath.Join(dir, "manifest.json"), &man)
	for _, id := range []string{reviewedID, withdrawnID, reviewedNoBasisID} {
		for _, c := range cands {
			if c.Rule.ID == id {
				t.Errorf("skipped rule %s is in candidates.json", id)
			}
		}
		if bytes.Contains(vecRaw, []byte(`"`+id+`"`)) || bytes.Contains(vecRaw, []byte(id+"/")) {
			t.Errorf("skipped rule %s has vectors", id)
		}
		for _, p := range man.Pairs {
			for _, r := range p.Rules {
				if r == id {
					t.Errorf("skipped rule %s is listed by a pair", id)
				}
			}
		}
	}
	if man.Totals.Rules != 12 || man.Totals.Vectors != 36 {
		t.Errorf("totals %+v", man.Totals)
	}
	// covered.json: typed notes, digested in the manifest outputs.
	var notes struct {
		Schema string        `json:"schema"`
		Notes  []CoveredNote `json:"notes"`
	}
	covRaw := readJSON(t, filepath.Join(dir, FileCovered), &notes)
	if notes.Schema != CoveredSchema || len(notes.Notes) != 3 {
		t.Fatalf("covered.json: %+v", notes)
	}
	codes := map[string]string{}
	for _, n := range notes.Notes {
		codes[n.RuleID] = n.Code
		if n.From == "" || n.To == "" || n.Message == "" {
			t.Errorf("incomplete note %+v", n)
		}
	}
	if codes[reviewedID] != CoveredByReviewed || codes[withdrawnID] != AlreadyWithdrawn || codes[reviewedNoBasisID] != CoveredByReviewed {
		t.Errorf("codes %v", codes)
	}
	sum := sha256.Sum256(covRaw)
	if want := "sha256:" + hex.EncodeToString(sum[:]); man.Outputs[FileCovered] != want {
		t.Errorf("manifest covered.json digest %q, want %q", man.Outputs[FileCovered], want)
	}
	if len(manRaw) == 0 {
		t.Fatal("empty manifest")
	}
	// verify re-derives with the same guard.
	if code, out, errs := verifyDir(packs, dir); code != 0 || !strings.Contains(out, "byte-identical") {
		t.Fatalf("verify: %d %s %s", code, out, errs)
	}
	// Negative: without the published packs the guard has nothing to skip, so
	// the run dir no longer re-derives.
	if code, out, _ := verifyDir(nil, dir); code != 1 || !strings.Contains(out, "covered.json: not produced by the re-derivation") {
		t.Fatalf("verify without packs: %d %s", code, out)
	}
	// Negative: a tampered note is caught.
	p := filepath.Join(dir, FileCovered)
	if err := os.WriteFile(p, bytes.Replace(covRaw, []byte(AlreadyWithdrawn), []byte(CoveredByReviewed), 1), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := verifyDir(packs, dir); code != 1 || !strings.Contains(out, "DIFFERS covered.json") {
		t.Fatalf("tampered covered.json: %d %s", code, out)
	}
	// Negative: tampered candidates of a covered run are caught.
	if err := os.WriteFile(p, covRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "candidates.json"), []byte("[]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := verifyDir(packs, dir); code != 1 || !strings.Contains(out, "DIFFERS candidates.json") {
		t.Fatalf("tampered candidates: %d %s", code, out)
	}
}

func TestCoveredEveryCandidateSkipped(t *testing.T) {
	rules, ids := baseRules(t)
	var twins []map[string]any
	for i, id := range ids {
		if i%2 == 0 {
			twins = append(twins, twinOf(rules[id], "active", "reviewed", "", false))
		} else {
			twins = append(twins, twinOf(rules[id], "withdrawn", "mechanical", "other.ext", false))
		}
	}
	packs := []string{writePack(t, "all.json", twins...)}
	dir := filepath.Join(t.TempDir(), "out")
	code, out, errs := runDerive(packs, dir)
	if code != 0 || !strings.Contains(out, "3 pairs (3 derived, 0 withheld), 0 rules, 0 vectors") {
		t.Fatalf("run: %d %s %s", code, out, errs)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "candidates.json")); strings.TrimSpace(string(got)) != "[]" {
		t.Fatalf("candidates.json: %s", got)
	}
	var notes struct {
		Notes []CoveredNote `json:"notes"`
	}
	readJSON(t, filepath.Join(dir, FileCovered), &notes)
	if len(notes.Notes) != 15 {
		t.Fatalf("notes: %d", len(notes.Notes))
	}
	if code, out, errs := verifyDir(packs, dir); code != 0 || !strings.Contains(out, "byte-identical") {
		t.Fatalf("verify: %d %s %s", code, out, errs)
	}
}

func TestCoveredHardStops(t *testing.T) {
	rules, ids := baseRules(t)
	id := ids[0]
	for _, tc := range []struct {
		name  string
		packs func(t *testing.T) []string
	}{
		{"reviewed twin, different key", func(t *testing.T) []string {
			return []string{writePack(t, "p.json", twinOf(rules[id], "active", "reviewed", "", true))}
		}},
		{"withdrawn twin, different key", func(t *testing.T) []string {
			return []string{writePack(t, "p.json", twinOf(rules[id], "withdrawn", "mechanical", "other.ext", true))}
		}},
		{"withdrawn reviewed twin, different key", func(t *testing.T) []string {
			return []string{writePack(t, "p.json", twinOf(rules[id], "withdrawn", "reviewed", "", true))}
		}},
		{"active mechanical twin of another extractor, same key", func(t *testing.T) []string {
			return []string{writePack(t, "p.json", twinOf(rules[id], "active", "mechanical", "other.ext", false))}
		}},
		{"reviewed twin without a state", func(t *testing.T) []string {
			return []string{writePack(t, "p.json", twinOf(rules[id], "", "reviewed", "", false))}
		}},
		{"reviewed twin held twice", func(t *testing.T) []string {
			return []string{
				writePack(t, "p.json", twinOf(rules[id], "active", "reviewed", "", false)),
				writePack(t, "q.json", twinOf(rules[id], "active", "reviewed", "", false)),
			}
		}},
		{"reviewed twin also held as active mechanical", func(t *testing.T) []string {
			return []string{
				writePack(t, "p.json", twinOf(rules[id], "active", "reviewed", "", false)),
				writePack(t, "q.json", twinOf(rules[id], "active", "mechanical", "other.ext", false)),
			}
		}},
		{"one covered twin and one different key", func(t *testing.T) []string {
			return []string{writePack(t, "p.json",
				twinOf(rules[ids[0]], "active", "reviewed", "", false),
				twinOf(rules[ids[1]], "withdrawn", "mechanical", "other.ext", true))}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "out")
			code, out, errs := runDerive(tc.packs(t), dir)
			if code != 2 || !strings.Contains(errs, "rule-id-collision") {
				t.Fatalf("run: %d %s %s", code, out, errs)
			}
			if items, err := os.ReadDir(dir); err == nil && len(items) > 0 {
				t.Fatalf("a refused run wrote %d files", len(items))
			}
		})
	}
}

// An active mechanical twin of this extractor keeps today's path: it is
// renewable, not skipped, and no covered.json is written.
func TestCoveredLeavesRenewableMechanicalTwinAlone(t *testing.T) {
	rules, ids := baseRules(t)
	packs := []string{writePack(t, "p.json", twinOf(rules[ids[0]], "active", "mechanical", coveredExtractor, false))}
	dir := filepath.Join(t.TempDir(), "out")
	code, out, errs := runDerive(packs, dir)
	if code != 0 || !strings.Contains(out, "15 rules, 45 vectors") || strings.Contains(out, "skipped") {
		t.Fatalf("run: %d %s %s", code, out, errs)
	}
	if _, err := os.Stat(filepath.Join(dir, FileCovered)); err == nil {
		t.Fatal("covered.json written without a skip")
	}
	if code, out, errs := verifyDir(packs, dir); code != 0 {
		t.Fatalf("verify: %d %s %s", code, out, errs)
	}
}

// A run with no twin in the packs is byte-identical to a run without packs.
func TestCoveredUnrelatedPackChangesNothing(t *testing.T) {
	rules, ids := baseRules(t)
	r := twinOf(rules[ids[0]], "active", "reviewed", "", false)
	r["id"] = "unrelated.rule.id"
	packs := []string{writePack(t, "p.json", r)}
	a := filepath.Join(t.TempDir(), "a")
	b := filepath.Join(t.TempDir(), "b")
	if code, out, errs := runDerive(packs, a); code != 0 {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	if code, out, errs := runDerive(nil, b); code != 0 {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	for _, name := range []string{"candidates.json", "vectors.json", "manifest.json"} {
		x, _ := os.ReadFile(filepath.Join(a, name))
		y, _ := os.ReadFile(filepath.Join(b, name))
		if !bytes.Equal(x, y) {
			t.Errorf("%s differs", name)
		}
	}
}
