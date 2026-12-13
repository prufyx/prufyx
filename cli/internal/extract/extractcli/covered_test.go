// SPDX-License-Identifier: AGPL-3.0-only

package extractcli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/chartrun"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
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
		Project string         `json:"project"`
		Rule    map[string]any `json:"rule"`
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		t.Fatal(err)
	}
	rules := map[string]map[string]any{}
	var ids []string
	for _, e := range entries {
		id, _ := e.Rule["id"].(string)
		// The entry's project travels with the rule under a test-only key that
		// writePack turns back into the entry field.
		e.Rule["_project"] = e.Project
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
		cp := map[string]any{}
		for k, v := range r {
			cp[k] = v
		}
		project, _ := cp["_project"].(string)
		delete(cp, "_project")
		entries = append(entries, map[string]any{"project": project, "rule": cp})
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

// mutated deep-copies a rule and lets fn change the copy.
func mutated(t *testing.T, rule map[string]any, fn func(r map[string]any)) map[string]any {
	t.Helper()
	raw, err := json.Marshal(rule)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	fn(out)
	return out
}

// setRuleID returns the id of a rule whose set condition has at least two members.
func setRuleID(t *testing.T, rules map[string]map[string]any, ids []string) string {
	t.Helper()
	for _, id := range ids {
		sc, _ := rules[id]["setCondition"].(map[string]any)
		if m, _ := sc["members"].([]any); len(m) >= 2 {
			return id
		}
	}
	t.Fatal("no rule with a set of two or more members")
	return ""
}

// A published rule that holds the same id and constraint key but does not
// cover the candidate (another transition, fewer members, another condition
// value) is not a twin: the run is refused as an id collision.
func TestCoveredRequiresThePublishedRuleToCover(t *testing.T) {
	rules, ids := baseRules(t)
	id := setRuleID(t, rules, ids)
	for _, state := range []struct{ state, basis, extractor string }{
		{"active", "reviewed", ""},
		{"withdrawn", "mechanical", "other.ext"},
	} {
		for _, tc := range []struct {
			name string
			fn   func(r map[string]any)
		}{
			{"different transition", func(r map[string]any) { r["subject"].(map[string]any)["to"] = "9.99.0" }},
			{"candidate has wider members", func(r map[string]any) {
				sc := r["setCondition"].(map[string]any)
				sc["members"] = sc["members"].([]any)[:1]
			}},
			{"different condition value", func(r map[string]any) { r["setCondition"].(map[string]any)["value"] = "other" }},
		} {
			t.Run(state.state+" "+tc.name, func(t *testing.T) {
				twin := twinOf(mutated(t, rules[id], tc.fn), state.state, state.basis, state.extractor, false)
				dir := filepath.Join(t.TempDir(), "out")
				code, out, errs := runDerive([]string{writePack(t, "p.json", twin)}, dir)
				if code != 2 || !strings.Contains(errs, "rule-id-collision") {
					t.Fatalf("run: %d %s %s", code, out, errs)
				}
				if items, err := os.ReadDir(dir); err == nil && len(items) > 0 {
					t.Fatalf("a refused run wrote %d files", len(items))
				}
			})
		}
	}
}

// A withdrawn rule with a wider member set or a wider region than the
// candidate is not equivalent to it, so it does not silence the narrower
// candidate: the run is refused as an id collision and writes nothing.
func TestCoveredWithdrawnTwinMustBeEquivalent(t *testing.T) {
	rules, ids := baseRules(t)
	id := setRuleID(t, rules, ids)
	for _, tc := range []struct {
		name string
		fn   func(r map[string]any)
	}{
		{"wider members", func(r map[string]any) {
			sc := r["setCondition"].(map[string]any)
			sc["members"] = append(sc["members"].([]any), "ExtraPublishedGate")
		}},
		{"wider range", func(r map[string]any) {
			r["range"] = map[string]any{
				"from": map[string]any{"gte": "0.1.0", "lt": "99.0.0"},
				"to":   map[string]any{"gte": "0.1.0", "lt": "99.0.0"},
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			twin := twinOf(mutated(t, rules[id], tc.fn), "withdrawn", "mechanical", "other.ext", false)
			dir := filepath.Join(t.TempDir(), "out")
			code, out, errs := runDerive([]string{writePack(t, "p.json", twin)}, dir)
			if code != 2 || !strings.Contains(errs, "rule-id-collision") {
				t.Fatalf("run: %d %s %s", code, out, errs)
			}
			if items, err := os.ReadDir(dir); err == nil && len(items) > 0 {
				t.Fatalf("a refused run wrote %d files", len(items))
			}
		})
	}
}

// A published rule with more members than the candidate covers it.
func TestCoveredSkipsWhenPublishedMembersIncludeCandidate(t *testing.T) {
	rules, ids := baseRules(t)
	id := setRuleID(t, rules, ids)
	wide := twinOf(mutated(t, rules[id], func(r map[string]any) {
		sc := r["setCondition"].(map[string]any)
		sc["members"] = append(sc["members"].([]any), "ExtraPublishedGate")
	}), "active", "reviewed", "", false)
	dir := filepath.Join(t.TempDir(), "out")
	code, out, errs := runDerive([]string{writePack(t, "p.json", wide)}, dir)
	if code != 0 || !strings.Contains(out, "skipped "+id) {
		t.Fatalf("run: %d %s %s", code, out, errs)
	}
}

// A published rule that cannot be decoded still marks its id: a malformed
// duplicate of a valid twin id stays a hard stop.
func TestCoveredMalformedDuplicateStaysAHardStop(t *testing.T) {
	rules, ids := baseRules(t)
	id := ids[0]
	bad := map[string]any{"id": id, "evidence": "not an object"}
	packs := []string{
		writePack(t, "p.json", twinOf(rules[id], "active", "reviewed", "", false)),
		writePack(t, "q.json", bad),
	}
	dir := filepath.Join(t.TempDir(), "out")
	// The run framework's own pack parse refuses a rule of the wrong shape
	// before the guard sees it; either way it is exit 2 and nothing is written.
	code, out, errs := runDerive(packs, dir)
	if code != 2 {
		t.Fatalf("run: %d %s %s", code, out, errs)
	}
	if items, err := os.ReadDir(dir); err == nil && len(items) > 0 {
		t.Fatalf("a refused run wrote %d files", len(items))
	}
	// The guard itself leaves that id out of the twins.
	twins, err := twinsIn(packs)
	if err != nil {
		t.Fatal(err)
	}
	if _, held := twins[id]; held {
		t.Fatalf("a malformed duplicate left %s a twin", id)
	}
}

// A chart extractor gets no covered twin: the guard leaves its packs alone, so
// the id collision stays a hard stop. An attesting extractor gets the guard.
func TestCoveredChartExtractorKeepsItsCollisionAttestersGetTheGuard(t *testing.T) {
	rules, ids := baseRules(t)
	pack := writePack(t, "p.json", twinOf(rules[ids[0]], "active", "reviewed", "", false))
	var chart, attest int
	for id, spec := range Catalog() {
		ex := spec.New(1)
		_, isChart := chartrun.Unwrap(ex)
		_, isAttester := ex.(extract.LineAttester)
		if !isChart && !isAttester {
			continue
		}
		if isChart {
			chart++
		}
		if isAttester {
			attest++
		}
		twins, published, done, err := withoutCovered(ex, []string{pack}, []string{pack})
		done()
		if isChart {
			if err != nil || twins != nil || len(published) != 1 || published[0] != pack {
				t.Errorf("%s: twins %v published %v err %v", id, twins, published, err)
			}
			continue
		}
		// An extractor that only attests lines gets the guard like any other.
		if err != nil || len(twins) != 1 {
			t.Errorf("%s: twins %v err %v", id, twins, err)
		}
	}
	if chart == 0 || attest == 0 {
		t.Fatalf("catalog has %d chart and %d attesting extractors; both must be covered by this test", chart, attest)
	}
}

// A run directory that holds covered.json is still applied: the extra
// manifest output is ignored by apply.
func TestApplyAcceptsRunDirWithCoveredJSON(t *testing.T) {
	rules, ids := baseRules(t)
	packs := []string{writePack(t, "p.json", twinOf(rules[ids[0]], "active", "reviewed", "", false))}
	dir := filepath.Join(t.TempDir(), "out")
	if code, out, errs := runDerive(packs, dir); code != 0 {
		t.Fatalf("run: %d %s %s", code, out, errs)
	}
	if _, err := os.Stat(filepath.Join(dir, FileCovered)); err != nil {
		t.Fatalf("covered.json missing: %v", err)
	}
	packDir := t.TempDir()
	for _, f := range []string{"rules.json", "landscape-projects.json", "priority-portfolio.json"} {
		if err := os.WriteFile(filepath.Join(packDir, f), shippedFile(t, f), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pack := filepath.Join(packDir, "rules.json")
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(readFile(t, pack), &doc); err != nil {
		t.Fatal(err)
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(doc["entries"], &entries); err != nil {
		t.Fatal(err)
	}
	var kept []json.RawMessage
	for _, e := range entries {
		var v struct {
			Project string `json:"project"`
		}
		if err := json.Unmarshal(e, &v); err != nil {
			t.Fatal(err)
		}
		if v.Project != "kubernetes" {
			kept = append(kept, e)
		}
	}
	doc["entries"], _ = json.Marshal(kept)
	raw, _ := json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(pack, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errs := run("apply", "--out", dir, "--pack", pack)
	if code != 0 || !strings.Contains(out, "added 14 rule(s)") {
		t.Fatalf("apply: %d\n%s\n%s", code, out, errs)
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

const attesterExtractor = "crd.version-removal.argo-cd"

// attesterFixture is the owned argo-cd fixture of the running test; the tests
// of this file do not run in parallel.
var attesterFixture string

// attesterRules runs the attesting extractor without packs and returns its
// rule objects (with the entry's project under the test-only key) by id.
func attesterRules(t *testing.T) (map[string]map[string]any, []string) {
	t.Helper()
	attesterFixture, _ = ownedArgoFixture(t)
	dir := filepath.Join(t.TempDir(), "base")
	if code, out, errs := run("run", "--extractor", attesterExtractor, "--fixture", attesterFixture, "--out", dir, "--derived-at", "2026-10-04T00:00:00Z"); code != 0 {
		t.Fatalf("base run: %d %s %s", code, out, errs)
	}
	var entries []struct {
		Project string         `json:"project"`
		Rule    map[string]any `json:"rule"`
	}
	readJSON(t, filepath.Join(dir, "candidates.json"), &entries)
	rules := map[string]map[string]any{}
	var ids []string
	for _, e := range entries {
		id, _ := e.Rule["id"].(string)
		e.Rule["_project"] = e.Project
		rules[id] = e.Rule
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if len(ids) != 2 {
		t.Fatalf("attester base run has %d rules, want 2", len(ids))
	}
	return rules, ids
}

func runAttester(pack []string, dir string) (int, string, string) {
	return runWithPacks(pack, "run", "--extractor", attesterExtractor, "--fixture", attesterFixture, "--out", dir, "--derived-at", "2026-10-04T00:00:00Z")
}

// For an extractor that attests lines a twin that does not cover the candidate
// is still a hard stop at the CLI, as for any other extractor.
func TestCoveredAttesterHardStops(t *testing.T) {
	rules, ids := attesterRules(t)
	id := ids[0]
	for _, tc := range []struct {
		name string
		twin map[string]any
		want string
	}{
		{"non-equivalent withdrawn twin",
			twinOf(rules[id], "withdrawn", "mechanical", "other.ext", true), "does not cover"},
		{"withdrawn twin with another condition value",
			twinOf(mutated(t, rules[id], func(r map[string]any) { r["extraCondition"] = "other" }), "withdrawn", "mechanical", "other.ext", false), "does not cover"},
		{"reviewed twin with a different key",
			twinOf(rules[id], "active", "reviewed", "", true), "does not cover"},
		{"active mechanical twin of another extractor",
			twinOf(rules[id], "active", "mechanical", "other.ext", false), "rule-id-collision"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "out")
			code, out, errs := runAttester([]string{writePack(t, "p.json", tc.twin)}, dir)
			if code != 2 || !strings.Contains(errs, "rule-id-collision") || !strings.Contains(errs, tc.want) {
				t.Fatalf("run: %d %s %s", code, out, errs)
			}
			if items, err := os.ReadDir(dir); err == nil && len(items) > 0 {
				t.Fatalf("a refused run wrote %d files", len(items))
			}
		})
	}
}

func verifyAttester(pack []string, dir string) (int, string, string) {
	return runWithPacks(pack, "verify", "--extractor", attesterExtractor, "--fixture", attesterFixture, "--out", dir)
}

// attestedIDs reads the rule ids the run's attestations list.
func attestedIDs(t *testing.T, dir string) (lists [][]string, raw []byte) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "attestations.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		t.Fatal(err)
	}
	var atts []struct {
		RuleIDs []string `json:"ruleIds"`
	}
	if err := json.Unmarshal(raw, &atts); err != nil {
		t.Fatal(err)
	}
	for _, a := range atts {
		lists = append(lists, a.RuleIDs)
	}
	return lists, raw
}

// A line with one skipped and one live rule still attests BOTH ids (a line
// attests every rule the pack holds for its scope, the skipped twin included),
// while the skipped rule leaves candidates, vectors and pairs; verify
// re-derives the run identically.
func TestCoveredAttesterSkipsOneRuleAndAttestsBoth(t *testing.T) {
	rules, ids := attesterRules(t)
	for _, tc := range []struct {
		name, state, basis, ext, code string
	}{
		{"withdrawn", "withdrawn", "mechanical", "other.ext", AlreadyWithdrawn},
		{"reviewed", "active", "reviewed", "", CoveredByReviewed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			skipped, live := ids[0], ids[1]
			packs := []string{writePack(t, "p.json", twinOf(rules[skipped], tc.state, tc.basis, tc.ext, false))}
			dir := filepath.Join(t.TempDir(), "out")
			code, out, errs := runAttester(packs, dir)
			if code != 0 || !strings.Contains(out, "skipped "+skipped) || !strings.Contains(out, tc.code) {
				t.Fatalf("run: %d %s %s", code, out, errs)
			}
			lists, raw := attestedIDs(t, dir)
			assertAttestedBoth(t, lists, ids)
			for _, name := range []string{"candidates.json", "vectors.json"} {
				b, _ := os.ReadFile(filepath.Join(dir, name))
				if bytes.Contains(b, []byte(skipped)) {
					t.Errorf("%s holds the skipped rule", name)
				}
			}
			var man struct {
				Pairs []struct {
					Rules []string `json:"rules"`
				} `json:"pairs"`
			}
			readJSON(t, filepath.Join(dir, "manifest.json"), &man)
			listedLive := 0
			for _, p := range man.Pairs {
				for _, r := range p.Rules {
					if r == skipped {
						t.Errorf("a pair lists the skipped rule")
					}
					if r == live {
						listedLive++
					}
				}
			}
			if listedLive != 1 {
				t.Errorf("the live rule is listed by %d pairs", listedLive)
			}
			var notes struct {
				Notes []CoveredNote `json:"notes"`
			}
			readJSON(t, filepath.Join(dir, FileCovered), &notes)
			if len(notes.Notes) != 1 || notes.Notes[0].RuleID != skipped || notes.Notes[0].Code != tc.code {
				t.Fatalf("notes %+v", notes.Notes)
			}
			if code, out, errs := verifyAttester(packs, dir); code != 0 || !strings.Contains(out, "byte-identical") {
				t.Fatalf("verify: %d %s %s", code, out, errs)
			}
			// A tampered attestation and a tampered covered note are reported.
			att := filepath.Join(dir, "attestations.json")
			if err := os.WriteFile(att, bytes.Replace(raw, []byte(live), []byte(live+"x"), 1), 0o644); err != nil {
				t.Fatal(err)
			}
			if code, out, _ := verifyAttester(packs, dir); code != 1 || !strings.Contains(out, "DIFFERS attestations.json") {
				t.Fatalf("tampered attestation: %d %s", code, out)
			}
			if err := os.WriteFile(att, raw, 0o644); err != nil {
				t.Fatal(err)
			}
			cov := filepath.Join(dir, FileCovered)
			covRaw, _ := os.ReadFile(cov)
			other := CoveredByReviewed
			if tc.code == CoveredByReviewed {
				other = AlreadyWithdrawn
			}
			if err := os.WriteFile(cov, bytes.Replace(covRaw, []byte(tc.code), []byte(other), 1), 0o644); err != nil {
				t.Fatal(err)
			}
			if code, out, _ := verifyAttester(packs, dir); code != 1 || !strings.Contains(out, "DIFFERS covered.json") {
				t.Fatalf("tampered note: %d %s", code, out)
			}
		})
	}
}

// assertAttestedBoth requires the run's attestations to be exactly one list of
// every rule id of the scope and the lists that were empty in a run without
// published packs (the quiet lines).
func assertAttestedBoth(t *testing.T, lists [][]string, ids []string) {
	t.Helper()
	full := 0
	for _, l := range lists {
		switch {
		case len(l) == 0:
		case slices.Equal(l, ids):
			full++
		default:
			t.Errorf("an attestation lists %v, want %v", l, ids)
		}
	}
	if full != 1 || len(lists) != 2 {
		t.Errorf("attestations %v: want one list of %v and one quiet line", lists, ids)
	}
}

// Every rule of the line skipped: the run still succeeds, and the attestations
// and the pair attestation records are exactly those of a run without packs
// (the skipped rules stay listed), while no rule, vector or pair rule is left.
func TestCoveredAttesterAllRulesSkippedKeepsTheAttestations(t *testing.T) {
	rules, ids := attesterRules(t)
	base := filepath.Join(t.TempDir(), "base")
	if code, out, errs := runAttester(nil, base); code != 0 {
		t.Fatalf("base: %d %s %s", code, out, errs)
	}
	packs := []string{writePack(t, "p.json",
		twinOf(rules[ids[0]], "withdrawn", "mechanical", "other.ext", false),
		twinOf(rules[ids[1]], "active", "reviewed", "", false))}
	dir := filepath.Join(t.TempDir(), "out")
	code, out, errs := runAttester(packs, dir)
	if code != 0 || !strings.Contains(out, "0 rules, 0 vectors") {
		t.Fatalf("run: %d %s %s", code, out, errs)
	}
	lists, raw := attestedIDs(t, dir)
	assertAttestedBoth(t, lists, ids)
	baseRaw, _ := os.ReadFile(filepath.Join(base, "attestations.json"))
	if !bytes.Equal(raw, baseRaw) {
		t.Errorf("attestations.json differs from the run without packs")
	}
	type pairView struct {
		Rules       []string        `json:"rules"`
		Attestation json.RawMessage `json:"attestation"`
	}
	var man, baseMan struct {
		Totals struct {
			Rules        int `json:"rules"`
			Attestations int `json:"attestations"`
		} `json:"totals"`
		Pairs []pairView `json:"pairs"`
	}
	readJSON(t, filepath.Join(dir, "manifest.json"), &man)
	readJSON(t, filepath.Join(base, "manifest.json"), &baseMan)
	if man.Totals.Rules != 0 || man.Totals.Attestations != baseMan.Totals.Attestations || man.Totals.Attestations != len(lists) {
		t.Errorf("totals %+v, base %+v", man.Totals, baseMan.Totals)
	}
	if len(man.Pairs) != len(baseMan.Pairs) || len(man.Pairs) == 0 {
		t.Fatalf("%d pairs, base %d", len(man.Pairs), len(baseMan.Pairs))
	}
	for i, p := range man.Pairs {
		if len(p.Rules) != 0 || !bytes.Equal(p.Attestation, baseMan.Pairs[i].Attestation) {
			t.Errorf("pair %d: rules %v attestation %s, base %s", i, p.Rules, p.Attestation, baseMan.Pairs[i].Attestation)
		}
	}
	if code, out, errs := verifyAttester(packs, dir); code != 0 || !strings.Contains(out, "byte-identical") {
		t.Fatalf("verify: %d %s %s", code, out, errs)
	}
}

// The invariant: the attestation of a skipped rule's scope must still list it.
func TestCoveredRequiresTheAttestationToKeepASkippedRule(t *testing.T) {
	covered := map[string]publishedTwin{"r.skipped": {code: AlreadyWithdrawn}}
	pair := extract.PairRecord{Status: extract.PairDerived, Rules: []string{"r.skipped", "r.live"},
		Attestation: &extract.PairAttestation{Status: extract.PairAttested, Line: "1.0", Families: []string{"f"}}}
	mk := func(p extract.PairRecord, ids ...string) *extract.Output {
		return &extract.Output{
			Manifest:     extract.Manifest{Pairs: []extract.PairRecord{p}},
			Attestations: []lineattest.LineAttestation{{Component: "c", Line: "1.0", FactFamily: "f", RuleIDs: ids}},
		}
	}
	if err := requireSkippedStayAttested(mk(pair, "r.live", "r.skipped"), covered); err != nil {
		t.Fatalf("a listed skipped rule was refused: %v", err)
	}
	if err := requireSkippedStayAttested(mk(pair, "r.live"), covered); err == nil || !strings.Contains(err.Error(), "rule-id-collision") {
		t.Fatalf("an attestation without the skipped rule was accepted: %v", err)
	}
	// An attestation of another line does not stand in for the scope.
	other := mk(pair, "r.live", "r.skipped")
	other.Attestations[0].Line = "2.0"
	if err := requireSkippedStayAttested(other, covered); err == nil {
		t.Fatal("an attestation of another line was accepted")
	}
	// A pair that is not attested has nothing to check.
	notAtt := pair
	notAtt.Attestation = &extract.PairAttestation{Status: extract.PairNotAttested, Line: "1.0", Families: []string{}}
	if err := requireSkippedStayAttested(mk(notAtt, "r.live"), covered); err != nil {
		t.Fatalf("a pair that is not attested was refused: %v", err)
	}
}

// builtApplyPack writes a pack dir from the shipped files without the
// kubernetes rules and adds the given entries to its rules.
func builtApplyPack(t *testing.T, extra ...map[string]any) string {
	t.Helper()
	packDir := t.TempDir()
	for _, f := range []string{"rules.json", "landscape-projects.json", "priority-portfolio.json"} {
		if err := os.WriteFile(filepath.Join(packDir, f), shippedFile(t, f), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pack := filepath.Join(packDir, "rules.json")
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(readFile(t, pack), &doc); err != nil {
		t.Fatal(err)
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(doc["entries"], &entries); err != nil {
		t.Fatal(err)
	}
	for _, e := range extra {
		raw, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, raw)
	}
	doc["entries"], _ = json.Marshal(entries)
	raw, _ := json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(pack, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return pack
}

// attesterEntry returns a full pack entry of the attester's rule id with the
// evidence of a published twin of the given kind.
func attesterEntry(t *testing.T, id, kind string) map[string]any {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "base")
	if code, out, errs := run("run", "--extractor", attesterExtractor, "--fixture", attesterFixture, "--out", dir, "--derived-at", "2026-10-04T00:00:00Z"); code != 0 {
		t.Fatalf("base run: %d %s %s", code, out, errs)
	}
	var entries []map[string]any
	readJSON(t, filepath.Join(dir, "candidates.json"), &entries)
	for _, e := range entries {
		rule := e["rule"].(map[string]any)
		if rule["id"] != id {
			continue
		}
		ev := rule["evidence"].(map[string]any)
		switch kind {
		case "withdrawn":
			ev["state"] = "withdrawn"
		case "reviewed":
			ev["basis"] = "reviewed"
			delete(ev, "extractor")
		}
		return e
	}
	t.Fatalf("no candidate %s", id)
	return nil
}

// A run that skipped twins applies into a pack that holds them (the line
// attestation lists the twins, and the pack holds those rules), with and
// without --renew-attestations, and is refused (fail closed) into a pack that
// does not hold a listed rule: the attestation would name a rule the pack lacks.
func TestApplyOfASkippedAttesterRun(t *testing.T) {
	rules, ids := attesterRules(t)
	for _, tc := range []struct {
		name  string
		kinds map[string]string // rule id -> twin kind (absent: live)
	}{
		{"one withdrawn twin", map[string]string{ids[0]: "withdrawn"}},
		{"all skipped", map[string]string{ids[0]: "withdrawn", ids[1]: "withdrawn"}},
		// A reviewed twin cannot be built here: the pack loader checks the
		// sources of a reviewed rule against the shipped source registry, which
		// a fixture rule's sources are not part of. Reviewed twins are covered
		// at the run and verify level above.
	} {
		t.Run(tc.name, func(t *testing.T) {
			var twinRules []map[string]any
			var twinEntries []map[string]any
			for id, kind := range tc.kinds {
				e := attesterEntry(t, id, kind)
				twinEntries = append(twinEntries, e)
				twinRules = append(twinRules, twinOf(rules[id], map[string]string{"withdrawn": "withdrawn", "reviewed": "active"}[kind], map[string]string{"withdrawn": "mechanical", "reviewed": "reviewed"}[kind], map[string]string{"withdrawn": "other.ext", "reviewed": ""}[kind], false))
			}
			dir := filepath.Join(t.TempDir(), "out")
			if code, out, errs := runAttester([]string{writePack(t, "twins.json", twinRules...)}, dir); code != 0 {
				t.Fatalf("run: %d %s %s", code, out, errs)
			}
			for _, args := range [][]string{{}, {"--renew-attestations"}} {
				pack := builtApplyPack(t, twinEntries...)
				all := append([]string{"apply", "--out", dir, "--pack", pack}, args...)
				if code, out, errs := run(all...); code != 0 {
					t.Fatalf("apply %v: %d\n%s\n%s", args, code, out, errs)
				}
			}
			// A pack that does not hold the twins refuses the run and is untouched.
			bare := builtApplyPack(t)
			before := readFile(t, bare)
			if code, out, errs := run("apply", "--out", dir, "--pack", bare); code != 2 || !bytes.Equal(readFile(t, bare), before) {
				t.Fatalf("apply into a pack without the twins: %d\n%s\n%s", code, out, errs)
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
