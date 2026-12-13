// SPDX-License-Identifier: AGPL-3.0-only

package extractcli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/chartrun"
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

// A chart extractor and an extractor that attests lines get no covered twin:
// the guard leaves their packs alone, so the id collision stays a hard stop.
func TestCoveredLeavesChartAndAttestingExtractorsAlone(t *testing.T) {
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
		if err != nil || twins != nil || len(published) != 1 || published[0] != pack {
			t.Errorf("%s: twins %v published %v err %v", id, twins, published, err)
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

// For an extractor that attests lines, only a withdrawn twin opens the guard.
// In this fixture the line attestation lists both rules, so a skipped rule
// would be attested: every case below is a hard stop at the CLI.
func TestCoveredAttesterHardStops(t *testing.T) {
	rules, ids := attesterRules(t)
	id := ids[0]
	for _, tc := range []struct {
		name string
		twin map[string]any
		want string
	}{
		{"equivalent withdrawn twin named by an attestation",
			twinOf(rules[id], "withdrawn", "mechanical", "other.ext", false), "never attested"},
		{"non-equivalent withdrawn twin",
			twinOf(rules[id], "withdrawn", "mechanical", "other.ext", true), "does not cover"},
		{"withdrawn twin with another condition value",
			twinOf(mutated(t, rules[id], func(r map[string]any) { r["extraCondition"] = "other" }), "withdrawn", "mechanical", "other.ext", false), "does not cover"},
		{"reviewed twin",
			twinOf(rules[id], "active", "reviewed", "", false), "rule-id-collision"},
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

// An attester run in which no attestation names the skipped rule skips an
// equivalent withdrawn twin: the note is ALREADY_WITHDRAWN, the rule leaves the
// candidates, vectors and its pair, and the other attestations stay. (No
// shipped fixture has such a rule, so the attestation list is edited after the
// derivation, which is the only thing that differs from a real run.)
func TestCoveredAttesterSkipsWhenNoAttestationNamesTheRule(t *testing.T) {
	rules, ids := attesterRules(t)
	id := ids[0]
	spec := Catalog()[attesterExtractor]
	repo, err := extract.ParseRepo(spec.Repo)
	if err != nil {
		t.Fatal(err)
	}
	src := extract.FixtureReader{Root: attesterFixture}
	derive := func() *Derivation {
		d, err := Derive(context.Background(), spec.New(1), src, src, extract.Options{Repo: repo, DerivedAt: time.Date(2026, 10, 4, 0, 0, 0, 0, time.UTC), Lease: 90 * 24 * time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	twinPack := writePack(t, "p.json", twinOf(rules[id], "withdrawn", "mechanical", "other.ext", false))
	twins, err := twinsIn([]string{twinPack})
	if err != nil || twins[id].code != AlreadyWithdrawn {
		t.Fatalf("twins %v err %v", twins, err)
	}
	// As derived, the attestation names the rule: refused, nothing changed.
	d := derive()
	if _, err := applyCovered(d, twins); err == nil || !strings.Contains(err.Error(), "rule-id-collision") || !strings.Contains(err.Error(), "never attested") {
		t.Fatalf("attested rule was not refused: %v", err)
	}
	// With the rule not named by any attestation it is skipped.
	d = derive()
	for i := range d.Output.Attestations {
		var keep []string
		for _, r := range d.Output.Attestations[i].RuleIDs {
			if r != id {
				keep = append(keep, r)
			}
		}
		d.Output.Attestations[i].RuleIDs = keep
	}
	notes, err := applyCovered(d, twins)
	if err != nil || len(notes) != 1 || notes[0].RuleID != id || notes[0].Code != AlreadyWithdrawn {
		t.Fatalf("notes %v err %v", notes, err)
	}
	files, err := d.Files()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := files[FileCovered]; !ok {
		t.Fatal("covered.json missing")
	}
	if bytes.Contains(files["candidates.json"], []byte(`"`+id+`"`)) || bytes.Contains(files["vectors.json"], []byte(id)) || bytes.Contains(files["attestations.json"], []byte(id)) {
		t.Fatal("the skipped rule is still in the run files")
	}
}

// withoutCovered opens an attesting extractor to withdrawn twins only.
func TestCoveredAttesterOpensOnlyWithdrawnTwins(t *testing.T) {
	rules, ids := attesterRules(t)
	spec := Catalog()[attesterExtractor]
	for _, tc := range []struct {
		state, basis string
		wantTwin     bool
	}{
		{"withdrawn", "mechanical", true},
		{"active", "reviewed", false},
	} {
		pack := writePack(t, "p.json", twinOf(rules[ids[0]], tc.state, tc.basis, "", false))
		twins, published, done, err := withoutCovered(spec.New(1), []string{pack}, []string{pack})
		done()
		if err != nil || (len(twins) == 1) != tc.wantTwin || (!tc.wantTwin && (twins != nil || published[0] != pack)) {
			t.Errorf("%s: twins %v published %v err %v", tc.state, twins, published, err)
		}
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
