// SPDX-License-Identifier: AGPL-3.0-only

package extractpack_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract/extractpack"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

const (
	olComp = "pkg:github/argoproj/argo-cd"
	// Line one holds the run's two rules and an attestation listing them; line
	// two is an attestation with no rule.
	olLine1 = olComp + " 90.1"
	olLine2 = olComp + " 90.2"
	olFam   = " crd.custom_resource_versions"
)

// onlyLineSetup applies the argo-cd run, then ages the rules and, through
// edit, the attestations, so a renewal has something to replace on both lines.
func onlyLineSetup(t *testing.T, edit func(m map[string]any)) (pack, run string, pre []byte) {
	t.Helper()
	run = runDir(t, cases[3], derivedAt)
	pack = prunedPack(t, "cncf", run)
	if _, err := apply(t, pack, run, false); err != nil {
		t.Fatal(err)
	}
	editAtts(t, pack, edit)
	mine := map[string]bool{}
	for _, id := range ruleIDs(t, run) {
		mine[id] = true
	}
	mustModifyPack(t, pack, func(es []map[string]any) []map[string]any {
		for _, e := range es {
			if mine[e["rule"].(map[string]any)["id"].(string)] {
				olderBuild(e)
			}
		}
		return es
	})
	pre, _ = os.ReadFile(pack)
	return pack, run, pre
}

func onlyLineApply(pack, run string, renew bool, lines ...string) (*extractpack.Report, error) {
	return extractpack.Apply(extractpack.Options{PackPath: pack, RunDir: run, RenewAttestations: renew, OnlyLines: lines, Admit: admitAll})
}

// entryBytes maps every rule id and attestation key of a pack to its bytes.
func entryBytes(t *testing.T, raw []byte) map[string]string {
	t.Helper()
	p, err := extractpack.ParsePack(raw)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range p.Entries {
		var v struct {
			Rule struct {
				ID string `json:"id"`
			} `json:"rule"`
		}
		_ = json.Unmarshal(e, &v)
		out["rule "+v.Rule.ID] = string(e)
	}
	atts, err := lineattest.Parse(p.Members[lineattest.PackMember])
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range atts {
		b, _ := json.Marshal(a)
		out["att "+a.Key().String()] = string(b)
	}
	return out
}

// onlyTouched lists the keys whose bytes differ between two packs.
func onlyTouched(t *testing.T, before, after []byte) []string {
	t.Helper()
	b, a := entryBytes(t, before), entryBytes(t, after)
	var out []string
	for k, v := range a {
		if b[k] != v {
			out = append(out, k)
		}
	}
	return out
}

func TestOnlyLineRenewsTheNamedLineAlone(t *testing.T) {
	t.Run("line with rules", func(t *testing.T) {
		pack, run, pre := onlyLineSetup(t, earlierBuild)
		rep, err := onlyLineApply(pack, run, true, olLine1)
		if err != nil {
			t.Fatal(err)
		}
		if !equalStrings(rep.RenewedRules, ruleIDs(t, run)) || !equalStrings(rep.AttRenewed, []string{olLine1 + olFam}) || len(rep.Added) != 0 || len(rep.AttAdded) != 0 {
			t.Fatalf("report %+v", rep)
		}
		after, _ := os.ReadFile(pack)
		if got := onlyTouched(t, pre, after); len(got) != 3 || strings.Contains(strings.Join(got, "|"), olLine2) {
			t.Fatalf("touched %v", got)
		}
	})
	t.Run("line without rules", func(t *testing.T) {
		pack, run, pre := onlyLineSetup(t, earlierBuild)
		rep, err := onlyLineApply(pack, run, true, olLine2)
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.RenewedRules) != 0 || !equalStrings(rep.AttRenewed, []string{olLine2 + olFam}) {
			t.Fatalf("report %+v", rep)
		}
		after, _ := os.ReadFile(pack)
		if got := onlyTouched(t, pre, after); len(got) != 1 || got[0] != "att "+olLine2+olFam {
			t.Fatalf("touched %v", got)
		}
	})
}

func TestOnlyLineRefusals(t *testing.T) {
	for _, c := range []struct {
		name  string
		lines []string
		renew bool
	}{
		{"unknown line", []string{olComp + " 99.9"}, true},
		{"unknown next to a known one", []string{olLine1, olComp + " 99.9"}, true},
		{"component only", []string{olComp}, true},
		{"empty id", []string{""}, true},
		{"without renewal", []string{olLine1}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			pack, run, pre := onlyLineSetup(t, earlierBuild)
			if _, err := onlyLineApply(pack, run, c.renew, c.lines...); !errors.Is(err, extractpack.ErrOnlyLine) {
				t.Fatalf("err = %v, want ErrOnlyLine", err)
			}
			assertUnchanged(t, pack, pre)
		})
	}
	t.Run("nothing left to renew", func(t *testing.T) {
		pack, run, _ := onlyLineSetup(t, earlierBuild)
		if _, err := onlyLineApply(pack, run, true); err != nil {
			t.Fatal(err)
		}
		done, _ := os.ReadFile(pack)
		if _, err := onlyLineApply(pack, run, true, olLine1); !errors.Is(err, extractpack.ErrOnlyLine) {
			t.Fatalf("err = %v, want ErrOnlyLine", err)
		}
		assertUnchanged(t, pack, done)
	})
	t.Run("other modes", func(t *testing.T) {
		pack, run, pre := onlyLineSetup(t, earlierBuild)
		for _, o := range []extractpack.Options{{Withdraw: true}, {RulesOnly: true}, {QuietOnly: true}} {
			o.PackPath, o.RunDir, o.RenewAttestations, o.OnlyLines, o.Admit = pack, run, true, []string{olLine1}, admitAll
			if _, err := extractpack.Apply(o); err == nil {
				t.Fatalf("%+v accepted", o)
			}
			assertUnchanged(t, pack, pre)
		}
	})
}

// Naming every line renews exactly what the unfiltered renewal renews.
func TestOnlyLineEveryLineEqualsTheUnfilteredRenewal(t *testing.T) {
	packA, runA, _ := onlyLineSetup(t, earlierBuild)
	packB, runB, _ := onlyLineSetup(t, earlierBuild)
	ra, err := onlyLineApply(packA, runA, true, olLine1, olLine2)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := onlyLineApply(packB, runB, true)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := os.ReadFile(packA)
	b, _ := os.ReadFile(packB)
	if string(a) != string(b) || !equalStrings(ra.RenewedRules, rb.RenewedRules) || !equalStrings(ra.AttRenewed, rb.AttRenewed) || len(ra.AttRenewed) != 2 {
		t.Fatalf("filtered %+v unfiltered %+v", ra, rb)
	}
}

const olScopeless = "test.scopeless-rule"

// withScopelessRule adds to a run one rule that reads no fact family: a copy of
// its first rule with another id, on a component no family admits. The rule
// has no line, so --only-line cannot tie it to one.
func withScopelessRule(t *testing.T, run string) {
	t.Helper()
	var entries []map[string]any
	readJSON(t, filepath.Join(run, "candidates.json"), &entries)
	raw, err := json.Marshal(entries[0])
	if err != nil {
		t.Fatal(err)
	}
	var clone map[string]any
	if err := json.Unmarshal(raw, &clone); err != nil {
		t.Fatal(err)
	}
	rule := clone["rule"].(map[string]any)
	rule["id"] = olScopeless
	rule["subject"].(map[string]any)["component"] = "pkg:github/example/scopeless"
	cand := writeCanon(t, filepath.Join(run, "candidates.json"), append(entries, clone))
	var m map[string]any
	readJSON(t, filepath.Join(run, "manifest.json"), &m)
	pair := m["pairs"].([]any)[0].(map[string]any)
	pair["rules"] = append(pair["rules"].([]any), olScopeless)
	m["outputs"].(map[string]any)["candidates.json"] = digestOf(cand)
	writeCanon(t, filepath.Join(run, "manifest.json"), m)
}

// A rule with no fact-family scope cannot be tied to a line: a filtered run
// leaves it out, never renews it, and keeps its pack bytes.
func TestOnlyLineLeavesAScopelessRuleOut(t *testing.T) {
	run := runDir(t, cases[3], derivedAt)
	withScopelessRule(t, run)
	pack := prunedPack(t, "cncf", run)
	if _, err := apply(t, pack, run, false); err != nil {
		t.Fatal(err)
	}
	editAtts(t, pack, earlierBuild)
	mine := map[string]bool{}
	for _, id := range ruleIDs(t, run) {
		mine[id] = true
	}
	mustModifyPack(t, pack, func(es []map[string]any) []map[string]any {
		for _, e := range es {
			if mine[e["rule"].(map[string]any)["id"].(string)] {
				olderBuild(e)
			}
		}
		return es
	})
	pre, _ := os.ReadFile(pack)
	if _, ok := entryBytes(t, pre)["rule "+olScopeless]; !ok {
		t.Fatal("the scope-less rule is not in the pack")
	}
	rep, err := onlyLineApply(pack, run, true, olLine1)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range rep.RenewedRules {
		if id == olScopeless {
			t.Fatalf("scope-less rule renewed: %+v", rep)
		}
	}
	after, _ := os.ReadFile(pack)
	if pb, ab := entryBytes(t, pre)["rule "+olScopeless], entryBytes(t, after)["rule "+olScopeless]; pb != ab {
		t.Fatal("the scope-less rule changed")
	}
	if got := onlyTouched(t, pre, after); len(got) == 0 || strings.Contains(strings.Join(got, "|"), olScopeless) {
		t.Fatalf("touched %v", got)
	}
}

// The existing renewal rules hold inside the filter: a named line that differs
// beyond provenance is refused, an unnamed one does not matter.
func TestOnlyLineKeepsTheRenewalRules(t *testing.T) {
	for _, c := range []struct {
		name string
		bad  func(m map[string]any)
	}{
		{"same build, different content", func(m map[string]any) { evOf(m)["validUntil"] = "2027-01-01T00:00:00Z" }},
		{"releases not an extension", func(m map[string]any) {
			earlierBuild(m)
			if rel, ok := m["releases"].(map[string]any); ok {
				rel["from"].([]any)[0].(map[string]any)["commit"] = strings.Repeat("a", 40)
			} else {
				m["ruleIds"] = []any{"x.rule"}
			}
		}},
	} {
		edit := func(m map[string]any) {
			if m["line"] == "90.1" {
				c.bad(m)
				return
			}
			earlierBuild(m)
		}
		t.Run(c.name+", named", func(t *testing.T) {
			pack, run, pre := onlyLineSetup(t, edit)
			if _, err := onlyLineApply(pack, run, true, olLine1); !errors.Is(err, extractpack.ErrCollision) {
				t.Fatalf("err = %v, want a collision", err)
			}
			assertUnchanged(t, pack, pre)
		})
		t.Run(c.name+", not named", func(t *testing.T) {
			pack, run, pre := onlyLineSetup(t, edit)
			rep, err := onlyLineApply(pack, run, true, olLine2)
			if err != nil || !equalStrings(rep.AttRenewed, []string{olLine2 + olFam}) {
				t.Fatalf("%+v %v", rep, err)
			}
			after, _ := os.ReadFile(pack)
			if got := onlyTouched(t, pre, after); len(got) != 1 {
				t.Fatalf("touched %v", got)
			}
		})
	}
}
