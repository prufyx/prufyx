// SPDX-License-Identifier: AGPL-3.0-only

package coveragereport

import (
	"encoding/json"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/extract/supersedeids"
)

// baselineMembers is the frozen set of rules and non-custom-resource line
// records (testdata/baseline-pack-members.json) behind the figures of
// TestEmbeddedPackBaseline. A rule or record a data-only knowledge PR adds is
// not in it, so it cannot move the figures; the custom-resource lines have
// their own list (baseline-crd-lines.json).
type baselineMembers struct {
	Rules   []string `json:"rules"`
	Records []string `json:"records"`
}

func loadBaselineMembers(t *testing.T) baselineMembers {
	t.Helper()
	var m baselineMembers
	if err := json.Unmarshal(read(t, "testdata/baseline-pack-members.json"), &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Rules) == 0 || len(m.Records) == 0 {
		t.Fatal("baseline-pack-members.json is empty")
	}
	return m
}

// onlyBaselineMembers keeps, of the pack's entries and of its line records
// outside the custom-resource family, those that m lists. A pack member
// outside the list is data that came after the figures were stated.
func onlyBaselineMembers(t *testing.T, pack []byte, m baselineMembers) ([]byte, error) {
	t.Helper()
	rules := map[string]bool{}
	for _, id := range m.Rules {
		rules[id] = true
	}
	records := map[string]bool{}
	for _, key := range m.Records {
		records[key] = true
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(pack, &members); err != nil {
		return nil, err
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(members["entries"], &entries); err != nil {
		return nil, err
	}
	keptEntries := []json.RawMessage{}
	for _, raw := range entries {
		var e struct {
			Rule struct {
				ID string `json:"id"`
			} `json:"rule"`
		}
		if err := json.Unmarshal(raw, &e); err != nil {
			return nil, err
		}
		if rules[e.Rule.ID] {
			keptEntries = append(keptEntries, raw)
		}
	}
	var err error
	if members["entries"], err = json.Marshal(keptEntries); err != nil {
		return nil, err
	}
	var atts []json.RawMessage
	if err := json.Unmarshal(members["lineAttestations"], &atts); err != nil {
		return nil, err
	}
	keptAtts := []json.RawMessage{}
	for _, raw := range atts {
		var a struct{ Component, Line, FactFamily string }
		if err := json.Unmarshal(raw, &a); err != nil {
			return nil, err
		}
		if a.FactFamily != "crd.custom_resource_versions" && !records[a.Component+"|"+a.Line+"|"+a.FactFamily] {
			continue
		}
		keptAtts = append(keptAtts, raw)
	}
	if members["lineAttestations"], err = json.Marshal(keptAtts); err != nil {
		return nil, err
	}
	return json.Marshal(members)
}

func without(list []string, drop string) []string {
	var out []string
	for _, s := range list {
		if s != drop {
			out = append(out, s)
		}
	}
	return out
}

// withoutRule is the pack with one rule's entry removed: the pack as it was
// before a data-only knowledge PR added that rule.
func withoutRule(t *testing.T, pack []byte, drop string) []byte {
	t.Helper()
	var members map[string]json.RawMessage
	if err := json.Unmarshal(pack, &members); err != nil {
		t.Fatal(err)
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(members["entries"], &entries); err != nil {
		t.Fatal(err)
	}
	kept := []json.RawMessage{}
	for _, raw := range entries {
		var e struct {
			Rule struct {
				ID string `json:"id"`
			} `json:"rule"`
		}
		if err := json.Unmarshal(raw, &e); err != nil {
			t.Fatal(err)
		}
		if e.Rule.ID != drop {
			kept = append(kept, raw)
		}
	}
	var err error
	if members["entries"], err = json.Marshal(kept); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func mustFilter(t *testing.T, pack []byte, m baselineMembers) []byte {
	t.Helper()
	out, err := onlyBaselineMembers(t, pack, m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A data-only knowledge PR adds rules and records, which moves the fleet
// figures of an unfiltered pack. The baseline figures are stated over the
// frozen member lists, so the same addition leaves them where they are. The
// addition is modelled by two raw packs, the shipped one (with the rule) and
// the same one without the rule. Through the list that predates the rule the
// two give equal figures; through the list that includes it they differ. The
// test fails closed when no rule makes that difference.
func TestBaselineFiguresIgnoreAddedData(t *testing.T) {
	shipped, err := cncfcheck.EmbeddedRulePack()
	if err != nil {
		t.Fatal(err)
	}
	now := baselineNow
	if supersedeids.Superseded() {
		now = supersedeids.Clock()
	}
	figures := func(raw []byte) fleetFigures {
		t.Helper()
		report, err := Compute(Input{Pack: raw, Lines: read(t, "testdata/lines-2026-10-08.json"), Now: now})
		if err != nil {
			t.Fatal(err)
		}
		return fleetOf(report.Fleet)
	}
	full := loadBaselineMembers(t)
	for _, id := range full.Rules {
		earlierList := baselineMembers{Rules: without(full.Rules, id), Records: full.Records}
		// Pick a rule the full list sees and the earlier list does not.
		if figures(mustFilter(t, shipped, earlierList)) == figures(mustFilter(t, shipped, full)) {
			continue // this rule decides no pair at the clock
		}
		moved, earlier := shipped, withoutRule(t, shipped, id)
		if figures(earlier) == figures(moved) {
			t.Fatalf("rule %s: the two raw packs give the same unfiltered figures; the model is void", id)
		}
		// Old form: the pack read as it is moves when the rule arrives
		// (checked above). New form: through the earlier list both packs
		// give the same figures, through the full list they differ.
		if a, b := figures(mustFilter(t, earlier, earlierList)), figures(mustFilter(t, moved, earlierList)); a != b {
			t.Fatalf("rule %s moved the figures through the earlier list: %+v -> %+v", id, a, b)
		}
		if a, b := figures(mustFilter(t, earlier, full)), figures(mustFilter(t, moved, full)); a == b {
			t.Fatalf("the current list does not see rule %s", id)
		}
		t.Logf("rule %s: unfiltered %+v -> %+v; through the earlier list unchanged", id, figures(earlier), figures(moved))
		return
	}
	t.Fatal("no shipped rule moves the figures; the model of added data proves nothing")
}
