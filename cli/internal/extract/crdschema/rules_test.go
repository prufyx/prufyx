// SPDX-License-Identifier: AGPL-3.0-only

package crdschema

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

func removedCase(t *testing.T) testCase {
	t.Helper()
	for _, c := range allCases(t) {
		if !c.exp.Lossy && len(c.exp.Fields) > 0 && len(c.exp.Omissions) == 0 && strings.Contains(c.exp.Fields[0], "/spec/") {
			return c
		}
	}
	t.Fatal("no fixture removes a spec field")
	return testCase{}
}

// A field rule names the exact transition only, so a release that accepts the
// field again is never matched.
func TestFieldRemovalRuleIsExactTransition(t *testing.T) {
	out, _, _ := runOne(t, newExtractor(t, false), twoLines, removedCase(t).reader())
	if len(out.Entries) == 0 {
		t.Fatal("no rule")
	}
	for _, e := range out.Entries {
		r := e.Rule
		if r.Range != nil || r.Subject.From != "1.0.0" || r.Subject.To != "1.1.0" {
			t.Errorf("rule %s: subject %+v range %+v", r.ID, r.Subject, r.Range)
		}
	}
}

// A later release of the new line that accepts the field again, one that
// drops more, and an unread tag each leave the pair without any rule.
func TestNoFieldRuleWithoutWholeLineEvidence(t *testing.T) {
	c := removedCase(t)
	restored := c.reader()
	for p, d := range c.from {
		restored.put(commitC, p, d)
	}
	stillOld := c.reader()
	for p, d := range c.to {
		stillOld.put(commitC, p, d)
	}
	for name, v := range map[string]struct {
		tag string
		rd  extract.PinnedReader
	}{
		"field returns in a patch of the new line": {"v1.1.1", restored},
		"a patch of the old line already lacks it": {"v1.0.1", stillOld},
		"a release tag cannot be read":             {"v1.1.01", restored},
	} {
		tags := tagList{twoLines[0], {Name: v.tag, Commit: commitC}, twoLines[1]}
		out, _, ledger := runOne(t, newExtractor(t, false), tags, v.rd)
		if len(out.Entries) != 0 || len(ledger) == 0 {
			t.Errorf("%s: %d rules, ledger %v", name, len(out.Entries), ledger)
		}
	}
}

// Only item-local reasons keep a proven removal; every other one drops all
// rules of the pair.
func TestOmissionsThatCanHideAFieldDropTheRules(t *testing.T) {
	x := newExtractor(t, false)
	p := extract.VersionPair{Repo: repo, From: "1.0.0", To: "1.1.0", FromCommit: commitA, ToCommit: commitB}
	for _, reason := range []string{
		ReasonParseUnproven, ReasonPathMissing, ReasonTooLarge, ReasonUnlistedSubtree, ReasonSourceKind,
		ReasonSetTooLarge, ReasonLineUnread, ReasonLineUnstable, "A_NEW_REASON",
	} {
		res := &Result{Omissions: []Omission{{Reason: reason, Subject: "s", Count: 1}}}
		res.Fields.Members = []string{"g.example.com/Kind/spec/a"}
		got, err := x.removalRules(res, p)
		if err != nil || len(got) != 0 {
			t.Errorf("%s: %d rules, err %v", reason, len(got), err)
		}
	}
}
