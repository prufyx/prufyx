// SPDX-License-Identifier: AGPL-3.0-only

package extractpack

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// The Kubernetes served-API lines 1.22 and 1.25 with the dates their records
// carry: one line holds rules that end on different days, and an attestation
// that ends on yet another. The rule bodies and sources here are stand-ins.
const (
	keptPrefix  = "kubernetes.served-api-removal."
	keptAttLine = "2026-12-04T16:59:53Z"
)

type datedRule struct{ name, derivedAt, validUntil string }

var keptLines = []struct {
	line          string
	rules         []datedRule
	renewed, kept []string
}{
	{
		line: "1.22",
		rules: []datedRule{
			{"admissionregistration-k8s-io-v1beta1", "2026-11-27T08:10:00Z", "2027-02-23T08:10:00Z"},
			{"ingressclass", "2026-12-04T16:59:53Z", "2027-03-04T16:59:53Z"},
			{"rbac-authorization-k8s-io-v1beta1", "2026-11-27T08:10:00Z", "2027-01-28T08:10:00Z"},
			{"scheduling-k8s-io-v1beta1", "2026-12-04T16:59:53Z", "2027-03-04T16:59:53Z"},
		},
		renewed: []string{"admissionregistration-k8s-io-v1beta1", "rbac-authorization-k8s-io-v1beta1"},
		kept:    []string{"ingressclass", "scheduling-k8s-io-v1beta1"},
	},
	{
		line: "1.25",
		rules: []datedRule{
			{"batch-v1beta1", "2026-11-27T08:10:00Z", "2027-02-23T08:10:00Z"},
			{"discovery-k8s-io-v1beta1", "2026-12-07T20:42:30Z", "2027-03-07T20:42:30Z"},
			{"events-k8s-io-v1beta1", "2026-12-07T20:42:30Z", "2027-03-07T20:42:30Z"},
			{"policy-v1beta1-pdb", "2026-11-27T08:10:00Z", "2027-01-28T08:10:00Z"},
		},
		renewed: []string{"batch-v1beta1", "policy-v1beta1-pdb"},
		kept:    []string{"discovery-k8s-io-v1beta1", "events-k8s-io-v1beta1"},
	},
}

func keptRule(r datedRule, mut func(rule, ev map[string]any)) json.RawMessage {
	return rEntry(func(rule, ev map[string]any) {
		rule["id"] = keptPrefix + r.name
		ev["derivedAt"], ev["reviewedAt"], ev["validUntil"] = r.derivedAt, r.derivedAt, r.validUntil
		if mut != nil {
			mut(rule, ev)
		}
	})
}

func keptAtt(line, derivedAt, validUntil string, rules []datedRule) lineattest.LineAttestation {
	rev := strings.Repeat("a", 40)
	var ids []string
	for _, r := range rules {
		ids = append(ids, keptPrefix+r.name)
	}
	return lineattest.LineAttestation{
		Component: "pkg:github/kubernetes/kubernetes", Line: line, FactFamily: "kubernetes.removed_served_gvk",
		Completeness: lineattest.Completeness, RuleIDs: ids,
		Evidence: lineattest.Evidence{
			Basis:     constraintengine.BasisMechanical,
			Extractor: &constraintengine.Extractor{ID: "k8s.served-api-removal", Version: "1.3.0", CodeDigest: "sha256:" + strings.Repeat("6", 64)},
			DerivedAt: derivedAt, ReviewedAt: derivedAt, ValidUntil: validUntil,
			Sources: []constraintengine.SourceEvidence{{ID: "s1", URL: "https://github.com/kubernetes/kubernetes/blob/" + rev + "/api/openapi-spec/swagger.json",
				Revision: rev, ContentDigest: "sha256:" + strings.Repeat("a", 64), StartLine: 1, EndLine: 10}},
		},
	}
}

// keptMerge merges a run that derives every rule and the attestation of one
// line again at derivedAt with the given lease, into the line as stored.
func keptMerge(t *testing.T, line string, rules []datedRule, derivedAt time.Time, lease time.Duration, edit func(name string, rule, ev map[string]any)) (base, head *Pack, rep *Report, err error) {
	t.Helper()
	member := func(a lineattest.LineAttestation) json.RawMessage {
		raw, err := lineattest.Marshal([]lineattest.LineAttestation{a})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	at, until := derivedAt.Format(time.RFC3339), derivedAt.Add(lease).Format(time.RFC3339)
	base = &Pack{Members: map[string]json.RawMessage{lineattest.PackMember: member(keptAtt(line, keptAttLine, "2027-03-04T16:59:53Z", rules))}}
	run := &Run{renew: true, Attestations: []lineattest.LineAttestation{keptAtt(line, at, until, rules)}}
	for _, r := range rules {
		base.Entries = append(base.Entries, keptRule(r, nil))
		name := r.name
		run.Entries = append(run.Entries, keptRule(datedRule{name, at, until}, func(rule, ev map[string]any) {
			if edit != nil {
				edit(name, rule, ev)
			}
		}))
	}
	rep = &Report{}
	head, _, err = merge(base, run, rep)
	return base, head, rep, err
}

// noEarlierEnd fails when an entry or attestation of head ends before the one
// base holds.
func noEarlierEnd(t *testing.T, base, head *Pack) {
	t.Helper()
	end := func(s string) time.Time {
		at, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return at
	}
	for i, e := range head.Entries {
		b, ok1 := partsOf(base.Entries[i])
		h, ok2 := partsOf(e)
		if !ok1 || !ok2 || end(h.validUntil).Before(end(b.validUntil)) {
			t.Errorf("entry %d: end moved from %s to %s", i, b.validUntil, h.validUntil)
		}
	}
	b, err1 := lineattest.Parse(base.Members[lineattest.PackMember])
	h, err2 := lineattest.Parse(head.Members[lineattest.PackMember])
	if err1 != nil || err2 != nil || len(b) != 1 || len(h) != 1 {
		t.Fatalf("attestations: %v %v", err1, err2)
	}
	if end(h[0].Evidence.ValidUntil).Before(end(b[0].Evidence.ValidUntil)) {
		t.Errorf("attestation end moved from %s to %s", b[0].Evidence.ValidUntil, h[0].Evidence.ValidUntil)
	}
}

// A run at the same build with the shortest stored lease (62 days) renews the
// entries whose end moves later and keeps the others exactly as stored.
func TestRenewKeepsEntriesWithLaterStoredEnd(t *testing.T) {
	at := time.Date(2026, 12, 31, 19, 0, 0, 0, time.UTC)
	for _, c := range keptLines {
		t.Run(c.line, func(t *testing.T) {
			base, head, rep, err := keptMerge(t, c.line, c.rules, at, 62*24*time.Hour, nil)
			if err != nil {
				t.Fatal(err)
			}
			var renewed []string
			for _, n := range c.renewed {
				renewed = append(renewed, keptPrefix+n)
			}
			var kept []string
			for _, n := range c.kept {
				kept = append(kept, keptPrefix+n)
			}
			if strings.Join(rep.Kept, " ") != strings.Join(kept, " ") || len(rep.AttKept) != 1 || len(rep.Unchanged) != 0 {
				t.Fatalf("report %+v, want kept %v and the attestation", rep, kept)
			}
			if strings.Join(rep.RenewedRules, " ") != strings.Join(renewed, " ") || len(rep.AttRenewed) != 0 || len(rep.Added) != 0 || len(rep.AttAdded) != 0 {
				t.Fatalf("report %+v, want renewed %v", rep, renewed)
			}
			for i, r := range c.rules {
				stays := false
				for _, n := range c.kept {
					stays = stays || n == r.name
				}
				if stays != bytes.Equal(head.Entries[i], base.Entries[i]) {
					t.Errorf("%s: kept = %v", r.name, !stays)
				}
			}
			if !bytes.Equal(head.Members[lineattest.PackMember], base.Members[lineattest.PackMember]) {
				t.Error("the attestation with the later end changed")
			}
			noEarlierEnd(t, base, head)
			renewedSet := map[string]bool{}
			for _, id := range rep.RenewedRules {
				renewedSet[id] = true
			}
			if err := audit(base, head, map[string]bool{}, renewedSet, map[string]bool{}, false); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// An entry whose stored end is later is kept only when nothing but the dates
// differs: any other difference refuses the whole line.
func TestRenewKeptEntryMustMatch(t *testing.T) {
	at := time.Date(2026, 12, 31, 19, 0, 0, 0, time.UTC)
	c := keptLines[1]
	for name, edit := range map[string]func(rule, ev map[string]any){
		"text":            func(rule, _ map[string]any) { rule["severity"] = "low" },
		"source revision": func(_, ev map[string]any) { ev["sources"].([]any)[0].(map[string]any)["revision"] = "moved" },
		"state":           func(_, ev map[string]any) { ev["state"] = "withdrawn" },
		"basis":           func(_, ev map[string]any) { ev["basis"] = "reviewed" },
		"extractor id": func(_, ev map[string]any) {
			ev["extractor"].(map[string]any)["id"] = "other"
		},
		"end unreadable": func(_, ev map[string]any) { ev["validUntil"] = "later" },
	} {
		t.Run(name, func(t *testing.T) {
			_, _, rep, err := keptMerge(t, c.line, c.rules, at, 62*24*time.Hour, func(n string, rule, ev map[string]any) {
				if n == "discovery-k8s-io-v1beta1" {
					edit(rule, ev)
				}
			})
			if !errors.Is(err, ErrCollision) {
				t.Fatalf("%+v %v, want a collision", rep, err)
			}
		})
	}
}

func TestRuleKeptPredicate(t *testing.T) {
	old := rEntry(nil) // 2026-10-01 to 2026-10-31
	at := func(until string, mut func(rule, ev map[string]any)) json.RawMessage {
		return rEntry(func(rule, ev map[string]any) {
			ev["derivedAt"], ev["reviewedAt"], ev["validUntil"] = "2026-10-02T00:00:00Z", "2026-10-02T00:00:00Z", until
			if mut != nil {
				mut(rule, ev)
			}
		})
	}
	const same, earlier, later = "2026-10-31T00:00:00Z", "2026-10-30T00:00:00Z", "2026-11-01T00:00:00Z"
	noDigest := func(_, ev map[string]any) { delete(ev["extractor"].(map[string]any), "codeDigest") }
	set := func(k, v string) func(rule, ev map[string]any) { return func(_, ev map[string]any) { ev[k] = v } }
	for _, c := range []struct {
		name    string
		old, nw json.RawMessage
		kept    bool
	}{
		{"end equal", old, at(same, nil), true},
		{"end earlier", old, at(earlier, nil), true},
		{"end later", old, at(later, nil), false},
		{"end unreadable", old, at("later", nil), false},
		{"stored end unreadable", rEntry(set("validUntil", "x")), at(earlier, nil), false},
		{"text", old, at(earlier, func(rule, _ map[string]any) { rule["severity"] = "low" }), false},
		{"source", old, at(earlier, func(_, ev map[string]any) { ev["sources"] = ev["sources"].([]any)[:1] }), false},
		{"new build", old, at(earlier, func(_, ev map[string]any) { ev["extractor"].(map[string]any)["codeDigest"] = "sha256:new" }), false},
		{"no code digest", rEntry(noDigest), at(earlier, noDigest), false},
		{"withdrawn both", rEntry(set("state", "withdrawn")), at(earlier, set("state", "withdrawn")), false},
		{"reviewed both", rEntry(set("basis", "reviewed")), at(earlier, set("basis", "reviewed")), false},
	} {
		if got := ruleKept(c.old, c.nw); got != c.kept {
			t.Errorf("%s: ruleKept = %v, want %v", c.name, got, c.kept)
		}
	}
}

func TestAttKeptPredicate(t *testing.T) {
	at := func(mut func(a *lineattest.LineAttestation)) lineattest.LineAttestation {
		return sbRenewed(func(a *lineattest.LineAttestation) {
			a.Evidence.ValidUntil = "2026-10-31T00:00:00Z"
			if mut != nil {
				mut(a)
			}
		})
	}
	end := func(s string) func(a *lineattest.LineAttestation) {
		return func(a *lineattest.LineAttestation) { a.Evidence.ValidUntil = s }
	}
	reviewed := func(a *lineattest.LineAttestation) { a.Evidence.Basis = "reviewed" }
	noDigest := func(a *lineattest.LineAttestation) { a.Evidence.Extractor.CodeDigest = "" }
	for _, c := range []struct {
		name    string
		old, nw lineattest.LineAttestation
		kept    bool
	}{
		{"end equal", sbAtt(nil), at(nil), true},
		{"end earlier", sbAtt(nil), at(end("2026-10-30T00:00:00Z")), true},
		{"end later", sbAtt(nil), at(end("2026-11-01T00:00:00Z")), false},
		{"end unreadable", sbAtt(nil), at(end("soon")), false},
		{"sources", sbAtt(nil), at(func(a *lineattest.LineAttestation) { a.Evidence.Sources[0].Revision = "moved" }), false},
		{"releases grew", sbAtt(nil), at(func(a *lineattest.LineAttestation) {
			a.Releases.To = append(a.Releases.To, lineattest.Release{Version: "1.2.1", Commit: "d"})
		}), false},
		{"rule ids", sbAtt(nil), at(func(a *lineattest.LineAttestation) { a.RuleIDs = []string{"r.2"} }), false},
		{"new build", sbAtt(nil), at(func(a *lineattest.LineAttestation) { a.Evidence.Extractor.CodeDigest = "sha256:bb" }), false},
		{"no code digest", sbAtt(noDigest), at(noDigest), false},
		{"reviewed both", sbAtt(reviewed), at(reviewed), false},
	} {
		if got := attKept(c.old, c.nw); got != c.kept {
			t.Errorf("%s: attKept = %v, want %v", c.name, got, c.kept)
		}
	}
}

// Whatever the derivation time and lease, a merge that succeeds never gives an
// entry an earlier end.
func TestRenewNeverEndsEarlier(t *testing.T) {
	first := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	for _, c := range keptLines {
		for day := 0; day < 90; day += 3 {
			for _, days := range []int{1, 30, 62, 90, 120} {
				base, head, _, err := keptMerge(t, c.line, c.rules, first.AddDate(0, 0, day), time.Duration(days)*24*time.Hour, nil)
				if err != nil {
					if !errors.Is(err, ErrCollision) {
						t.Fatal(err)
					}
					continue
				}
				noEarlierEnd(t, base, head)
			}
		}
	}
}
