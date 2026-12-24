// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/extract/supersedeids"
	"github.com/prufyx/prufyx/cli/internal/knowledgeage"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// ageClocks are evaluation instants before, inside and after the last
// 30 days of the embedded knowledge's rules, derived from the pack.
var ageClocks = func() []struct{ name, now string } {
	before, inside, after := ageInstants()
	return []struct{ name, now string }{{"before", before}, {"inside", inside}, {"after", after}}
}()

// otherProject is the project whose rules have ended in afterKnowledge. The
// scan below has no input for it.
const otherProject = "etcd"

// syntheticEmbedded presents a snapshot over synthetic leases the way the
// embedded knowledge presents itself (origin, revision, pack digest and
// projects), so a report differs from an embedded one only if the knowledge
// answers differently.
type syntheticEmbedded struct {
	Embedded
	real    Embedded
	digests map[string]string
}

func (k syntheticEmbedded) Origin() string     { return k.real.Origin() }
func (k syntheticEmbedded) Revision() string   { return k.real.Revision() }
func (k syntheticEmbedded) PackDigest() string { return k.real.PackDigest() }
func (k syntheticEmbedded) Projects() []string { return k.real.Projects() }

func (k syntheticEmbedded) Evaluate(policy cncfcheck.TrustPolicy, project string, facts []string, inputRaw []byte, now time.Time) (Evaluation, error) {
	digest, ok := k.digests[project]
	if !ok {
		return Evaluation{}, ErrIntegrity
	}
	return evaluateSnapshot(k.ScanKnowledge, "external_declared", digest, policy, project, facts, inputRaw, now)
}

// reviewedByPack is the embedded pack in which every Kubernetes record (rule,
// line review, served-API list, upgrade-path policy) reviewed after the instant
// at is reviewed nine days before it, with an end no later than the shipped one
// and within the longest lease. Every other record is the shipped one. The
// second result counts the records changed.
func reviewedByPack(t *testing.T, at time.Time) ([]byte, int) {
	t.Helper()
	var pack map[string]any
	decoder := json.NewDecoder(bytes.NewReader(embeddedPack(t)))
	decoder.UseNumber()
	if err := decoder.Decode(&pack); err != nil {
		t.Fatal(err)
	}
	parse := func(value any) time.Time {
		text, _ := value.(string)
		parsed, err := time.Parse(time.RFC3339, text)
		if err != nil {
			t.Fatalf("lease time %q: %v", text, err)
		}
		return parsed
	}
	changed := 0
	var move func(node any)
	move = func(node any) {
		switch v := node.(type) {
		case map[string]any:
			if _, ok := v["reviewedAt"]; ok && parse(v["reviewedAt"]).After(at) {
				reviewed := at.AddDate(0, 0, -9)
				until := parse(v["validUntil"])
				if longest := reviewed.AddDate(0, 0, 89); longest.Before(until) {
					until = longest
				}
				v["reviewedAt"], v["validUntil"] = reviewed.Format(time.RFC3339), until.Format(time.RFC3339)
				// A mechanical record is reviewed when it is derived.
				if _, ok := v["derivedAt"]; ok {
					v["derivedAt"] = v["reviewedAt"]
				}
				changed++
			}
			for _, child := range v {
				move(child)
			}
		case []any:
			for _, child := range v {
				move(child)
			}
		}
	}
	components := map[string]bool{}
	for _, item := range pack["entries"].([]any) {
		entry := item.(map[string]any)
		if entry["project"] == kubernetesSlug {
			move(entry["rule"])
			components[entry["rule"].(map[string]any)["subject"].(map[string]any)["component"].(string)] = true
		}
	}
	for _, section := range []string{"lineAttestations", "servedAPIs", "pathPolicies"} {
		items, _ := pack[section].([]any)
		for _, item := range items {
			if components[item.(map[string]any)["component"].(string)] {
				move(item)
			}
		}
	}
	out, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	return out, changed
}

// afterPack is the embedded pack with leases set relative to the instant
// after: every Kubernetes record (rules, line reviews, served-API lists,
// upgrade-path policy) is current at it, and every rule of otherProject ended
// two days before it. Nothing depends on the wall clock or on which shipped
// lease ends first.
func afterPack(t *testing.T, after time.Time) []byte {
	t.Helper()
	var pack map[string]any
	decoder := json.NewDecoder(bytes.NewReader(embeddedPack(t)))
	decoder.UseNumber()
	if err := decoder.Decode(&pack); err != nil {
		t.Fatal(err)
	}
	var lease func(node any, reviewed, until time.Time)
	lease = func(node any, reviewed, until time.Time) {
		switch v := node.(type) {
		case map[string]any:
			if _, ok := v["validUntil"].(string); ok {
				v["reviewedAt"], v["validUntil"] = reviewed.Format(time.RFC3339), until.Format(time.RFC3339)
				// A mechanical record is reviewed when it is derived.
				if _, ok := v["derivedAt"]; ok {
					v["derivedAt"] = v["reviewedAt"]
				}
			}
			for _, child := range v {
				lease(child, reviewed, until)
			}
		case []any:
			for _, child := range v {
				lease(child, reviewed, until)
			}
		}
	}
	current := func(node any) { lease(node, after.AddDate(0, 0, -9), after.AddDate(0, 0, 60)) }
	components := map[string]bool{}
	for _, item := range pack["entries"].([]any) {
		entry := item.(map[string]any)
		switch entry["project"] {
		case kubernetesSlug:
			current(entry["rule"])
			components[entry["rule"].(map[string]any)["subject"].(map[string]any)["component"].(string)] = true
		case otherProject:
			lease(entry["rule"], after.AddDate(0, 0, -60), after.AddDate(0, 0, -2))
		}
	}
	for _, section := range []string{"lineAttestations", "servedAPIs", "pathPolicies"} {
		renewed := 0
		items, _ := pack[section].([]any)
		for _, item := range items {
			if components[item.(map[string]any)["component"].(string)] {
				current(item)
				renewed++
			}
		}
		if renewed == 0 {
			t.Fatalf("no Kubernetes record in %s", section)
		}
	}
	out, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// afterKnowledge is the knowledge of the "after" scan: the Kubernetes and
// otherProject targets of afterPack, read as a database's targets are.
func afterKnowledge(t *testing.T) Knowledge {
	t.Helper()
	_, _, after := supersedeids.AgeClocks()
	_, targets, err := cncfcheck.BuildExternalTargetsFromPack(afterPack(t, after), "1")
	if err != nil {
		t.Fatalf("targets: %v", err)
	}
	bundles := map[string]cncfcheck.ExternalBundle{}
	digests := map[string]string{}
	for _, target := range targets {
		project, _ := cncfcheck.ProjectFromTargetPath(target.Path)
		if project != kubernetesSlug && project != otherProject {
			continue
		}
		external, err := cncfcheck.ParseExternalBundle(target.Bytes)
		if err != nil {
			t.Fatalf("%s: %v", project, err)
		}
		bundles[project], digests[project] = external, external.BundleDigest()
	}
	if len(bundles) != 2 {
		t.Fatalf("targets of %d projects, want 2", len(bundles))
	}
	snapshot, err := cncfcheck.NewStoreScanKnowledge(bundles)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	return syntheticEmbedded{Embedded: Embedded{snapshot}, real: LoadEmbeddedForTest(t).(Embedded), digests: digests}
}

// expiredRules counts the knowledge's active rules (nil: the embedded
// knowledge) that have ended at now.
func expiredRules(t *testing.T, knowledge Knowledge, now string) int {
	t.Helper()
	at, err := time.Parse(time.RFC3339, now)
	if err != nil {
		t.Fatal(err)
	}
	if knowledge == nil {
		knowledge = LoadEmbeddedForTest(t)
	}
	aged, ok := knowledge.(interface{ KnowledgeAge() []knowledgeage.Source })
	if !ok {
		t.Fatal("knowledge cannot tell its age")
	}
	n := 0
	for _, source := range aged.KnowledgeAge() {
		for _, end := range source.Expiries {
			if !end.After(at) {
				n++
			}
		}
	}
	return n
}

// ageKnowledge is the knowledge scanned at the clock of ageClocks with the
// given name and instant. "after" reads afterKnowledge, where a rule has really
// ended. Before and inside the window it is the embedded knowledge (nil) when
// every Kubernetes record is reviewed by then. A renewal moves the reviews past
// the earlier clocks, which follow the earliest end of all rules; there the
// Kubernetes target of reviewedByPack is read, as a database's target is.
func ageKnowledge(t *testing.T, name, now string) Knowledge {
	t.Helper()
	if name == "after" {
		return afterKnowledge(t)
	}
	at, err := time.Parse(time.RFC3339, now)
	if err != nil {
		t.Fatal(err)
	}
	pack, changed := reviewedByPack(t, at)
	if changed == 0 {
		return nil
	}
	_, targets, err := cncfcheck.BuildExternalTargetsFromPack(pack, "1")
	if err != nil {
		t.Fatalf("targets: %v", err)
	}
	bundles := map[string]cncfcheck.ExternalBundle{}
	digests := map[string]string{}
	for _, target := range targets {
		project, _ := cncfcheck.ProjectFromTargetPath(target.Path)
		if project != kubernetesSlug {
			continue
		}
		external, err := cncfcheck.ParseExternalBundle(target.Bytes)
		if err != nil {
			t.Fatalf("%s: %v", project, err)
		}
		bundles[project], digests[project] = external, external.BundleDigest()
	}
	if len(bundles) != 1 {
		t.Fatalf("targets of %d projects, want 1", len(bundles))
	}
	snapshot, err := cncfcheck.NewStoreScanKnowledge(bundles)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	return syntheticEmbedded{Embedded: Embedded{snapshot}, real: LoadEmbeddedForTest(t).(Embedded), digests: digests}
}

// useShippedRuleDigests puts the shipped rule's digest in each finding of a
// report made over synthetic leases. A rule digest covers the rule's lease, so
// it is the one field the synthetic leases change; every other byte is
// compared with the golden file as the scan produced it. shipped is a report
// over the embedded knowledge with the same findings. name and now are the
// clock of ageClocks the report was made at.
func useShippedRuleDigests(t *testing.T, report, shipped scanreport.Report, name, now string) {
	t.Helper()
	if err := replaceShippedRuleDigests(embeddedPack(t), report.Findings, shipped.Findings, name, now); err != nil {
		t.Fatal(err)
	}
}

// replaceShippedRuleDigests does the work of useShippedRuleDigests. The lease
// of a finding's rule is moved at the "after" clock (afterPack) and when the
// rule's entry in the shipped pack was reviewed later than the clock
// (reviewedByPack). The finding's digest must differ from the shipped one
// exactly when the lease was moved and equal it otherwise. Whether it was
// moved is read from the shipped pack, not from the code that moves it.
func replaceShippedRuleDigests(shippedPack []byte, findings, shipped []scanreport.Finding, name, now string) error {
	at, err := time.Parse(time.RFC3339, now)
	if err != nil {
		return fmt.Errorf("clock %q: %w", now, err)
	}
	var pack struct {
		Entries []struct {
			Project string `json:"project"`
			Rule    struct {
				ID       string `json:"id"`
				Evidence struct {
					ReviewedAt string `json:"reviewedAt"`
				} `json:"evidence"`
			} `json:"rule"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(shippedPack, &pack); err != nil {
		return fmt.Errorf("shipped pack: %w", err)
	}
	reviews := map[string]string{}
	for _, entry := range pack.Entries {
		if entry.Project != kubernetesSlug {
			continue
		}
		if _, dup := reviews[entry.Rule.ID]; dup {
			return fmt.Errorf("rule %s: twice in the shipped pack", entry.Rule.ID)
		}
		reviews[entry.Rule.ID] = entry.Rule.Evidence.ReviewedAt
	}
	digests := map[string]string{}
	for _, finding := range shipped {
		digests[finding.RuleID] = finding.RuleDigest
	}
	if len(findings) == 0 || len(findings) != len(digests) {
		return fmt.Errorf("%d findings over synthetic leases, %d shipped", len(findings), len(digests))
	}
	for i, finding := range findings {
		digest, ok := digests[finding.RuleID]
		if !ok {
			return fmt.Errorf("finding %s: no shipped digest to replace", finding.RuleID)
		}
		review, ok := reviews[finding.RuleID]
		if !ok {
			return fmt.Errorf("finding %s: no such Kubernetes rule in the shipped pack", finding.RuleID)
		}
		reviewed, err := time.Parse(time.RFC3339, review)
		if err != nil {
			return fmt.Errorf("finding %s: shipped reviewedAt %q: %w", finding.RuleID, review, err)
		}
		moved := name == "after" || reviewed.After(at)
		if differs := digest != finding.RuleDigest; differs != moved {
			return fmt.Errorf("finding %s: lease moved %t, but digest differs from the shipped one %t", finding.RuleID, moved, differs)
		}
		findings[i].RuleDigest = digest
	}
	return nil
}

// TestReplaceShippedRuleDigests: a digest is replaced only when it differs for
// a rule whose lease was moved; an unmoved rule's digest is already the shipped
// one. Everything else is an error.
func TestReplaceShippedRuleDigests(t *testing.T) {
	const reviewed = "2001-02-01T00:00:00Z"
	const earlier, later = "2001-01-31T23:59:59Z", "2001-02-01T00:00:01Z"
	pack := []byte(`{"entries":[` +
		`{"project":"` + kubernetesSlug + `","rule":{"id":"a","evidence":{"reviewedAt":"` + reviewed + `"}}},` +
		`{"project":"` + kubernetesSlug + `","rule":{"id":"b","evidence":{"reviewedAt":"` + reviewed + `"}}},` +
		`{"project":"` + kubernetesSlug + `","rule":{"id":"undated","evidence":{}}},` +
		`{"project":"` + otherProject + `","rule":{"id":"other","evidence":{"reviewedAt":"` + reviewed + `"}}}]}`)
	finding := func(id, digest string) scanreport.Finding {
		return scanreport.Finding{RuleID: id, RuleDigest: digest}
	}
	one := func(id, digest string) []scanreport.Finding { return []scanreport.Finding{finding(id, digest)} }
	cases := []struct {
		name              string
		pack              []byte
		findings, shipped []scanreport.Finding
		clock, now        string
		ok                bool
	}{
		{"reviewed after the clock, differs", pack, one("a", "x"), one("a", "s"), "before", earlier, true},
		{"after clock, differs", pack, one("a", "x"), one("a", "s"), "after", later, true},
		{"reviewed before the clock, equal", pack, one("a", "s"), one("a", "s"), "inside", later, true},
		{"reviewed at the clock, equal", pack, one("a", "s"), one("a", "s"), "inside", reviewed, true},
		{"reviewed after the clock, equal", pack, one("a", "s"), one("a", "s"), "before", earlier, false},
		{"after clock, equal", pack, one("a", "s"), one("a", "s"), "after", later, false},
		{"reviewed before the clock, differs", pack, one("a", "x"), one("a", "s"), "inside", later, false},
		{"reviewed at the clock, differs", pack, one("a", "x"), one("a", "s"), "inside", reviewed, false},
		{"id not in the shipped report", pack, one("a", "x"), one("b", "s"), "before", earlier, false},
		{"id not in the shipped pack", pack, one("c", "x"), one("c", "s"), "before", earlier, false},
		{"id of another project", pack, one("other", "x"), one("other", "s"), "before", earlier, false},
		{"unknown id, equal", pack, one("c", "s"), one("c", "s"), "inside", later, false},
		{"no shipped review time", pack, one("undated", "s"), one("undated", "s"), "inside", later, false},
		{"fewer findings than shipped", pack, one("a", "s"), []scanreport.Finding{finding("a", "s"), finding("b", "s")}, "inside", later, false},
		{"more findings than shipped", pack, []scanreport.Finding{finding("a", "s"), finding("b", "s")}, one("a", "s"), "inside", later, false},
		{"no findings", pack, nil, nil, "inside", later, false},
		{"second finding wrong", pack, []scanreport.Finding{finding("a", "s"), finding("b", "x")}, []scanreport.Finding{finding("a", "s"), finding("b", "s")}, "inside", later, false},
		{"bad clock", pack, one("a", "s"), one("a", "s"), "inside", "now", false},
		{"bad pack", []byte(`{`), one("a", "s"), one("a", "s"), "inside", later, false},
		{"rule twice in the pack", []byte(`{"entries":[{"project":"` + kubernetesSlug + `","rule":{"id":"a","evidence":{"reviewedAt":"` + reviewed + `"}}},{"project":"` + kubernetesSlug + `","rule":{"id":"a","evidence":{"reviewedAt":"` + reviewed + `"}}}]}`), one("a", "s"), one("a", "s"), "inside", later, false},
	}
	for _, c := range cases {
		findings := append([]scanreport.Finding(nil), c.findings...)
		err := replaceShippedRuleDigests(c.pack, findings, c.shipped, c.clock, c.now)
		if (err == nil) != c.ok {
			t.Errorf("%s: error %v, want ok %t", c.name, err, c.ok)
			continue
		}
		if c.ok && findings[0].RuleDigest != c.shipped[0].RuleDigest {
			t.Errorf("%s: digest %q, want the shipped one", c.name, findings[0].RuleDigest)
		}
	}
}

// TestScanOutputUnchangedNearExpiry: stdout in every format and the exit
// code of a scan do not depend on how close the knowledge is to its end: the
// golden files were written before the age note existed and only the clock
// they record differs between them.
func TestScanOutputUnchangedNearExpiry(t *testing.T) {
	dir, _ := files(t, map[string]string{"applyset.yaml": cronjobV1beta1})
	extensions := map[string]string{"human": "txt", "json": "json", "sarif": "sarif", "markdown": "md", "csv": "csv"}
	inDir(t, dir, func() {
		for _, clock := range ageClocks {
			knowledge := ageKnowledge(t, clock.name, clock.now)
			result := scanAt(t, knowledge, clock.now)
			if result.Exit != scanreport.ExitBlocked && result.Exit != scanreport.ExitUnknown {
				t.Fatalf("%s: exit %d", clock.name, result.Exit)
			}
			// "after" is really after an expiry: at least one rule has ended
			// and the note says so; no rule has ended at the other instants,
			// neither in the scanned knowledge nor in the whole embedded one.
			expired := expiredRules(t, knowledge, clock.now)
			said := strings.Contains(result.KnowledgeAge, "expired")
			if after := clock.name == "after"; (expired >= 1) != after || said != after {
				t.Fatalf("%s: %d expired rules, note %q", clock.name, expired, result.KnowledgeAge)
			}
			if clock.name != "after" {
				if ended := expiredRules(t, nil, clock.now); ended != 0 {
					t.Fatalf("%s: %d expired embedded rules", clock.name, ended)
				}
			}
			if knowledge != nil {
				useShippedRuleDigests(t, result.Report, scanAt(t, nil, supersedeids.ClockString()).Report, clock.name, clock.now)
			}
			for _, format := range scanreport.Formats() {
				out, err := scanreport.Render(result.Report, format, scanreport.RenderOptions{Verbose: true, ShowPasses: true})
				if err != nil {
					t.Fatal(err)
				}
				// The inside golden files record the shared clock's
				// placeholder: the two instants coincide until a renewal
				// moves the shared clock past the inside instant, which
				// itself follows the earliest end only.
				if clock.name == "inside" {
					out = bytes.ReplaceAll(out, []byte(clock.now), []byte("2001-01-01T00:00:00Z"))
				}
				golden(t, "knowledge-age-"+clock.name+"."+extensions[format], out)
			}
			golden(t, "knowledge-age-"+clock.name+".exit", []byte{byte('0' + result.Exit/10), byte('0' + result.Exit%10), '\n'})
		}
	})
}

// TestScanClockBeforeReviewStaysUnknown: the shipped knowledge decides nothing
// with a rule at a clock before that rule's review. One second earlier the
// removed CronJob is not reported by the rule and the answer is UNKNOWN naming
// the review; at the review instant the rule blocks.
//
// The shipped rules are read from a database without the upgrade-path policy:
// a policy reviewed after the rule would plan no hop at these instants and
// hide the rule's own review boundary. The shipped knowledge as a whole is
// checked before the review too.
func TestScanClockBeforeReviewStaysUnknown(t *testing.T) {
	id := supersedeids.ID("kubernetes.cronjob-v1beta1-removed.1-24-0-to-1-25-0")
	var reviewed time.Time
	editPack(t, embeddedPack(t), func(project string, rule map[string]any) bool {
		if rule["id"] == id {
			parsed, err := time.Parse(time.RFC3339, rule["evidence"].(map[string]any)["reviewedAt"].(string))
			if err != nil {
				t.Fatal(err)
			}
			reviewed = parsed
		}
		return true
	})
	if reviewed.IsZero() {
		t.Fatalf("no rule %s", id)
	}
	rules := newStoreFixture(t, storeLayouts[0])
	rules.importPack(editPack(t, embeddedPack(t), func(string, map[string]any) bool { return true }), "6")
	scanRules := func(now string) Result {
		t.Helper()
		return mustScan(t, openAt(t, rules.store, now), storeArgs([]string{"applyset.yaml"}, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3")...)
	}
	for name, manifest := range map[string]string{"removed": cronjobV1beta1, "served": cronjobV1} {
		dir, _ := files(t, map[string]string{"applyset.yaml": manifest})
		inDir(t, dir, func() {
			shipped := scanAt(t, nil, reviewed.Add(-time.Second).Format(time.RFC3339))
			if shipped.Exit != scanreport.ExitUnknown || shipped.Report.Verdict == scanreport.VerdictPass || len(shipped.Report.Findings) != 0 {
				t.Fatalf("%s shipped before the review: exit %d verdict %s findings %+v", name, shipped.Exit, shipped.Report.Verdict, shipped.Report.Findings)
			}
			result := scanRules(reviewed.Add(-time.Second).Format(time.RFC3339))
			if result.Exit != scanreport.ExitUnknown || result.Report.Verdict == scanreport.VerdictPass {
				t.Fatalf("%s before the review: exit %d verdict %s", name, result.Exit, result.Report.Verdict)
			}
			for _, finding := range result.Report.Findings {
				if finding.RuleID == id {
					t.Fatalf("%s before the review: finding %+v", name, finding)
				}
			}
			named := false
			for _, gap := range result.Report.Gaps {
				named = named || gap.Reason == scanreport.ReasonEvidenceExpired && strings.Contains(gap.Detail, id) && strings.Contains(gap.Detail, "clock_before_review")
			}
			if !named {
				t.Fatalf("%s before the review: gaps %+v", name, result.Report.Gaps)
			}
		})
	}
	dir, _ := files(t, map[string]string{"applyset.yaml": cronjobV1beta1})
	inDir(t, dir, func() {
		result := scanRules(reviewed.Format(time.RFC3339))
		if result.Exit != scanreport.ExitBlocked || len(result.Report.Findings) != 1 || result.Report.Findings[0].RuleID != id {
			t.Fatalf("at the review: exit %d findings %+v", result.Exit, result.Report.Findings)
		}
	})
}
