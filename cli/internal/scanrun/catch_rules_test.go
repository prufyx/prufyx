// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfknowledge"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// The rules in testdata/catch-rules are candidates: they are not part of the
// shipped knowledge. Each is added to a copy of the embedded pack, signed with
// a test key and scanned, so that what it blocks and what it leaves alone is
// proven through the program before it is put forward.

// packWithCandidate is the embedded pack with the candidate entry added, or put
// in place of the entry of the same rule id.
func packWithCandidate(t *testing.T, ruleID string) []byte {
	t.Helper()
	candidate, err := os.ReadFile(filepath.Join("testdata", "catch-rules", ruleID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var pack map[string]json.RawMessage
	if err := json.Unmarshal(embeddedPack(t), &pack); err != nil {
		t.Fatal(err)
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(pack["entries"], &entries); err != nil {
		t.Fatal(err)
	}
	// A pack with an entry of a community project states its own schema level.
	var owner struct {
		Project string `json:"project"`
	}
	if err := json.Unmarshal(candidate, &owner); err != nil {
		t.Fatal(err)
	}
	if isCommunity(owner.Project) {
		pack["schema"] = json.RawMessage(`"prufyx.io/cncf-source-rule-pack/v1alpha12"`)
	}
	// The pack holds its entries in rule id order.
	at, replaced := len(entries), false
	for i, entry := range entries {
		var head struct {
			Rule struct {
				ID string `json:"id"`
			} `json:"rule"`
		}
		if err := json.Unmarshal(entry, &head); err != nil {
			t.Fatal(err)
		}
		if head.Rule.ID >= ruleID {
			at, replaced = i, head.Rule.ID == ruleID
			break
		}
	}
	if replaced {
		entries[at] = candidate
	} else {
		entries = slices.Insert(entries, at, json.RawMessage(candidate))
	}
	if pack["entries"], err = json.Marshal(entries); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func catchObject(apiVersion, kind string) string {
	return "apiVersion: " + apiVersion + "\nkind: " + kind + "\nmetadata:\n  name: sample\n  namespace: default\nspec: {}\n"
}

type catchCase struct {
	name, apiVersion, kind, from, to string
	blocked                          bool
}

// checkCandidate scans every case with the candidate added to the knowledge,
// and every blocked case with the shipped knowledge, which must not block it.
func checkCandidate(t *testing.T, slug, ruleID string, cases []catchCase) {
	t.Helper()
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	open := func(pack []byte) *Store {
		fixture := newStoreFixture(t, cncfknowledge.LayoutPerProject, slug)
		fixture.importPack(pack, "5")
		opened, err := OpenStore(fixture.store, []string{slug})
		if err != nil {
			t.Fatal(err)
		}
		moved := *opened
		moved.info.EvaluatedAt = now
		return &moved
	}
	with, shipped := open(packWithCandidate(t, ruleID)), open(embeddedPack(t))
	run := func(knowledge Knowledge, c catchCase) Result {
		_, paths := files(t, map[string]string{"object.yaml": catchObject(c.apiVersion, c.kind)})
		return mustScan(t, knowledge, append(append([]string{}, paths...), "--resource-scope-complete", "--target-api-apply-required",
			"--distribution", "official_upstream", "--from", slug+"="+c.from, "--to", slug+"="+c.to)...)
	}
	found := func(result Result) bool {
		for _, finding := range result.Report.Findings {
			if finding.RuleID == ruleID {
				return true
			}
		}
		return false
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			result := run(with, c)
			if c.blocked {
				if result.Exit != scanreport.ExitBlocked || result.Report.Verdict != scanreport.VerdictBlocked || !found(result) {
					t.Fatalf("not blocked: exit %d\n%s", result.Exit, scanreport.Human(result.Report, scanreport.HumanOptions{}))
				}
				before := run(shipped, c)
				if before.Exit != scanreport.ExitUnknown || found(before) || len(before.Report.Findings) != 0 {
					t.Fatalf("shipped knowledge: exit %d findings %+v", before.Exit, before.Report.Findings)
				}
				return
			}
			// A rule that applies and finds nothing is a claim the shipped
			// knowledge does not make; it is logged so it is never unseen.
			t.Logf("pass claims: %d, shipped knowledge %d", len(result.Report.Passes), len(run(shipped, c).Report.Passes))
			if result.Exit != scanreport.ExitUnknown || result.Report.Verdict != scanreport.VerdictUnknown || len(result.Report.Findings) != 0 {
				t.Fatalf("exit %d verdict %s\n%s", result.Exit, result.Report.Verdict, scanreport.Human(result.Report, scanreport.HumanOptions{}))
			}
			if human := string(scanreport.Human(result.Report, scanreport.HumanOptions{})); strings.Contains(human, "PASS within") {
				t.Fatalf("a scoped pass:\n%s", human)
			}
		})
	}
}

func TestCatchRuleCiliumNodeConfig(t *testing.T) {
	const removed, kept, kind = "cilium.io/v2alpha1", "cilium.io/v2", "CiliumNodeConfig"
	checkCandidate(t, "cilium", "cilium.crd-version-removal.ciliumnodeconfigs-cilium-io.1-19-0-to-1-20-0", []catchCase{
		{"old version across the removal", removed, kind, "1.19.12", "1.20.0", true},
		{"first releases", removed, kind, "1.19.0", "1.20.2", true},
		{"served version", kept, kind, "1.19.12", "1.20.0", false},
		{"another kind of the old version", removed, "CiliumPodIPPool", "1.19.12", "1.20.0", false},
		{"the release line before", removed, kind, "1.18.5", "1.19.0", false},
		{"inside one line", removed, kind, "1.19.0", "1.19.12", false},
		{"already past the removal", removed, kind, "1.20.0", "1.20.2", false},
	})
}

func TestCatchRuleDynatraceDynaKube(t *testing.T) {
	const removed, kept, kind = "dynatrace.com/v1beta4", "dynatrace.com/v1beta6", "DynaKube"
	checkCandidate(t, "dynatrace-operator", "dynatrace-operator.crd-version-removal.dynakubes-dynatrace-com.1-9-0-to-1-10-0", []catchCase{
		{"old version across the removal", removed, kind, "1.9.2", "1.10.4", true},
		{"served version", kept, kind, "1.9.2", "1.10.4", false},
		{"another kind of the old version", removed, "EdgeConnect", "1.9.2", "1.10.4", false},
		{"the release line before", removed, kind, "1.8.1", "1.9.2", false},
		{"inside one line", removed, kind, "1.10.0", "1.10.4", false},
	})
}

func TestCatchRuleKueueV1beta1(t *testing.T) {
	const removed, kept = "kueue.x-k8s.io/v1beta1", "kueue.x-k8s.io/v1beta2"
	checkCandidate(t, "kueue", "kueue.v1beta1-not-served.0-19-16-to-0-20-11", []catchCase{
		{"the reviewed pair", removed, "ClusterQueue", "0.19.16", "0.20.11", true},
		{"the second kind", removed, "LocalQueue", "0.19.16", "0.20.11", true},
		{"served version", kept, "ClusterQueue", "0.19.16", "0.20.11", false},
		{"a kind the rule does not name", removed, "Workload", "0.19.16", "0.20.11", false},
		{"a pair nobody reviewed", removed, "ClusterQueue", "0.18.0", "0.19.16", false},
	})
}

func TestCatchRuleMetalLBAddressPoolLaterTarget(t *testing.T) {
	const removed, kind = "metallb.io/v1beta1", "AddressPool"
	checkCandidate(t, "metallb", "metallb.addresspool-removed.0-13-12-to-0-16-2", []catchCase{
		{"the reviewed pair", removed, kind, "0.13.12", "0.16.2", true},
		{"the replacement object", removed, "IPAddressPool", "0.13.12", "0.16.2", false},
		{"another start", removed, kind, "0.14.9", "0.16.2", false},
	})
}

func TestCatchRuleMetalLBAddressPool(t *testing.T) {
	const removed, kind = "metallb.io/v1beta1", "AddressPool"
	checkCandidate(t, "metallb", "metallb.addresspool-removed.0-13-12-to-0-14-9", []catchCase{
		{"the reviewed pair", removed, kind, "0.13.12", "0.14.9", true},
		{"first version of the object", "metallb.io/v1alpha1", kind, "0.13.12", "0.14.9", true},
		{"the replacement object", removed, "IPAddressPool", "0.13.12", "0.14.9", false},
		{"a pair nobody reviewed", removed, kind, "0.13.12", "0.14.0", false},
		{"another pair past the removal", removed, kind, "0.14.9", "0.15.3", false},
	})
}
