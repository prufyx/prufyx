// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const (
	rookDeepFile = "rook-upgrade-guide-predicates-1-16-0-to-1-21-0.json"
	rookDeepPurl = "pkg:github/rook/rook"
	rookDeepPath = "/Documentation/Upgrade/rook-upgrade.md"

	rookDeepRev117 = "45977257a85740470f63aafb39947448d13de33e"
	rookDeepRev119 = "4f33c4d6926d6d39f1582ddcfbdfc23cc923de82"
	rookDeepRev120 = "51bca7e46d7557031dde89c900483e6c0681ce23"
	rookDeepRev121 = "f190ca3b45f131da03641741e9e03b2584cd7d5e"

	rookDeepDig117 = "478a573b90db3292a0a255e8ec2ead28beebd078d0146c016f415f5e924f75e9"
	rookDeepDig119 = "eb21b8748d9aef9433bb1939d5732642f06cb4817e9bcfc48fc9963ff47133f2"
	rookDeepDig120 = "14b4b94f88eff9232455b3aaaaad352b95f2c273330ff8838948c143ed2875d8"
	rookDeepDig121 = "bfad18a92db1c36a3c9316204ecf7654762678f3d496fe4c44dcf059f99add89"

	rookDeepLookup = "BLOCKED is a reason to look, not proof"
)

// rookDeepRule is one candidate rule: an optional guard fact read with the
// value true, and one condition fact whose blockValue blocks.
type rookDeepRule struct {
	id, guard, fact string
	blockValue      bool

	from, to, prevFrom, prevTo, nextFrom, nextTo, skipTo string

	rev, dig, quote string
	start, end      int
}

var rookDeepRules = []rookDeepRule{
	{
		id: "rook.kafka-mechanism-via-opaquedata-removed.1-16-0-to-1-17-0", fact: "component.rook.bucket_topic_kafka_mechanism_in_opaque_data", blockValue: true,
		from: "1.16.0", to: "1.17.0", prevFrom: "1.15.0", prevTo: "1.16.0", nextFrom: "1.17.0", nextTo: "1.18.0", skipTo: "1.18.0",
		rev: rookDeepRev117, dig: rookDeepDig117, start: 74, end: 80,
		quote: "`&mechanism=<auth type>` via `opaqueData` is no longer possible.",
	},
	{
		id: "rook.undeclared-s3-credentials-purged.1-16-0-to-1-17-0", fact: "component.rook.object_store_user_has_undeclared_s3_credentials", blockValue: true,
		from: "1.16.0", to: "1.17.0", prevFrom: "1.15.0", prevTo: "1.16.0", nextFrom: "1.17.0", nextTo: "1.18.0", skipTo: "1.18.0",
		rev: rookDeepRev117, dig: rookDeepDig117, start: 58, end: 64,
		quote: "S3 users provisioned via CephObjectStoreUser resources no longer allow multiple credentials to",
	},
	{
		id: "rook.ceph-v18-below-minimum.1-18-0-to-1-19-0", fact: "component.rook.ceph_image_older_than_19_2_0", blockValue: true,
		from: "1.18.0", to: "1.19.0", prevFrom: "1.17.0", prevTo: "1.18.0", nextFrom: "1.19.0", nextTo: "1.20.0", skipTo: "1.20.0",
		rev: rookDeepRev119, dig: rookDeepDig119, start: 60, end: 61,
		quote: "The minimum supported Ceph version is v19.2.0.",
	},
	{
		id: "rook.helm-cluster-values-ceph-version-conflict.1-18-0-to-1-19-0", fact: "component.rook.helm_cluster_values_set_ceph_version", blockValue: true,
		from: "1.18.0", to: "1.19.0", prevFrom: "1.17.0", prevTo: "1.18.0", nextFrom: "1.19.0", nextTo: "1.20.0", skipTo: "1.20.0",
		rev: rookDeepRev119, dig: rookDeepDig119, start: 67, end: 70,
		quote: "section from the `cephClusterSpec`, to avoid a conflict with the new settings.",
	},
	{
		id: "rook.filesystem-active-standby-false-removes-standby.1-18-0-to-1-19-0", fact: "component.rook.filesystem_active_standby_false", blockValue: true,
		from: "1.18.0", to: "1.19.0", prevFrom: "1.17.0", prevTo: "1.18.0", nextFrom: "1.19.0", nextTo: "1.20.0", skipTo: "1.20.0",
		rev: rookDeepRev119, dig: rookDeepDig119, start: 63, end: 65,
		quote: "When set to `false`, the standby MDS daemon deployment will be scaled down and removed,",
	},
	{
		id: "rook.csi-settings-in-operator-config-must-migrate.1-19-0-to-1-20-0", fact: "component.rook.csi_settings_in_operator_config", blockValue: true,
		from: "1.19.0", to: "1.20.0", prevFrom: "1.18.0", prevTo: "1.19.0", nextFrom: "1.20.0", nextTo: "1.21.0", skipTo: "1.21.0",
		rev: rookDeepRev120, dig: rookDeepDig120, start: 39, end: 42,
		quote: "ConfigMap must be migrated to the ceph-csi-operator resources.",
	},
	{
		id: "rook.msgr2-required-needs-kernel-5-11.1-20-0-to-1-21-0", guard: "component.rook.node_kernel_older_than_5_11", fact: "component.rook.require_msgr2_disabled", blockValue: false,
		from: "1.20.0", to: "1.21.0", prevFrom: "1.19.0", prevTo: "1.20.0", nextFrom: "1.21.0", nextTo: "1.22.0", skipTo: "1.22.0",
		rev: rookDeepRev121, dig: rookDeepDig121, start: 41, end: 44,
		quote: "Msgrv2 requires the 5.11 kernel. If you have an older kernel, disable the msgrv2 protocol",
	},
}

// rookDeepNearMiss is one input that must stay unresolved. A nil pointer
// leaves that fact out of the declaration.
type rookDeepNearMiss struct {
	name, side, from, to string
	guard, value         *bool
}

// rookDeepStatus evaluates one rule. A guard is declared only when the rule has one.
func rookDeepStatus(t *testing.T, r rookDeepRule, side, from, to string, guard, value *bool) string {
	t.Helper()
	var parts []string
	if guard != nil && r.guard != "" {
		parts = append(parts, depthBool(r.guard, *guard))
	}
	if value != nil {
		parts = append(parts, depthBool(r.fact, *value))
	}
	facts := depthFacts(parts...)
	cur := depthSide(depthComponent{rookDeepPurl, from, ""})
	prop := depthSide(depthComponent{rookDeepPurl, to, facts})
	if side == "current" {
		cur = depthSide(depthComponent{rookDeepPurl, from, facts})
		prop = depthSide(depthComponent{rookDeepPurl, to, ""})
	}
	return depthEngine(t, depthEntry(t, rookDeepFile, r.id), cur, prop).Status
}

func TestRookDeepCandidateValidates(t *testing.T) { depthValidates(t, rookDeepFile) }

func TestRookDeepRulesPositiveBlocked(t *testing.T) {
	yes := true
	for _, r := range rookDeepRules {
		block := r.blockValue
		if got := rookDeepStatus(t, r, "proposed", r.from, r.to, &yes, &block); got != "BLOCKED" {
			t.Fatalf("%s: status=%s", r.id, got)
		}
	}
}

func TestRookDeepRulesNegativePass(t *testing.T) {
	yes := true
	for _, r := range rookDeepRules {
		ok := !r.blockValue
		if got := rookDeepStatus(t, r, "proposed", r.from, r.to, &yes, &ok); got != "PASS" {
			t.Fatalf("%s: status=%s", r.id, got)
		}
	}
}

// Near misses: none of these may be read as a block or as a pass.
func TestRookDeepRulesNearMissesStayUnresolved(t *testing.T) {
	yes, no := true, false
	for _, r := range rookDeepRules {
		block, ok := r.blockValue, !r.blockValue
		cases := []rookDeepNearMiss{
			{"previous hop, blocking value", "proposed", r.prevFrom, r.prevTo, &yes, &block},
			{"previous hop, negative value", "proposed", r.prevFrom, r.prevTo, &yes, &ok},
			{"next hop, blocking value", "proposed", r.nextFrom, r.nextTo, &yes, &block},
			{"next hop, negative value", "proposed", r.nextFrom, r.nextTo, &yes, &ok},
			{"skipped hop, blocking value", "proposed", r.from, r.skipTo, &yes, &block},
			{"skipped hop, negative value", "proposed", r.from, r.skipTo, &yes, &ok},
			{"target patch, blocking value", "proposed", r.from, depthPatch(r.to), &yes, &block},
			{"target patch, negative value", "proposed", r.from, depthPatch(r.to), &yes, &ok},
			{"source patch, blocking value", "proposed", depthPatch(r.from), r.to, &yes, &block},
			{"source patch, negative value", "proposed", depthPatch(r.from), r.to, &yes, &ok},
			{"condition fact missing", "proposed", r.from, r.to, &yes, nil},
			{"facts only on the current side, blocking value", "current", r.from, r.to, &yes, &block},
			{"facts only on the current side, negative value", "current", r.from, r.to, &yes, &ok},
		}
		if r.guard != "" {
			cases = append(cases,
				rookDeepNearMiss{"guard false, blocking value", "proposed", r.from, r.to, &no, &block},
				rookDeepNearMiss{"guard false, negative value", "proposed", r.from, r.to, &no, &ok},
				rookDeepNearMiss{"guard missing, blocking value", "proposed", r.from, r.to, nil, &block},
				rookDeepNearMiss{"guard missing, negative value", "proposed", r.from, r.to, nil, &ok},
				rookDeepNearMiss{"guard only", "proposed", r.from, r.to, &yes, nil},
			)
		}
		for _, tc := range cases {
			if got := rookDeepStatus(t, r, tc.side, tc.from, tc.to, tc.guard, tc.value); got == "BLOCKED" || got == "PASS" {
				t.Fatalf("%s %s: status=%s", r.id, tc.name, got)
			}
		}
	}
}

// A declared fact of the wrong kind of state is never read as a value.
func TestRookDeepRulesUnsupportedFactStaysUnresolved(t *testing.T) {
	for _, r := range rookDeepRules {
		unsupported := func(id string) string { return `{"id":"` + id + `","state":"unsupported"}` }
		sets := []string{depthFacts(unsupported(r.fact))}
		if r.guard != "" {
			sets = append(sets,
				depthFacts(depthBool(r.guard, true), unsupported(r.fact)),
				depthFacts(unsupported(r.guard), depthBool(r.fact, r.blockValue)),
				depthFacts(unsupported(r.guard), depthBool(r.fact, !r.blockValue)),
			)
		}
		for _, facts := range sets {
			cur := depthSide(depthComponent{rookDeepPurl, r.from, ""})
			prop := depthSide(depthComponent{rookDeepPurl, r.to, facts})
			if got := depthEngine(t, depthEntry(t, rookDeepFile, r.id), cur, prop).Status; got == "BLOCKED" || got == "PASS" {
				t.Fatalf("%s: status=%s", r.id, got)
			}
		}
	}
}

func TestRookDeepCandidateEvidenceAndWording(t *testing.T) {
	pins := map[string][]string{}
	quotes := map[string]string{}
	for _, r := range rookDeepRules {
		pins[r.id] = []string{r.rev, r.dig}
		quotes[r.id] = r.quote
	}
	depthWording(t, rookDeepFile, pins, quotes)
}

// Where the effect depends on state the engine does not see, the text says
// that BLOCKED is a reason to look and that the engine reads only the declared
// input; the cited file is named as a file of the Rook repository read at the
// release tag of the target.
func TestRookDeepScopeStatements(t *testing.T) {
	for _, r := range rookDeepRules {
		entry := depthEntry(t, rookDeepFile, r.id)
		for _, want := range []string{rookDeepLookup, "the engine does not read the cluster", "in the Rook repository", "the target of this hop", "revision " + r.rev[:8]} {
			if !strings.Contains(entry.Description, want) {
				t.Fatalf("%s: description lost %q", r.id, want)
			}
		}
	}
	// Behavior notes with no stated failure say so.
	for _, r := range rookDeepRules {
		if strings.Contains(r.id, "active-standby") && !strings.Contains(depthEntry(t, rookDeepFile, r.id).Description, "the note states no failure") {
			t.Fatalf("%s: lost the no-stated-failure statement", r.id)
		}
	}
}

// The next action tells the reader to check, and names the target.
func TestRookDeepNextActionsCheckAndNameTheTarget(t *testing.T) {
	for _, r := range rookDeepRules {
		entry := depthEntry(t, rookDeepFile, r.id)
		var body struct {
			NextAction string `json:"nextAction"`
		}
		if err := json.Unmarshal(entry.Rule, &body); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(body.NextAction, "Before upgrading to Rook "+r.to+", check ") {
			t.Fatalf("%s: nextAction %q", r.id, body.NextAction)
		}
	}
}

// Each guarded rule defines its guard from the cited text only: the guard fact
// is a proposed bool fact of the component and the rule applies only when it
// is true. Only the msgrv2 rule carries a guard.
func TestRookDeepGuardsAreDeclaredFacts(t *testing.T) {
	for _, r := range rookDeepRules {
		entry := depthEntry(t, rookDeepFile, r.id)
		var body struct {
			AppliesWhen []struct {
				Side      string `json:"side"`
				Component string `json:"component"`
				FactID    string `json:"factId"`
				BoolValue bool   `json:"boolValue"`
			} `json:"appliesWhen"`
		}
		if err := json.Unmarshal(entry.Rule, &body); err != nil {
			t.Fatal(err)
		}
		if r.guard == "" {
			if len(body.AppliesWhen) != 0 || len(entry.RequiredFacts) != 1 {
				t.Fatalf("%s: unguarded rule carries a guard or extra facts", r.id)
			}
			continue
		}
		if len(body.AppliesWhen) != 1 || len(entry.RequiredFacts) != 2 {
			t.Fatalf("%s: guarded rule has %d guards and %d facts", r.id, len(body.AppliesWhen), len(entry.RequiredFacts))
		}
		g := body.AppliesWhen[0]
		if g.Side != "proposed" || g.Component != rookDeepPurl || g.FactID != r.guard || !g.BoolValue {
			t.Fatalf("%s: guard %+v", r.id, g)
		}
		if !strings.Contains(entry.Description, "The guard fact selects the nodes the guide names") {
			t.Fatalf("%s: description lost the guard statement", r.id)
		}
	}
}

// Each rule names its hop exactly, reads proposed-side bool facts of its own
// component, lists its sources in strictly ascending byte order of id, and
// cites the pinned upgrade guide of the Rook repository only, with the
// reviewed line range and whole-file digest.
func TestRookDeepRulesNameTheirHopFactsAndSortedSources(t *testing.T) {
	_, entries := depthEntries(t, rookDeepFile)
	if len(entries) != len(rookDeepRules) {
		t.Fatalf("entries=%d rules=%d", len(entries), len(rookDeepRules))
	}
	for _, r := range rookDeepRules {
		entry := depthEntry(t, rookDeepFile, r.id)
		var body struct {
			Subject struct {
				Component string `json:"component"`
				From      string `json:"from"`
				To        string `json:"to"`
			} `json:"subject"`
			Evidence struct {
				Sources []struct {
					ID        string `json:"id"`
					URL       string `json:"url"`
					Revision  string `json:"revision"`
					Digest    string `json:"contentDigest"`
					StartLine int    `json:"startLine"`
					EndLine   int    `json:"endLine"`
				} `json:"sources"`
			} `json:"evidence"`
		}
		if err := json.Unmarshal(entry.Rule, &body); err != nil {
			t.Fatal(err)
		}
		hop := strings.ReplaceAll(r.from, ".", "-") + "-to-" + strings.ReplaceAll(r.to, ".", "-")
		if body.Subject.Component != rookDeepPurl || body.Subject.From != r.from || body.Subject.To != r.to || !strings.HasSuffix(r.id, hop) {
			t.Fatalf("%s: subject %+v", r.id, body.Subject)
		}
		for _, fact := range entry.RequiredFacts {
			if fact.Side != "proposed" || fact.Type != "bool" || fact.Component != rookDeepPurl {
				t.Fatalf("%s: fact %s is not a proposed bool fact of the component", r.id, fact.ID)
			}
		}
		if n := len(body.Evidence.Sources); n < 1 || n > 8 {
			t.Fatalf("%s: %d sources", r.id, n)
		}
		for i, source := range body.Evidence.Sources {
			if i > 0 && bytes.Compare([]byte(body.Evidence.Sources[i-1].ID), []byte(source.ID)) >= 0 {
				t.Fatalf("%s: sources are not in strictly ascending id order at %s", r.id, source.ID)
			}
			if source.Revision != r.rev || source.URL != "https://github.com/rook/rook/blob/"+r.rev+rookDeepPath {
				t.Fatalf("%s: source %s is not pinned", r.id, source.URL)
			}
			if source.Digest != "sha256:"+r.dig {
				t.Fatalf("%s: source %s digest %q", r.id, source.ID, source.Digest)
			}
			if source.StartLine != r.start || source.EndLine != r.end {
				t.Fatalf("%s: source lines %d-%d", r.id, source.StartLine, source.EndLine)
			}
		}
	}
}

// Every rule file entry is one of the table: a new rule needs a new row.
func TestRookDeepRuleIDsAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range rookDeepRules {
		if seen[r.id] {
			t.Fatalf("duplicate rule id %s", r.id)
		}
		seen[r.id] = true
	}
}

func TestRookDeepCandidateCarriesNoVendorOrModelName(t *testing.T) {
	depthNoDeniedNames(t, rookDeepFile)
}
