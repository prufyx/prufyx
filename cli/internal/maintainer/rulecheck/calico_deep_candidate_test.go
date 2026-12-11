// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const (
	calicoDeepFile = "calico-upgrade-notes-predicates-3-30-0-to-3-33-0.json"
	calicoDeepPurl = "pkg:github/projectcalico/calico"
	calicoDeepRev  = "f0b89594a74064051ad5e93c77caac0e72aa66fc"

	calicoDeepDigRn31 = "aefab20128e49b74dab26225ffecaf8c01973b58fa6513491e5935c39cfbf031"
	calicoDeepDigRn32 = "246b4e6bcf2d47a11ada05e5b04ecea480ef37fe08179575534a9e53946906f6"
	calicoDeepDigRn33 = "52f846ae382b3c2e3c1554e70dbe4d8e5b2f2971cfc29484a935a658ecfadc53"
	calicoDeepDigUn33 = "2df6348366297e4b693d76a1e3433dff79d9973366b10011d1d70382013e9ae0"

	calicoDeepID1  = "calico.kubelet-volume-path-moved-in-helm-values.3-30-0-to-3-31-0"
	calicoDeepID2  = "calico.adminnetworkpolicy-no-longer-enforced.3-31-0-to-3-32-0"
	calicoDeepID3  = "calico.allow-tigera-tier-renamed.3-31-0-to-3-32-0"
	calicoDeepID4  = "calico.replaced-component-images-not-published.3-32-0-to-3-33-0"
	calicoDeepID5  = "calico.merged-gateways-unsupported.3-32-0-to-3-33-0"
	calicoDeepID6  = "calico.tigera-gateway-namespace-pin-stops-matching.3-32-0-to-3-33-0"
	calicoDeepID7  = "calico.httproute-session-persistence-idle-timeout-removed.3-32-0-to-3-33-0"
	calicoDeepID8  = "calico.clienttrafficpolicy-empty-client-ip-detection-rejected.3-32-0-to-3-33-0"
	calicoDeepID9  = "calico.overlapping-ip-pools-rejected.3-32-0-to-3-33-0"
	calicoDeepID10 = "calico.fips-mode-removed.3-32-0-to-3-33-0"
	calicoDeepID11 = "calico.ip-addrs-annotation-pool-without-workload-use.3-32-0-to-3-33-0"

	calicoDeepFact1  = "component.calico.helm_top_level_kubelet_volume_path_set"
	calicoDeepFact2  = "component.calico.admin_network_policy_declared"
	calicoDeepFact3  = "component.calico.allow_tigera_tier_referenced"
	calicoDeepFact4  = "component.calico.replaced_component_image_pinned"
	calicoDeepFact5  = "component.calico.ingress_gateway_merge_gateways_enabled"
	calicoDeepFact6  = "component.calico.tigera_gateway_namespace_pinned"
	calicoDeepFact7  = "component.calico.httproute_session_persistence_idle_timeout_set"
	calicoDeepFact8  = "component.calico.client_traffic_policy_empty_client_ip_detection_set"
	calicoDeepFact9  = "component.calico.overlapping_ip_pool_cidrs_declared"
	calicoDeepFact10 = "component.calico.installation_fips_mode_enabled"
	calicoDeepFact11 = "component.calico.ip_addrs_annotation_pool_lacks_workload_use"
)

// calicoDeepRules is one table of candidate rules: each reads one caller-declared
// bool fact on the proposed side, with no guard, and blocks on true.
var calicoDeepRules = []depthSingleRule{
	{file: calicoDeepFile, purl: calicoDeepPurl, id: calicoDeepID1, fact: calicoDeepFact1, from: "3.30.0", to: "3.31.0", prevFrom: "3.29.0", prevTo: "3.30.0", nextFrom: "3.31.0", nextTo: "3.32.0", skipTo: "3.32.0"},
	{file: calicoDeepFile, purl: calicoDeepPurl, id: calicoDeepID2, fact: calicoDeepFact2, from: "3.31.0", to: "3.32.0", prevFrom: "3.30.0", prevTo: "3.31.0", nextFrom: "3.32.0", nextTo: "3.33.0", skipTo: "3.33.0"},
	{file: calicoDeepFile, purl: calicoDeepPurl, id: calicoDeepID3, fact: calicoDeepFact3, from: "3.31.0", to: "3.32.0", prevFrom: "3.30.0", prevTo: "3.31.0", nextFrom: "3.32.0", nextTo: "3.33.0", skipTo: "3.33.0"},
	{file: calicoDeepFile, purl: calicoDeepPurl, id: calicoDeepID4, fact: calicoDeepFact4, from: "3.32.0", to: "3.33.0", prevFrom: "3.31.0", prevTo: "3.32.0", nextFrom: "3.33.0", nextTo: "3.34.0", skipTo: "3.34.0"},
	{file: calicoDeepFile, purl: calicoDeepPurl, id: calicoDeepID5, fact: calicoDeepFact5, from: "3.32.0", to: "3.33.0", prevFrom: "3.31.0", prevTo: "3.32.0", nextFrom: "3.33.0", nextTo: "3.34.0", skipTo: "3.34.0"},
	{file: calicoDeepFile, purl: calicoDeepPurl, id: calicoDeepID6, fact: calicoDeepFact6, from: "3.32.0", to: "3.33.0", prevFrom: "3.31.0", prevTo: "3.32.0", nextFrom: "3.33.0", nextTo: "3.34.0", skipTo: "3.34.0"},
	{file: calicoDeepFile, purl: calicoDeepPurl, id: calicoDeepID7, fact: calicoDeepFact7, from: "3.32.0", to: "3.33.0", prevFrom: "3.31.0", prevTo: "3.32.0", nextFrom: "3.33.0", nextTo: "3.34.0", skipTo: "3.34.0"},
	{file: calicoDeepFile, purl: calicoDeepPurl, id: calicoDeepID8, fact: calicoDeepFact8, from: "3.32.0", to: "3.33.0", prevFrom: "3.31.0", prevTo: "3.32.0", nextFrom: "3.33.0", nextTo: "3.34.0", skipTo: "3.34.0"},
	{file: calicoDeepFile, purl: calicoDeepPurl, id: calicoDeepID9, fact: calicoDeepFact9, from: "3.32.0", to: "3.33.0", prevFrom: "3.31.0", prevTo: "3.32.0", nextFrom: "3.33.0", nextTo: "3.34.0", skipTo: "3.34.0"},
	{file: calicoDeepFile, purl: calicoDeepPurl, id: calicoDeepID10, fact: calicoDeepFact10, from: "3.32.0", to: "3.33.0", prevFrom: "3.31.0", prevTo: "3.32.0", nextFrom: "3.33.0", nextTo: "3.34.0", skipTo: "3.34.0"},
	{file: calicoDeepFile, purl: calicoDeepPurl, id: calicoDeepID11, fact: calicoDeepFact11, from: "3.32.0", to: "3.33.0", prevFrom: "3.31.0", prevTo: "3.32.0", nextFrom: "3.33.0", nextTo: "3.34.0", skipTo: "3.34.0"},
}

func TestCalicoDeepCandidateValidates(t *testing.T) { depthValidates(t, calicoDeepFile) }

func TestCalicoDeepRulesPositiveBlocked(t *testing.T) { depthSinglePositive(t, calicoDeepRules) }

func TestCalicoDeepRulesNegativePass(t *testing.T) { depthSingleNegative(t, calicoDeepRules) }

// Near misses: none of these may be read as a block or as a pass.
func TestCalicoDeepRulesNearMissesStayUnresolved(t *testing.T) {
	depthSingleNearMisses(t, calicoDeepRules)
}

// A declared fact of the wrong kind of state is never read as a value.
func TestCalicoDeepRulesUnsupportedFactStaysUnresolved(t *testing.T) {
	depthSingleUnsupported(t, calicoDeepRules)
}

func TestCalicoDeepCandidateEvidenceAndWording(t *testing.T) {
	depthWording(t, calicoDeepFile,
		map[string][]string{
			calicoDeepID1:  {calicoDeepRev, calicoDeepDigRn31},
			calicoDeepID2:  {calicoDeepRev, calicoDeepDigRn32, calicoDeepDigUn33},
			calicoDeepID3:  {calicoDeepRev, calicoDeepDigRn32},
			calicoDeepID4:  {calicoDeepRev, calicoDeepDigUn33},
			calicoDeepID5:  {calicoDeepRev, calicoDeepDigUn33},
			calicoDeepID6:  {calicoDeepRev, calicoDeepDigUn33},
			calicoDeepID7:  {calicoDeepRev, calicoDeepDigUn33},
			calicoDeepID8:  {calicoDeepRev, calicoDeepDigUn33},
			calicoDeepID9:  {calicoDeepRev, calicoDeepDigUn33},
			calicoDeepID10: {calicoDeepRev, calicoDeepDigUn33},
			calicoDeepID11: {calicoDeepRev, calicoDeepDigRn33},
		},
		map[string]string{
			calicoDeepID1:  "kubeletVolumePath has been moved to the `installation` section of Helm chart values.yaml",
			calicoDeepID2:  "These resources must be removed or replaced by ClusterNetworkPolicy before upgrade, since Calico v3.32 and newer won't enforce them.",
			calicoDeepID3:  "The Tier allow-tigera has been renamed to calico-system.",
			calicoDeepID4:  "a mirror or a pinned reference to any of them fails to pull after the upgrade",
			calicoDeepID5:  "Merged gateways (`mergeGateways: true`) are no longer supported, so each gateway gets its own load balancer.",
			calicoDeepID6:  "Existing proxies move out of the `tigera-gateway` namespace",
			calicoDeepID7:  "Gateway API v1.6 removes `sessionPersistence.idleTimeout` from `HTTPRoute`",
			calicoDeepID8:  "Envoy Gateway v1.9 rejects an empty `clientIPDetection` in `ClientTrafficPolicy`",
			calicoDeepID9:  "Creating or updating an IP pool is now rejected when its CIDR overlaps an existing pool.",
			calicoDeepID10: "leaving it set to `Enabled` marks the installation degraded after the upgrade",
			calicoDeepID11: "requesting an IP from a pool that does not permit workload use fails instead of allocating from it",
		})
}

// The text says that BLOCKED is a reason to look and that the engine reads
// only the declared input.
func TestCalicoDeepScopeStatements(t *testing.T) {
	for _, r := range calicoDeepRules {
		entry := depthEntry(t, calicoDeepFile, r.id)
		if !strings.Contains(entry.Description, "BLOCKED is a reason to look, not proof") {
			t.Fatalf("%s: description lost the scope statement", r.id)
		}
		if !strings.Contains(entry.Description, "the engine does not read the cluster") {
			t.Fatalf("%s: description lost the declared-input statement", r.id)
		}
	}
}

// Each rule names its hop exactly, reads one proposed-side bool fact of its own
// component, lists its sources in strictly ascending byte order of id, and
// cites pinned files of the upstream repository only.
func TestCalicoDeepRulesNameTheirHopFactsAndSortedSources(t *testing.T) {
	_, entries := depthEntries(t, calicoDeepFile)
	if len(entries) != len(calicoDeepRules) {
		t.Fatalf("entries=%d rules=%d", len(entries), len(calicoDeepRules))
	}
	for _, r := range calicoDeepRules {
		entry := depthEntry(t, calicoDeepFile, r.id)
		var body struct {
			Subject struct {
				Component string `json:"component"`
				From      string `json:"from"`
				To        string `json:"to"`
			} `json:"subject"`
			Evidence struct {
				Sources []struct {
					ID       string `json:"id"`
					URL      string `json:"url"`
					Revision string `json:"revision"`
					Digest   string `json:"contentDigest"`
				} `json:"sources"`
			} `json:"evidence"`
		}
		if err := json.Unmarshal(entry.Rule, &body); err != nil {
			t.Fatal(err)
		}
		hop := strings.ReplaceAll(r.from, ".", "-") + "-to-" + strings.ReplaceAll(r.to, ".", "-")
		if body.Subject.Component != calicoDeepPurl || body.Subject.From != r.from || body.Subject.To != r.to || !strings.HasSuffix(r.id, hop) {
			t.Fatalf("%s: subject %+v", r.id, body.Subject)
		}
		if len(entry.RequiredFacts) != 1 {
			t.Fatalf("%s: %d required facts, want 1", r.id, len(entry.RequiredFacts))
		}
		for _, fact := range entry.RequiredFacts {
			if fact.Side != "proposed" || fact.Type != "bool" || fact.Component != calicoDeepPurl || fact.ID != r.fact {
				t.Fatalf("%s: fact %s is not the proposed bool fact of the component", r.id, fact.ID)
			}
		}
		if n := len(body.Evidence.Sources); n < 1 || n > 8 {
			t.Fatalf("%s: %d sources", r.id, n)
		}
		for i, source := range body.Evidence.Sources {
			if i > 0 && bytes.Compare([]byte(body.Evidence.Sources[i-1].ID), []byte(source.ID)) >= 0 {
				t.Fatalf("%s: sources are not in strictly ascending id order at %s", r.id, source.ID)
			}
			if source.Revision != calicoDeepRev || !strings.HasPrefix(source.URL, "https://github.com/tigera/docs/blob/"+calicoDeepRev+"/") {
				t.Fatalf("%s: source %s is not pinned", r.id, source.URL)
			}
			if !strings.HasPrefix(source.Digest, "sha256:") || len(source.Digest) != len("sha256:")+64 {
				t.Fatalf("%s: source %s digest %q", r.id, source.ID, source.Digest)
			}
		}
	}
}

func TestCalicoDeepCandidateCarriesNoVendorOrModelName(t *testing.T) {
	depthNoDeniedNames(t, calicoDeepFile)
}
