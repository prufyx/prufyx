// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const (
	strimziDeepFile = "strimzi-changelog-predicates-0-50-0-to-1-3-0.json"
	strimziDeepPurl = "pkg:github/strimzi/strimzi-kafka-operator"
	strimziDeepRev  = "0d138c48b936d07cfb4715a27fda2948cdee0fe5"

	strimziDeepDigCl = "ddf1de2e297b83d558604f7cb2777c7469a20525cf416d8ca4442bd9c61509c9"

	strimziDeepID1  = "strimzi.kafka-4-0-support-removed.0-50-0-to-0-51-0"
	strimziDeepID2  = "strimzi.kubernetes-1-27-to-1-29-unsupported.0-50-0-to-0-51-0"
	strimziDeepID3  = "strimzi.topic-operator-tls-env-vars-ignored.0-51-0-to-1-0-0"
	strimziDeepID4  = "strimzi.opa-authorizer-not-bundled.0-51-0-to-1-0-0"
	strimziDeepID5  = "strimzi.bridge-metrics-port-moved.0-51-0-to-1-0-0"
	strimziDeepID6  = "strimzi.kafka-4-1-support-removed.1-0-0-to-1-1-0"
	strimziDeepID7  = "strimzi.entity-operator-healthcheck-port-names.1-0-0-to-1-1-0"
	strimziDeepID8  = "strimzi.server-side-apply-phase1-not-disableable.1-1-0-to-1-2-0"
	strimziDeepID9  = "strimzi.resource-state-metrics-removed.1-1-0-to-1-2-0"
	strimziDeepID10 = "strimzi.kubernetes-1-30-1-31-unsupported.1-2-0-to-1-3-0"
	strimziDeepID11 = "strimzi.connect-build-buildah-not-disableable.1-2-0-to-1-3-0"

	strimziDeepFact1  = "component.strimzi.kafka_4_0_version_declared"
	strimziDeepFact2  = "component.strimzi.kubernetes_1_27_to_1_29_declared"
	strimziDeepFact3  = "component.strimzi.topic_operator_removed_tls_env_set"
	strimziDeepFact4  = "component.strimzi.kafka_opa_authorizer_declared"
	strimziDeepFact5  = "component.strimzi.bridge_metrics_scraped_on_http_port"
	strimziDeepFact6  = "component.strimzi.kafka_4_1_version_declared"
	strimziDeepFact7  = "component.strimzi.resources_reference_old_healthcheck_port_name"
	strimziDeepFact8  = "component.strimzi.feature_gate_disables_server_side_apply_phase1"
	strimziDeepFact9  = "component.strimzi.monitoring_uses_operator_resource_state_metrics"
	strimziDeepFact10 = "component.strimzi.kubernetes_1_30_or_1_31_declared"
	strimziDeepFact11 = "component.strimzi.feature_gate_disables_connect_build_with_buildah"
)

// strimziDeepRules is one table of candidate rules: each reads one caller-declared
// bool fact on the proposed side, with no guard, and blocks on true.
var strimziDeepRules = []depthSingleRule{
	{file: strimziDeepFile, purl: strimziDeepPurl, id: strimziDeepID1, fact: strimziDeepFact1, from: "0.50.0", to: "0.51.0", prevFrom: "0.49.0", prevTo: "0.50.0", nextFrom: "0.51.0", nextTo: "1.0.0", skipTo: "1.0.0"},
	{file: strimziDeepFile, purl: strimziDeepPurl, id: strimziDeepID2, fact: strimziDeepFact2, from: "0.50.0", to: "0.51.0", prevFrom: "0.49.0", prevTo: "0.50.0", nextFrom: "0.51.0", nextTo: "1.0.0", skipTo: "1.0.0"},
	{file: strimziDeepFile, purl: strimziDeepPurl, id: strimziDeepID3, fact: strimziDeepFact3, from: "0.51.0", to: "1.0.0", prevFrom: "0.50.0", prevTo: "0.51.0", nextFrom: "1.0.0", nextTo: "1.1.0", skipTo: "1.1.0"},
	{file: strimziDeepFile, purl: strimziDeepPurl, id: strimziDeepID4, fact: strimziDeepFact4, from: "0.51.0", to: "1.0.0", prevFrom: "0.50.0", prevTo: "0.51.0", nextFrom: "1.0.0", nextTo: "1.1.0", skipTo: "1.1.0"},
	{file: strimziDeepFile, purl: strimziDeepPurl, id: strimziDeepID5, fact: strimziDeepFact5, from: "0.51.0", to: "1.0.0", prevFrom: "0.50.0", prevTo: "0.51.0", nextFrom: "1.0.0", nextTo: "1.1.0", skipTo: "1.1.0"},
	{file: strimziDeepFile, purl: strimziDeepPurl, id: strimziDeepID6, fact: strimziDeepFact6, from: "1.0.0", to: "1.1.0", prevFrom: "0.51.0", prevTo: "1.0.0", nextFrom: "1.1.0", nextTo: "1.2.0", skipTo: "1.2.0"},
	{file: strimziDeepFile, purl: strimziDeepPurl, id: strimziDeepID7, fact: strimziDeepFact7, from: "1.0.0", to: "1.1.0", prevFrom: "0.51.0", prevTo: "1.0.0", nextFrom: "1.1.0", nextTo: "1.2.0", skipTo: "1.2.0"},
	{file: strimziDeepFile, purl: strimziDeepPurl, id: strimziDeepID8, fact: strimziDeepFact8, from: "1.1.0", to: "1.2.0", prevFrom: "1.0.0", prevTo: "1.1.0", nextFrom: "1.2.0", nextTo: "1.3.0", skipTo: "1.3.0"},
	{file: strimziDeepFile, purl: strimziDeepPurl, id: strimziDeepID9, fact: strimziDeepFact9, from: "1.1.0", to: "1.2.0", prevFrom: "1.0.0", prevTo: "1.1.0", nextFrom: "1.2.0", nextTo: "1.3.0", skipTo: "1.3.0"},
	{file: strimziDeepFile, purl: strimziDeepPurl, id: strimziDeepID10, fact: strimziDeepFact10, from: "1.2.0", to: "1.3.0", prevFrom: "1.1.0", prevTo: "1.2.0", nextFrom: "1.3.0", nextTo: "1.4.0", skipTo: "1.4.0"},
	{file: strimziDeepFile, purl: strimziDeepPurl, id: strimziDeepID11, fact: strimziDeepFact11, from: "1.2.0", to: "1.3.0", prevFrom: "1.1.0", prevTo: "1.2.0", nextFrom: "1.3.0", nextTo: "1.4.0", skipTo: "1.4.0"},
}

func TestStrimziDeepCandidateValidates(t *testing.T) { depthValidates(t, strimziDeepFile) }

func TestStrimziDeepRulesPositiveBlocked(t *testing.T) { depthSinglePositive(t, strimziDeepRules) }

func TestStrimziDeepRulesNegativePass(t *testing.T) { depthSingleNegative(t, strimziDeepRules) }

// Near misses: none of these may be read as a block or as a pass.
func TestStrimziDeepRulesNearMissesStayUnresolved(t *testing.T) {
	depthSingleNearMisses(t, strimziDeepRules)
}

// A declared fact of the wrong kind of state is never read as a value.
func TestStrimziDeepRulesUnsupportedFactStaysUnresolved(t *testing.T) {
	depthSingleUnsupported(t, strimziDeepRules)
}

func TestStrimziDeepCandidateEvidenceAndWording(t *testing.T) {
	depthWording(t, strimziDeepFile,
		map[string][]string{
			strimziDeepID1:  {strimziDeepRev, strimziDeepDigCl},
			strimziDeepID2:  {strimziDeepRev, strimziDeepDigCl},
			strimziDeepID3:  {strimziDeepRev, strimziDeepDigCl},
			strimziDeepID4:  {strimziDeepRev, strimziDeepDigCl},
			strimziDeepID5:  {strimziDeepRev, strimziDeepDigCl},
			strimziDeepID6:  {strimziDeepRev, strimziDeepDigCl},
			strimziDeepID7:  {strimziDeepRev, strimziDeepDigCl},
			strimziDeepID8:  {strimziDeepRev, strimziDeepDigCl},
			strimziDeepID9:  {strimziDeepRev, strimziDeepDigCl},
			strimziDeepID10: {strimziDeepRev, strimziDeepDigCl},
			strimziDeepID11: {strimziDeepRev, strimziDeepDigCl},
		},
		map[string]string{
			strimziDeepID1:  "Add support for Kafka 4.2.0 and remove support for Kafka 4.0.0 and 4.0.1",
			strimziDeepID2:  "Kubernetes 1.27, 1.28, and 1.29 are not supported anymore.",
			strimziDeepID3:  "environment variables are not used anymore and will be ignored if set",
			strimziDeepID4:  "Open Policy Agent (OPA) authorizer plugin is not bundled as part of the Strimzi Container images anymore",
			strimziDeepID5:  "endpoint is no longer available on the regular HTTP interface (port 8080 by default)",
			strimziDeepID6:  "Remove support for Kafka 4.1.x",
			strimziDeepID7:  "The entity-operator healthcheck port names have been renamed from `healthcheck` to `healthcheck-to` (topic-operator) and `healthcheck-uo` (user-operator)",
			strimziDeepID8:  "is permanently enabled without the possibility to disable it",
			strimziDeepID9:  "Removed deprecated resource state metrics - the KSM (kube-state-metrics) should be used instead.",
			strimziDeepID10: "Kubernetes 1.30 and 1.31 are not supported anymore.",
			strimziDeepID11: "is enabled by default without option to be disabled",
		})
}

// Every description says that BLOCKED is a reason to look and that the
// engine reads only the declared input. A rule whose source states no failure
// says so.
func TestStrimziDeepScopeStatements(t *testing.T) {
	noFailure := map[string]bool{
		strimziDeepID1:  true,
		strimziDeepID2:  true,
		strimziDeepID3:  true,
		strimziDeepID4:  true,
		strimziDeepID6:  true,
		strimziDeepID7:  true,
		strimziDeepID8:  true,
		strimziDeepID9:  true,
		strimziDeepID10: true,
		strimziDeepID11: true,
	}
	for _, r := range strimziDeepRules {
		entry := depthEntry(t, strimziDeepFile, r.id)
		if !strings.Contains(entry.Description, "BLOCKED is a reason to look, not proof") {
			t.Fatalf("%s: description lost the scope statement", r.id)
		}
		if !strings.Contains(entry.Description, "the engine does not read the cluster") {
			t.Fatalf("%s: description lost the declared-input statement", r.id)
		}
		if !strings.Contains(entry.Description, "The changelog is read at") {
			t.Fatalf("%s: description lost the revision statement", r.id)
		}
		if noFailure[r.id] && !strings.Contains(entry.Description, "states no failure") {
			t.Fatalf("%s: description lost the statement that the source names no failure", r.id)
		}
	}
}

// Each rule names its hop exactly, reads one proposed-side bool fact of its own
// component, lists its sources in strictly ascending byte order of id, and
// cites pinned files of the upstream repository only.
func TestStrimziDeepRulesNameTheirHopFactsAndSortedSources(t *testing.T) {
	_, entries := depthEntries(t, strimziDeepFile)
	if len(entries) != len(strimziDeepRules) {
		t.Fatalf("entries=%d rules=%d", len(entries), len(strimziDeepRules))
	}
	for _, r := range strimziDeepRules {
		entry := depthEntry(t, strimziDeepFile, r.id)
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
		if body.Subject.Component != strimziDeepPurl || body.Subject.From != r.from || body.Subject.To != r.to || !strings.HasSuffix(r.id, hop) {
			t.Fatalf("%s: subject %+v", r.id, body.Subject)
		}
		if len(entry.RequiredFacts) != 1 {
			t.Fatalf("%s: %d required facts, want 1", r.id, len(entry.RequiredFacts))
		}
		for _, fact := range entry.RequiredFacts {
			if fact.Side != "proposed" || fact.Type != "bool" || fact.Component != strimziDeepPurl || fact.ID != r.fact {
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
			if source.Revision != strimziDeepRev || !strings.HasPrefix(source.URL, "https://github.com/strimzi/strimzi-kafka-operator/blob/"+strimziDeepRev+"/") {
				t.Fatalf("%s: source %s is not pinned", r.id, source.URL)
			}
			if !strings.HasPrefix(source.Digest, "sha256:") || len(source.Digest) != len("sha256:")+64 {
				t.Fatalf("%s: source %s digest %q", r.id, source.ID, source.Digest)
			}
		}
	}
}

// Rule ids and fact ids are unique inside the file, and every fact id names
// the component it belongs to.
func TestStrimziDeepIdsAreUnique(t *testing.T) {
	ids := map[string]bool{}
	facts := map[string]bool{}
	for _, r := range strimziDeepRules {
		if ids[r.id] || facts[r.fact] {
			t.Fatalf("duplicate id %s or fact %s", r.id, r.fact)
		}
		ids[r.id], facts[r.fact] = true, true
		if !strings.HasPrefix(r.id, "strimzi.") || !strings.HasPrefix(r.fact, "component.strimzi.") {
			t.Fatalf("%s: id or fact is not namespaced to the project", r.id)
		}
	}
}

func TestStrimziDeepCandidateCarriesNoVendorOrModelName(t *testing.T) {
	depthNoDeniedNames(t, strimziDeepFile)
}
