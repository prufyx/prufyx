// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const (
	etcdDeepFile = "etcd-changelog-predicates-3-5-0-to-3-7-0.json"
	etcdDeepPurl = "pkg:github/etcd-io/etcd"
	etcdDeepRev1 = "ad30c878a88125d87b9047e431aa52c00e2398bd"

	etcdDeepDig1 = "306cce580f5fb90c82d593d323cb3dea5f84f35ed5635129e39d3a2061f417b5"
	etcdDeepDig2 = "427958ad74b0a4e5cb25a003e04c3d500a7e201cef0e6091d8772af6bc52b739"

	etcdDeepID1 = "etcd.removed-v2-and-proxy-flags.3-5-0-to-3-6-0"
	etcdDeepID2 = "etcd.client-requests-on-peer-listen-endpoints.3-5-0-to-3-6-0"
	etcdDeepID3 = "etcd.removed-etcdctl-and-etcdutl-commands.3-5-0-to-3-6-0"
	etcdDeepID4 = "etcd.v2discovery-removed.3-6-0-to-3-7-0"
	etcdDeepID5 = "etcd.individual-architecture-image-tags.3-6-0-to-3-7-0"

	etcdDeepFact1 = "component.etcd.removed_flag_in_server_configuration"
	etcdDeepFact2 = "component.etcd.clients_use_peer_listen_endpoints"
	etcdDeepFact3 = "component.etcd.removed_command_in_automation"
	etcdDeepFact4 = "component.etcd.bootstrap_uses_v2_discovery"
	etcdDeepFact5 = "component.etcd.arch_specific_image_tag_in_use"
)

// etcdDeepRules is one table of candidate rules: each reads one caller-declared
// bool fact on the proposed side, with no guard, and blocks on true.
// The 3.8 line is not in the catalogue, so the next-hop and skipped-hop near misses of the 3.6.0 to 3.7.0 rules use uncatalogued 3.8.0 inputs; the engine does not read the catalogue and the inputs only prove that no rule fires on them.
var etcdDeepRules = []depthSingleRule{
	{file: etcdDeepFile, purl: etcdDeepPurl, id: etcdDeepID1, fact: etcdDeepFact1, from: "3.5.0", to: "3.6.0", prevFrom: "3.4.0", prevTo: "3.5.0", nextFrom: "3.6.0", nextTo: "3.7.0", skipTo: "3.7.0"},
	{file: etcdDeepFile, purl: etcdDeepPurl, id: etcdDeepID2, fact: etcdDeepFact2, from: "3.5.0", to: "3.6.0", prevFrom: "3.4.0", prevTo: "3.5.0", nextFrom: "3.6.0", nextTo: "3.7.0", skipTo: "3.7.0"},
	{file: etcdDeepFile, purl: etcdDeepPurl, id: etcdDeepID3, fact: etcdDeepFact3, from: "3.5.0", to: "3.6.0", prevFrom: "3.4.0", prevTo: "3.5.0", nextFrom: "3.6.0", nextTo: "3.7.0", skipTo: "3.7.0"},
	{file: etcdDeepFile, purl: etcdDeepPurl, id: etcdDeepID4, fact: etcdDeepFact4, from: "3.6.0", to: "3.7.0", prevFrom: "3.5.0", prevTo: "3.6.0", nextFrom: "3.7.0", nextTo: "3.8.0", skipTo: "3.8.0"},
	{file: etcdDeepFile, purl: etcdDeepPurl, id: etcdDeepID5, fact: etcdDeepFact5, from: "3.6.0", to: "3.7.0", prevFrom: "3.5.0", prevTo: "3.6.0", nextFrom: "3.7.0", nextTo: "3.8.0", skipTo: "3.8.0"},
}

func TestEtcdDeepCandidateValidates(t *testing.T) { depthValidates(t, etcdDeepFile) }

func TestEtcdDeepRulesPositiveBlocked(t *testing.T) { depthSinglePositive(t, etcdDeepRules) }

func TestEtcdDeepRulesNegativePass(t *testing.T) { depthSingleNegative(t, etcdDeepRules) }

// Near misses: none of these may be read as a block or as a pass.
func TestEtcdDeepRulesNearMissesStayUnresolved(t *testing.T) {
	depthSingleNearMisses(t, etcdDeepRules)
}

// A declared fact of the wrong kind of state is never read as a value.
func TestEtcdDeepRulesUnsupportedFactStaysUnresolved(t *testing.T) {
	depthSingleUnsupported(t, etcdDeepRules)
}

func TestEtcdDeepCandidateEvidenceAndWording(t *testing.T) {
	depthWording(t, etcdDeepFile,
		map[string][]string{
			etcdDeepID1: {etcdDeepRev1, etcdDeepDig1},
			etcdDeepID2: {etcdDeepRev1, etcdDeepDig1},
			etcdDeepID3: {etcdDeepRev1, etcdDeepDig1},
			etcdDeepID4: {etcdDeepRev1, etcdDeepDig2},
			etcdDeepID5: {etcdDeepRev1, etcdDeepDig2},
		},
		map[string]string{
			etcdDeepID1: "The following flags have been removed",
			etcdDeepID2: "doesn't support serving client requests on the peer listen endpoints (--listen-peer-urls)",
			etcdDeepID3: "Removed etcdctl snapshot restore",
			etcdDeepID4: "Removed v2discovery",
			etcdDeepID5: "We no longer release individual architecture Docker image tags",
		})
}

// The text says that BLOCKED is a reason to look, states where the declared
// input comes from and that the engine does not read the cluster, and names the
// revision at which the upstream document was read.
func TestEtcdDeepScopeStatements(t *testing.T) {
	for _, r := range etcdDeepRules {
		entry := depthEntry(t, etcdDeepFile, r.id)
		for _, want := range []string{"BLOCKED is a reason to look, not proof", "the engine does not read the cluster", "read at the later revision ad30c878"} {
			if !strings.Contains(entry.Description, want) {
				t.Fatalf("%s: description lost %q", r.id, want)
			}
		}
		var body struct {
			NextAction string `json:"nextAction"`
		}
		if err := json.Unmarshal(entry.Rule, &body); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(body.NextAction, "Check ") {
			t.Fatalf("%s: nextAction lost its Check prefix", r.id)
		}
	}
}

// Each rule names its hop exactly, reads one proposed-side bool fact of its own
// component, lists its sources in strictly ascending byte order of id, and
// cites pinned files of the upstream repository only.
func TestEtcdDeepRulesNameTheirHopFactsAndSortedSources(t *testing.T) {
	_, entries := depthEntries(t, etcdDeepFile)
	if len(entries) != len(etcdDeepRules) {
		t.Fatalf("entries=%d rules=%d", len(entries), len(etcdDeepRules))
	}
	for _, r := range etcdDeepRules {
		entry := depthEntry(t, etcdDeepFile, r.id)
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
		if body.Subject.Component != etcdDeepPurl || body.Subject.From != r.from || body.Subject.To != r.to || !strings.HasSuffix(r.id, hop) {
			t.Fatalf("%s: subject %+v", r.id, body.Subject)
		}
		if len(entry.RequiredFacts) != 1 {
			t.Fatalf("%s: %d required facts, want 1", r.id, len(entry.RequiredFacts))
		}
		for _, fact := range entry.RequiredFacts {
			if fact.Side != "proposed" || fact.Type != "bool" || fact.Component != etcdDeepPurl || fact.ID != r.fact {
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
			if len(source.Revision) != 40 || !strings.HasPrefix(source.URL, "https://github.com/etcd-io/etcd/blob/"+source.Revision+"/CHANGELOG/") {
				t.Fatalf("%s: source %s is not pinned", r.id, source.URL)
			}
			if !strings.HasPrefix(source.Digest, "sha256:") || len(source.Digest) != len("sha256:")+64 {
				t.Fatalf("%s: source %s digest %q", r.id, source.ID, source.Digest)
			}
		}
	}
}

func TestEtcdDeepCandidateCarriesNoVendorOrModelName(t *testing.T) {
	depthNoDeniedNames(t, etcdDeepFile)
}

// The flag rule does not advise removal: the change log gives no such advice.
func TestEtcdDeepFlagRuleNextActionDoesNotAdvise(t *testing.T) {
	entry := depthEntry(t, etcdDeepFile, etcdDeepID1)
	var body struct {
		NextAction string `json:"nextAction"`
	}
	if err := json.Unmarshal(entry.Rule, &body); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(body.NextAction, "check whether any are set.") || strings.Contains(body.NextAction, "remove any") {
		t.Fatalf("nextAction: %q", body.NextAction)
	}
}

// The etcdutl source reaches back to the heading of its section.
func TestEtcdDeepCommandRuleCitesTheEtcdutlHeading(t *testing.T) {
	entry := depthEntry(t, etcdDeepFile, etcdDeepID3)
	var body struct {
		Evidence struct {
			Sources []struct {
				ID    string `json:"id"`
				Start int    `json:"startLine"`
				End   int    `json:"endLine"`
			} `json:"sources"`
		} `json:"evidence"`
	}
	if err := json.Unmarshal(entry.Rule, &body); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range body.Evidence.Sources {
		if s.ID == "etcd-changelog-3-6-etcdutl-backup-removed" {
			found = true
			if s.Start != 436 || s.End != 442 {
				t.Fatalf("etcdutl source range %d-%d", s.Start, s.End)
			}
		}
	}
	if !found {
		t.Fatal("etcdutl source missing")
	}
}
