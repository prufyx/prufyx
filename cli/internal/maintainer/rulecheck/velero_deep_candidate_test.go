// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const (
	veleroDeepFile = "velero-changelog-predicates-1-13-0-to-1-17-0.json"
	veleroDeepPurl = "pkg:github/velero-io/velero"
	veleroDeepRev  = "6adcf06b5b0e6fb93998d3e101e2cbdc134fa3c3"

	veleroDeepDigC14 = "eb67aa6f459d642b490f76853a42fd9a0af4fe1c068557258f048d9dc2800ebd"
	veleroDeepDigC15 = "ca7bbab833ca341a1d52ea53bf42196ff18ab78b4cbfb02a7b101bc6610e4d63"
	veleroDeepDigC17 = "bef059428b6ab85b2db8300b73e22677120576e240959899a2074eb025450262"

	veleroDeepID1 = "velero.csi-plugin-merged-into-server.1-13-0-to-1-14-0"
	veleroDeepID2 = "velero.node-agent-default-resources-removed.1-13-0-to-1-14-0"
	veleroDeepID3 = "velero.backup-pvc-read-only-selinux.1-14-0-to-1-15-0"
	veleroDeepID4 = "velero.restic-uploader-type-removed.1-16-0-to-1-17-0"
	veleroDeepID5 = "velero.maintenance-job-server-flags-removed.1-16-0-to-1-17-0"

	veleroDeepFact1 = "component.velero.install_plugins_lists_csi_plugin"
	veleroDeepFact2 = "component.velero.node_agent_sets_no_explicit_resources"
	veleroDeepFact3 = "component.velero.read_only_backup_pvc_on_selinux_declared"
	veleroDeepFact4 = "component.velero.uploader_type_restic_declared"
	veleroDeepFact5 = "component.velero.removed_maintenance_job_flag_set"
)

// veleroDeepRules is one table of candidate rules: each reads one caller-declared
// bool fact on the proposed side, with no guard, and blocks on true.
var veleroDeepRules = []depthSingleRule{
	{file: veleroDeepFile, purl: veleroDeepPurl, id: veleroDeepID1, fact: veleroDeepFact1, from: "1.13.0", to: "1.14.0", prevFrom: "1.12.0", prevTo: "1.13.0", nextFrom: "1.14.0", nextTo: "1.15.0", skipTo: "1.15.0"},
	{file: veleroDeepFile, purl: veleroDeepPurl, id: veleroDeepID2, fact: veleroDeepFact2, from: "1.13.0", to: "1.14.0", prevFrom: "1.12.0", prevTo: "1.13.0", nextFrom: "1.14.0", nextTo: "1.15.0", skipTo: "1.15.0"},
	{file: veleroDeepFile, purl: veleroDeepPurl, id: veleroDeepID3, fact: veleroDeepFact3, from: "1.14.0", to: "1.15.0", prevFrom: "1.13.0", prevTo: "1.14.0", nextFrom: "1.15.0", nextTo: "1.16.0", skipTo: "1.16.0"},
	{file: veleroDeepFile, purl: veleroDeepPurl, id: veleroDeepID4, fact: veleroDeepFact4, from: "1.16.0", to: "1.17.0", prevFrom: "1.15.0", prevTo: "1.16.0", nextFrom: "1.17.0", nextTo: "1.18.0", skipTo: "1.18.0"},
	{file: veleroDeepFile, purl: veleroDeepPurl, id: veleroDeepID5, fact: veleroDeepFact5, from: "1.16.0", to: "1.17.0", prevFrom: "1.15.0", prevTo: "1.16.0", nextFrom: "1.17.0", nextTo: "1.18.0", skipTo: "1.18.0"},
}

func TestVeleroDeepCandidateValidates(t *testing.T) { depthValidates(t, veleroDeepFile) }

func TestVeleroDeepRulesPositiveBlocked(t *testing.T) { depthSinglePositive(t, veleroDeepRules) }

func TestVeleroDeepRulesNegativePass(t *testing.T) { depthSingleNegative(t, veleroDeepRules) }

// Near misses: none of these may be read as a block or as a pass.
func TestVeleroDeepRulesNearMissesStayUnresolved(t *testing.T) {
	depthSingleNearMisses(t, veleroDeepRules)
}

// A declared fact of the wrong kind of state is never read as a value.
func TestVeleroDeepRulesUnsupportedFactStaysUnresolved(t *testing.T) {
	depthSingleUnsupported(t, veleroDeepRules)
}

func TestVeleroDeepCandidateEvidenceAndWording(t *testing.T) {
	depthWording(t, veleroDeepFile,
		map[string][]string{
			veleroDeepID1: {veleroDeepRev, veleroDeepDigC14},
			veleroDeepID2: {veleroDeepRev, veleroDeepDigC14},
			veleroDeepID3: {veleroDeepRev, veleroDeepDigC15},
			veleroDeepID4: {veleroDeepRev, veleroDeepDigC17},
			veleroDeepID5: {veleroDeepRev, veleroDeepDigC17},
		},
		map[string]string{
			veleroDeepID1: "It will be installed by default as an internal plugin, and should not be installed via",
			veleroDeepID2: "The default resource requests and limitations for node agent are removed in v1.14",
			veleroDeepID3: "if a volume is mounted as read-only in SELinux environments, the read privilege is not granted to any user, as a result, the data mover backup will fail",
			veleroDeepID4: "`--uploader-type=restic` is not a valid installation configuration anymore",
			veleroDeepID5: "in v1.17 below Velero sever parameters are removed",
		})
}

// Every description says that BLOCKED is a reason to look and that the
// engine reads only the declared input. A rule whose source states no failure
// says so.
func TestVeleroDeepScopeStatements(t *testing.T) {
	noFailure := map[string]bool{
		veleroDeepID1: true,
		veleroDeepID2: true,
		veleroDeepID5: true,
	}
	for _, r := range veleroDeepRules {
		entry := depthEntry(t, veleroDeepFile, r.id)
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
func TestVeleroDeepRulesNameTheirHopFactsAndSortedSources(t *testing.T) {
	_, entries := depthEntries(t, veleroDeepFile)
	if len(entries) != len(veleroDeepRules) {
		t.Fatalf("entries=%d rules=%d", len(entries), len(veleroDeepRules))
	}
	for _, r := range veleroDeepRules {
		entry := depthEntry(t, veleroDeepFile, r.id)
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
		if body.Subject.Component != veleroDeepPurl || body.Subject.From != r.from || body.Subject.To != r.to || !strings.HasSuffix(r.id, hop) {
			t.Fatalf("%s: subject %+v", r.id, body.Subject)
		}
		if len(entry.RequiredFacts) != 1 {
			t.Fatalf("%s: %d required facts, want 1", r.id, len(entry.RequiredFacts))
		}
		for _, fact := range entry.RequiredFacts {
			if fact.Side != "proposed" || fact.Type != "bool" || fact.Component != veleroDeepPurl || fact.ID != r.fact {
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
			if source.Revision != veleroDeepRev || !strings.HasPrefix(source.URL, "https://github.com/velero-io/velero/blob/"+veleroDeepRev+"/") {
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
func TestVeleroDeepIdsAreUnique(t *testing.T) {
	ids := map[string]bool{}
	facts := map[string]bool{}
	for _, r := range veleroDeepRules {
		if ids[r.id] || facts[r.fact] {
			t.Fatalf("duplicate id %s or fact %s", r.id, r.fact)
		}
		ids[r.id], facts[r.fact] = true, true
		if !strings.HasPrefix(r.id, "velero.") || !strings.HasPrefix(r.fact, "component.velero.") {
			t.Fatalf("%s: id or fact is not namespaced to the project", r.id)
		}
	}
}

func TestVeleroDeepCandidateCarriesNoVendorOrModelName(t *testing.T) {
	depthNoDeniedNames(t, veleroDeepFile)
}
