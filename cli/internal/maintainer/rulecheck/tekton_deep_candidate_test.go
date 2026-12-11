// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"strings"
	"testing"
)

const (
	tektonDeepFile = "tekton-upgrade-docs-predicates-1-13-0-to-1-17-0.json"
	tektonDeepPurl = "pkg:github/tektoncd/pipeline"

	// Commits of the tags at which each page is read: the target version of the
	// hop each rule names and, for the rules that compare two pages, its source
	// version.
	tektonDeepRev113 = "31e722655767d364a6ec07728ce7658743141fa1"
	tektonDeepRev114 = "8afd0f7d5aae3504267eb42bf342847911b7b4d1"
	tektonDeepRev115 = "70f730815249a12aa725266fba7f3ff39653aaea"
	tektonDeepRev116 = "63c28f04184a855dc9af5b501ac22fce289692dc"
	tektonDeepRev117 = "61e02215132ce7bef054ff7e1fb074f217716c1a"

	tektonDeepDigCompute113 = "9edd8c92af354af2ae904f126bcb5bd4ae8c1af91ea132b7e44acec7b5701e04"
	tektonDeepDigCompute114 = "63d2db8b82f13d2a9405d74f5018d8bdfd8f4676d2967f60b2794b2a1a4cdbfd"
	tektonDeepDigConfigs115 = "733fd3fbd14f20d12f7d4601df49abeaefff600001c1a55cfd68afda54e81788"
	tektonDeepDigConfigs116 = "a8f3b6b2814e2f8877365c0fe3710bc75144783e29ec34bef7c7daa5bfadcf67"
	tektonDeepDigConfigs117 = "4ec10b707c3eb077cb8e45b1a0d141f954ee45e6ad0fb526d000d6c2173b20cc"

	tektonDeepIDRes  = "tekton.internal-container-default-resources-dropped.1-13-0-to-1-14-0"
	tektonDeepIDCtx  = "tekton.set-security-context-default-true.1-15-0-to-1-16-0"
	tektonDeepIDDesc = "tekton.status-spec-descriptions-stripped-by-default.1-16-0-to-1-17-0"
)

// tektonDeepRules is one table of candidate rules: each reads one caller-declared
// bool fact on the proposed side, with no guard, and blocks on true.
var tektonDeepRules = []depthSingleRule{
	{file: tektonDeepFile, purl: tektonDeepPurl, id: tektonDeepIDRes, fact: "component.tekton.quota_namespace_without_internal_container_resources", from: "1.13.0", to: "1.14.0", prevFrom: "1.12.0", prevTo: "1.13.0", nextFrom: "1.14.0", nextTo: "1.15.0", skipTo: "1.15.0"},
	{file: tektonDeepFile, purl: tektonDeepPurl, id: tektonDeepIDCtx, fact: "component.tekton.set_security_context_unset_in_feature_flags", from: "1.15.0", to: "1.16.0", prevFrom: "1.14.0", prevTo: "1.15.0", nextFrom: "1.16.0", nextTo: "1.17.0", skipTo: "1.17.0"},
	{file: tektonDeepFile, purl: tektonDeepPurl, id: tektonDeepIDDesc, fact: "component.tekton.tooling_reads_status_spec_descriptions", from: "1.16.0", to: "1.17.0", prevFrom: "1.15.0", prevTo: "1.16.0", nextFrom: "1.17.0", nextTo: "1.18.0", skipTo: "1.18.0"},
}

func TestTektonDeepCandidateValidates(t *testing.T) { depthValidates(t, tektonDeepFile) }

func TestTektonDeepRulesPositiveBlocked(t *testing.T) { depthSinglePositive(t, tektonDeepRules) }

func TestTektonDeepRulesNegativePass(t *testing.T) { depthSingleNegative(t, tektonDeepRules) }

// Near misses: previous and next hop, skipped hop, patches, fact missing or on
// the current side only: none may be read as a block or as a pass.
func TestTektonDeepRulesNearMissesStayUnresolved(t *testing.T) {
	depthSingleNearMisses(t, tektonDeepRules)
}

// A declared fact of the wrong kind of state is never read as a value.
func TestTektonDeepRulesUnsupportedFactStaysUnresolved(t *testing.T) {
	depthSingleUnsupported(t, tektonDeepRules)
}

func TestTektonDeepCandidateEvidenceAndWording(t *testing.T) {
	depthWording(t, tektonDeepFile,
		map[string][]string{
			tektonDeepIDRes:  {tektonDeepRev113, tektonDeepRev114, tektonDeepDigCompute113, tektonDeepDigCompute114},
			tektonDeepIDCtx:  {tektonDeepRev115, tektonDeepRev116, tektonDeepDigConfigs115, tektonDeepDigConfigs116},
			tektonDeepIDDesc: {tektonDeepRev117, tektonDeepDigConfigs117},
		},
		map[string]string{
			tektonDeepIDRes:  "do not set resource requests or limits by default",
			tektonDeepIDCtx:  "Some injected images and Kubernetes implementations (for example, OpenShift) may not support the generated security context",
			tektonDeepIDDesc: "documentation-only `description` fields are stripped from the `status.taskSpec` and `status.pipelineSpec` snapshots by default",
		})
}

// Every rule says that BLOCKED is a reason to look and that the engine reads
// only the declared input; the pages are read at the tags of the hop's own
// versions, so no later-revision statement is needed.
func TestTektonDeepScopeStatements(t *testing.T) {
	for _, r := range tektonDeepRules {
		entry := depthEntry(t, tektonDeepFile, r.id)
		for _, want := range []string{"BLOCKED is a reason to look, not proof", "the engine does not read the cluster", "version"} {
			if !strings.Contains(entry.Description, want) {
				t.Fatalf("%s: description lost %q", r.id, want)
			}
		}
	}
	// The default changes state no failure for the rule's own reading, and say so.
	for id, want := range map[string]string{
		tektonDeepIDRes:  "the page says a quota namespace might require the settings, not that it does",
		tektonDeepIDCtx:  "not that a given cluster is affected",
		tektonDeepIDDesc: "the note states no failure",
	} {
		entry := depthEntry(t, tektonDeepFile, id)
		if !strings.Contains(entry.Description, want) {
			t.Fatalf("%s: description lost %q", id, want)
		}
	}
}

// The rules that compare two pages cite both, one per version of the hop.
func TestTektonDeepTwoPageRulesCiteSourceAndTarget(t *testing.T) {
	for id, want := range map[string][]string{
		tektonDeepIDRes: {tektonDeepRev113, tektonDeepRev114},
		tektonDeepIDCtx: {tektonDeepRev115, tektonDeepRev116},
	} {
		text := string(depthEntry(t, tektonDeepFile, id).Rule)
		for _, rev := range want {
			if !strings.Contains(text, "/blob/"+rev+"/docs/") {
				t.Fatalf("%s: lost the source at %s", id, rev)
			}
		}
	}
}

func TestTektonDeepRulesNameTheirHopFactsAndSortedSources(t *testing.T) {
	argoWfDeepStructure(t, tektonDeepFile, tektonDeepPurl, "https://github.com/tektoncd/pipeline", tektonDeepRules, map[string][]string{
		tektonDeepIDRes:  {tektonDeepRev113, tektonDeepRev114},
		tektonDeepIDCtx:  {tektonDeepRev115, tektonDeepRev116},
		tektonDeepIDDesc: {tektonDeepRev117},
	})
}

func TestTektonDeepHopsStayInsideTheCatalogue(t *testing.T) {
	argoWfDeepCatalogued(t, "tekton", tektonDeepRules)
}

func TestTektonDeepCandidateCarriesNoVendorOrModelName(t *testing.T) {
	depthNoDeniedNames(t, tektonDeepFile)
}
