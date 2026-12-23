// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// pinnedBaseCapability is the base capability the released programs carry
// (v0.1.0-beta.1 and v0.1.0-beta.2). A package whose index carries another
// mark is refused by them. The test of the pinned client in
// internal/maintainer/knowledgerelease compares this tree with the source tree
// of the oldest supported client.
const pinnedBaseCapability = "sha256:bfa55a657503c27e6ba190caabb410b27d31b269da0848d2a0cb9c4106f38fc7"

func TestBaseCapabilityIsThePinnedOne(t *testing.T) {
	t.Parallel()
	base, err := load()
	if err != nil {
		t.Fatal(err)
	}
	if got := baseCapabilityDigest(base); got != pinnedBaseCapability {
		t.Fatalf("the base capability is %s, the released programs carry %s: released programs will refuse every package from now on; change it only on purpose and together with the oldest supported client", got, pinnedBaseCapability)
	}
}

// What a marked package may carry that the oldest supported client reads, as
// compiled in this tree. The lists are written by hand on purpose: a kind that
// is added or removed turns the test red, and the person who changes it has to
// decide, for the new kind, one of three things.
const closedListQuestion = `
does the oldest supported client read this correctly (a wrong PASS is the worst case),
does it need a minimum client version in the index (as the listed attestation family has),
or does it need a new base capability (baseCapabilityDigest, forwardcompat.go)?
A changed MEANING of an existing fact, family, range or operator under the same
name needs one of these too, and no test can see that case.`

// constStrings returns the string constants of the non-test files of dir whose
// name starts with prefix, name to value.
func constStrings(t *testing.T, dir, prefix string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	out := map[string]string{}
	files := 0
	for _, entry := range entries {
		name := entry.Name()
		if !entry.Type().IsRegular() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files++
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			for _, spec := range gen.Specs {
				value := spec.(*ast.ValueSpec)
				for i, ident := range value.Names {
					if !strings.HasPrefix(ident.Name, prefix) || i >= len(value.Values) {
						continue
					}
					if lit, ok := value.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						unquoted, err := strconv.Unquote(lit.Value)
						if err != nil {
							t.Fatal(err)
						}
						out[ident.Name] = unquoted
					}
				}
			}
		}
	}
	if files == 0 {
		t.Fatalf("no source files in %s: the closed list would be empty", dir)
	}
	return out
}

func sortedPairs(m map[string]string) string {
	lines := make([]string, 0, len(m))
	for name, value := range m {
		lines = append(lines, name+" = "+value)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

func TestMarkedPackageKindsAreAClosedList(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, dir, prefix string
		want              map[string]string
	}{
		// Rule operators. Held back from external targets by the admission
		// policy of the base capability (forwardcompat.go: "no notices, ...
		// charts or require_set_member"): notice_one_way,
		// notice_set_member_present, notice_set_member_absent and
		// require_set_member.
		{"rule operators", "../constraintengine", "Operator", map[string]string{
			"OperatorForbidSetMember":        "forbid_set_member",
			"OperatorRequireSetMember":       "require_set_member",
			"OperatorKubernetesWindow":       "require_kubernetes_window",
			"OperatorNoticeOneWay":           "notice_one_way",
			"OperatorNoticeSetMemberPresent": "notice_set_member_present",
			"OperatorNoticeSetMemberAbsent":  "notice_set_member_absent",
		}},
		// Attestation families. The listed family is held back from old
		// clients: a package that carries it names ListedFamilyFloor as its
		// minimum client version and the publisher leaves it out below that.
		{"attestation families", "../lineattest", "Family", map[string]string{
			"FamilyKubernetesRemovedServedGVK": "kubernetes.removed_served_gvk",
			"FamilyCustomResourceVersions":     "crd.custom_resource_versions",
			"FamilyChangelogAttestedEntries":   "changelog.attested_entries",
			"FamilyChangelogListedEntries":     "changelog.listed_entries",
		}},
	} {
		got := constStrings(t, tc.dir, tc.prefix)
		if sortedPairs(got) != sortedPairs(tc.want) {
			t.Errorf("%s changed.\nin this tree:\n%s\nin the closed list:\n%s\n%s", tc.name, sortedPairs(got), sortedPairs(tc.want), closedListQuestion)
		}
	}
	// Record kinds and rule levels: the schema of every pack feature, in order.
	// Distributions are not published at all (ErrDistributionsNotPublishable).
	wantSchemas := []string{
		"prufyx.io/cncf-source-rule-pack/v1alpha2", "prufyx.io/cncf-source-rule-pack/v1alpha3",
		"prufyx.io/cncf-source-rule-pack/v1alpha4", "prufyx.io/cncf-source-rule-pack/v1alpha5",
		"prufyx.io/cncf-source-rule-pack/v1alpha6", "prufyx.io/cncf-source-rule-pack/v1alpha7",
		"prufyx.io/cncf-source-rule-pack/v1alpha8", "prufyx.io/cncf-source-rule-pack/v1alpha9",
		"prufyx.io/cncf-source-rule-pack/v1alpha10", "prufyx.io/cncf-source-rule-pack/v1alpha11",
		"prufyx.io/cncf-source-rule-pack/v1alpha12", "prufyx.io/cncf-source-rule-pack/v1alpha13",
		"prufyx.io/cncf-source-rule-pack/v1alpha14", "prufyx.io/cncf-source-rule-pack/v1alpha15",
	}
	var gotSchemas []string
	for _, feature := range packFeatureLevels {
		gotSchemas = append(gotSchemas, feature.schema)
	}
	if strings.Join(gotSchemas, "\n") != strings.Join(wantSchemas, "\n") {
		t.Errorf("the pack feature levels changed.\nin this tree:\n%s\nin the closed list:\n%s\n%s", strings.Join(gotSchemas, "\n"), strings.Join(wantSchemas, "\n"), closedListQuestion)
	}
}
