// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"errors"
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
// (v0.1.0-beta.1, v0.1.0-beta.2 and v0.1.0-beta.3). A package whose index carries another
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
//
// Both ways out below work for released programs (v0.1.0-beta.1, v0.1.0-beta.2
// and v0.1.0-beta.3, which are the same in this respect):
//   - a minimum client version: set cncfcheck.PublicationMinClientVersion and
//     PublicationMinClientReason (minclient.go) together. A program below it
//     refuses the package before it reads anything else, exit 15, "the package
//     requires prufyx X or newer".
//   - a new base capability: a released program that has another base
//     capability refuses the package. If the engine capability is equal it
//     cannot say "capability mismatch" (it cannot be changed any more): it
//     reports the index as unreadable, exit 15, "too new for this prufyx:
//     upgrade prufyx". If the engine capability differs too, it reports the
//     capability mismatch, exit 15. This tree reads such a live package as a
//     capability mismatch, which the publish run goes on from. Changing the
//     base capability alone therefore stops the feed for the oldest supported
//     client at the next state run, until the pin moves to a release that
//     reports the mismatch.
const closedListQuestion = `
does the oldest supported client read this correctly (a wrong PASS is the worst case),
does it need a minimum client version in the index (as the listed attestation family has;
set cncfcheck.PublicationMinClientVersion with its reason, minclient.go),
or does it need a new base capability (baseCapabilityDigest, forwardcompat.go)?
A changed MEANING of an existing fact, family, range or operator under the same
name needs one of these too, and no test can see that case.
The rows of customresources/table.json that released programs know are add-only
(customresources.TestKnownRowsAreAddOnly): a moved group is read the old way.`

// constStrings returns the string constants of the non-test files of dir whose
// name starts with prefix, name to value. A constant with that prefix that is
// not a string literal (an expression, an implicit repeat, a name) cannot be
// listed: it is reported, never skipped silently.
func constStrings(t *testing.T, dir, prefix string) map[string]string {
	t.Helper()
	out, skipped, err := scanConstStrings(dir, prefix)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range skipped {
		t.Errorf("constant %s in %s starts with %q but is not a string literal: the closed list cannot see its value; write it as a literal or list it by hand", name, dir, prefix)
	}
	return out
}

func scanConstStrings(dir, prefix string) (map[string]string, []string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	fset := token.NewFileSet()
	out := map[string]string{}
	var skipped []string
	files := 0
	for _, entry := range entries {
		name := entry.Name()
		if !entry.Type().IsRegular() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
		if err != nil {
			return nil, nil, err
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
					if !strings.HasPrefix(ident.Name, prefix) {
						continue
					}
					if i >= len(value.Values) {
						skipped = append(skipped, ident.Name)
						continue
					}
					lit, ok := value.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						skipped = append(skipped, ident.Name)
						continue
					}
					unquoted, err := strconv.Unquote(lit.Value)
					if err != nil {
						return nil, nil, err
					}
					out[ident.Name] = unquoted
				}
			}
		}
	}
	if files == 0 {
		return nil, nil, errors.New("no source files in " + dir + ": the closed list would be empty")
	}
	sort.Strings(skipped)
	return out, skipped, nil
}

// operatorCaseLiterals returns the operators the rule validator and the
// evaluator name as plain string literals in a switch over rule.Operator: they
// are not Operator... constants, so constStrings does not see them. A rule
// operator that is not in the validator's switch is refused as unknown
// (parse.go), so every operator an old client reads is in one of the two lists.
func operatorCaseLiterals(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	fset := token.NewFileSet()
	seen := map[string]bool{}
	files := 0
	for _, entry := range entries {
		name := entry.Name()
		if !entry.Type().IsRegular() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
		if err != nil {
			return nil, err
		}
		files++
		ast.Inspect(file, func(node ast.Node) bool {
			stmt, ok := node.(*ast.SwitchStmt)
			if !ok {
				return true
			}
			tag, ok := stmt.Tag.(*ast.SelectorExpr)
			if !ok || tag.Sel.Name != "Operator" {
				return true
			}
			for _, clause := range stmt.Body.List {
				for _, expr := range clause.(*ast.CaseClause).List {
					if lit, ok := expr.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if unquoted, err := strconv.Unquote(lit.Value); err == nil {
							seen[unquoted] = true
						}
					}
				}
			}
			return true
		})
	}
	if files == 0 {
		return nil, errors.New("no source files in " + dir)
	}
	out := make([]string, 0, len(seen))
	for operator := range seen {
		out = append(out, operator)
	}
	sort.Strings(out)
	return out, nil
}

func TestConstStringsReportsWhatItCannotRead(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	source := "package x\n\nconst (\n\tOpA = \"a\"\n\tOpB = OpA\n\tOpC = \"c\" + \"d\"\n\tOpD, OpE = \"d\", other\n\tOther = \"o\"\n)\n\nconst (\n\tOpF = iota\n\tOpG\n)\n\nconst other = \"e\"\n"
	if err := os.WriteFile(filepath.Join(dir, "x.go"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	got, skipped, err := scanConstStrings(dir, "Op")
	if err != nil {
		t.Fatal(err)
	}
	if sortedPairs(got) != "OpA = a\nOpD = d" {
		t.Errorf("read %q", sortedPairs(got))
	}
	if strings.Join(skipped, ",") != "OpB,OpC,OpE,OpF,OpG" {
		t.Errorf("skipped %v", skipped)
	}
	// Nothing to read is an error, not an empty list.
	if _, _, err := scanConstStrings(t.TempDir(), "Op"); err == nil {
		t.Error("an empty directory was read as an empty list")
	}
	if _, _, err := scanConstStrings(filepath.Join(dir, "missing"), "Op"); err == nil {
		t.Error("a missing directory was read as an empty list")
	}
	if _, err := operatorCaseLiterals(t.TempDir()); err == nil {
		t.Error("an empty directory was read as no operators")
	}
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
		// require_set_member. A rule with require_kubernetes_window is not held
		// back: an old client refuses the whole package that carries one as an
		// unknown operator (a stopped feed, not a wrong PASS).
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
	// Operators that the validator and the evaluator name as plain literals.
	// They are the oldest operators; a new one written this way is read by the
	// same switches and turns this red like a constant does.
	wantLiterals := []string{"forbid_predicate_value", "forbid_target_version", "require_component_version", "require_intermediate_version"}
	gotLiterals, err := operatorCaseLiterals("../constraintengine")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(gotLiterals, "\n") != strings.Join(wantLiterals, "\n") {
		t.Errorf("the rule operators written as literals changed.\nin this tree:\n%s\nin the closed list:\n%s\n%s", strings.Join(gotLiterals, "\n"), strings.Join(wantLiterals, "\n"), closedListQuestion)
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
		// The release notes address section. Held back from old clients: a
		// package that carries it names ReleaseNotesFloor (relnotesfloor.go) as
		// its minimum client version, and the publisher leaves the section out
		// below that (ExcludeReleaseNotes). The records take no part in any rule
		// or verdict. TestPinnedBuildShipsNotesOnlyFromTheFloor and
		// TestPackageForTheOldestClientWithNotesRecordsHoldsNoSectionAndNoLevel
		// hold a package for the client of v0.1.0-beta.3 with records present to
		// no section and no such schema.
		"prufyx.io/cncf-source-rule-pack/v1alpha16",
	}
	var gotSchemas []string
	for _, feature := range packFeatureLevels {
		gotSchemas = append(gotSchemas, feature.schema)
	}
	if strings.Join(gotSchemas, "\n") != strings.Join(wantSchemas, "\n") {
		t.Errorf("the pack feature levels changed.\nin this tree:\n%s\nin the closed list:\n%s\n%s", strings.Join(gotSchemas, "\n"), strings.Join(wantSchemas, "\n"), closedListQuestion)
	}
}
