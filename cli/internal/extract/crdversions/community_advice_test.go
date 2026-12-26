// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/customresources"
)

// communityRuleFixtures returns three synthetic CRD-removal rules shaped as the
// extractor writes them (Extractor.candidate): the id is built as there, with
// its own slug helpers; the advice is nextAction itself; the sources are the
// earlier release's crd-versions source followed by one served-false source
// per removed member. Each rule stands under another community project of the
// table, by slug order. The shapes are: one removed version with a replacement;
// two removed versions with a replacement and a stored version; one removed
// version with no replacement. Everything else is invented: the group is under
// a reserved domain, and the kinds, versions, release numbers, revisions and
// digests are made up. The rules are synthetic and were never published;
// nothing here is a claim about a project.
func communityRuleFixtures() []publishedRule {
	projects := customresources.CommunityProjects()
	shapes := []struct {
		name, kind  string
		from, to    string
		removed     []string
		replacement string
		stored      []string
	}{
		{name: "widgets.example.test", kind: "Widget", from: "1.4.0", to: "1.5.0", removed: []string{"v1beta1"}, replacement: "v1"},
		{name: "gadgets.example.test", kind: "Gadget", from: "2.0.0", to: "2.1.0", removed: []string{"v1alpha1", "v1beta1"}, replacement: "v1", stored: []string{"v1beta1"}},
		{name: "things.example.test", kind: "Thing", from: "0.3.0", to: "0.4.0", removed: []string{"v1alpha1"}},
	}
	const group = "example.test"
	// pin is a cited source with an invented revision and content digest.
	pin := func(id string, n int) citedSource {
		return citedSource{ID: id, Revision: fmt.Sprintf("%040x", n), ContentDigest: fmt.Sprintf("sha256:%064x", n)}
	}
	var out []publishedRule
	for i, s := range shapes {
		if i == len(projects) {
			break // fewer community projects than shapes; the caller refuses the short list
		}
		f := &CRD{Name: s.name, Kind: s.kind, Group: group}
		var members []string
		sources := []citedSource{pin("crd-versions-" + slug(s.from), 3*i + 1)}
		for j, v := range s.removed {
			members = append(members, group + "/" + v + "/" + s.kind)
			sources = append(sources, pin("served-false-" + v + "-" + slug(s.to), 3*i + 2 + j))
		}
		sort.Strings(members)
		out = append(out, publishedRule{
			ID:      fmt.Sprintf("%s.crd-version-removal.%s.%s-to-%s", projects[i].Slug, nameSlug(s.name), slug(s.from), slug(s.to)),
			Next:    nextAction(f, s.replacement, s.stored, s.to),
			To:      s.to,
			Members: members,
			Sources: sources,
		})
	}
	return out
}

// TestCommunityRuleNeedsNoHandAdviceRow runs the four advice consistency checks
// over the published rules plus synthetic rules of community projects. Such a
// rule is written mechanically and arrives without a row in
// testdata/crd-advice-inputs.json and without a record in
// testdata/crd-advice-verification.json; the checks must still accept it, its
// advice being the current extractor wording for the rule's own kind, group
// and target.
func TestCommunityRuleNeedsNoHandAdviceRow(t *testing.T) {
	fixtures := communityRuleFixtures()
	if len(fixtures) != 3 {
		t.Fatalf("community fixtures: got %d rules, want 3", len(fixtures))
	}
	published := publishedCRDRules(t)
	isPublished := map[string]bool{}
	for _, r := range published {
		isPublished[r.ID] = true
	}
	for _, r := range fixtures {
		project := strings.SplitN(r.ID, ".crd-version-removal.", 2)[0]
		if !customresources.IsCommunity(project) {
			t.Errorf("%s: %s is not a community project of the table", r.ID, project)
		}
		if isPublished[r.ID] {
			t.Errorf("%s: a fixture id is a published rule", r.ID)
		}
	}
	rules := append(published, fixtures...)
	checks := []struct {
		name string
		run  func(*testing.T, []publishedRule)
	}{
		{"published_advice", checkPublishedAdvice},
		{"input_mutations", checkInputMutationsDetected},
		{"rows_match_verification", checkRowsMatchVerification},
		{"verification_mutations", checkVerificationMutationsDetected},
	}
	for _, c := range checks {
		t.Run(c.name, func(t *testing.T) { c.run(t, rules) })
	}
}
