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
		sources := []citedSource{pin("crd-versions-"+slug(s.from), 3*i+1)}
		for j, v := range s.removed {
			members = append(members, group+"/"+v+"/"+s.kind)
			sources = append(sources, pin("served-false-"+v+"-"+slug(s.to), 3*i+2+j))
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
		if !communityRule(r) {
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

// TestGeneratedAdviceIsRefusedWhenTheRuleIsNotConsistent holds, on copies of
// the fixtures, what adviceFromRule refuses: an advice that is not the
// extractor's wording for the rule's own kind, group and target; a replacement
// that names a version the rule removes; a replacement that is not a version
// name; a cited source without a revision or without a sha256 content digest,
// or no source at all; members of two kinds or none; an empty advice. The
// untouched fixtures each derive a row. A generated row checks the wording,
// the replacement and the cited sources, and reads the replacement version
// and the storage state from the advice text: no test compares them with the
// cited CRD files. The last check states that limit: for a copy whose storage
// prefix is flipped the derived row has the storage state flipped and no
// error. That a flipped text is refused where the row comes from the
// unmutated rule is proved by the input_mutations subtest of
// TestCommunityRuleNeedsNoHandAdviceRow.
func TestGeneratedAdviceIsRefusedWhenTheRuleIsNotConsistent(t *testing.T) {
	for _, r := range communityRuleFixtures() {
		row, err := adviceFromRule(r)
		if err != nil {
			t.Fatalf("%s: the fixture itself derives no row: %v", r.ID, err)
		}
		kind, group, err := kindGroup(r)
		if err != nil {
			t.Fatal(err)
		}
		removed := strings.Split(r.Members[0], "/")[1]
		var storedList []string
		if row.StoredVersionsPresent {
			storedList = []string{"stored"}
		}
		// A rule with a replacement names its group in the advice; one without a
		// replacement has none in its text.
		hasReplacement := row.Replacement != ""
		for _, m := range []struct {
			name    string
			applies bool
			mutate  func(publishedRule) publishedRule
		}{
			{"another wording of the advice", true, func(x publishedRule) publishedRule {
				x.Next = strings.Replace(x.Next, "manifests/clients", "manifests and clients", 1)
				return x
			}},
			{"another kind in the advice", true, func(x publishedRule) publishedRule {
				x.Next = strings.Replace(x.Next, kind, "Unrelated", 1)
				return x
			}},
			{"another group in the advice", hasReplacement, func(x publishedRule) publishedRule {
				x.Next = strings.Replace(x.Next, group+"/", "other.test/", 1)
				return x
			}},
			{"another target in the advice", true, func(x publishedRule) publishedRule {
				x.Next = strings.Replace(x.Next, "upgrade to "+x.To, "upgrade to 9.9.9", 1)
				return x
			}},
			{"a removed version as the replacement", true, func(x publishedRule) publishedRule {
				x.Next = nextAction(&CRD{Kind: kind, Group: group}, removed, storedList, x.To)
				return x
			}},
			{"a replacement that is not a version name", hasReplacement, func(x publishedRule) publishedRule {
				x.Next = strings.Replace(x.Next, "/"+row.Replacement+";", "/"+row.Replacement+"; upgrade to 9.9.9;", 1)
				return x
			}},
			{"a cited source without a digest", true, func(x publishedRule) publishedRule {
				x.Sources = append([]citedSource(nil), x.Sources...)
				x.Sources[0].ContentDigest = ""
				return x
			}},
			{"a cited source with a short digest", true, func(x publishedRule) publishedRule {
				x.Sources = append([]citedSource(nil), x.Sources...)
				x.Sources[0].ContentDigest = "sha256:" + strings.Repeat("0", 32)
				return x
			}},
			{"a cited source without a revision", true, func(x publishedRule) publishedRule {
				x.Sources = append([]citedSource(nil), x.Sources...)
				x.Sources[0].Revision = ""
				return x
			}},
			{"no cited sources", true, func(x publishedRule) publishedRule {
				x.Sources = nil
				return x
			}},
			{"members of two kinds", true, func(x publishedRule) publishedRule {
				x.Members = append(append([]string(nil), x.Members...), group+"/v9/Unrelated")
				return x
			}},
			{"no members", true, func(x publishedRule) publishedRule {
				x.Members = nil
				return x
			}},
			{"an empty advice", true, func(x publishedRule) publishedRule {
				x.Next = ""
				return x
			}},
		} {
			if !m.applies {
				continue
			}
			if _, err := adviceFromRule(m.mutate(r)); err == nil {
				t.Errorf("%s: %s derived a row", r.ID, m.name)
			}
		}
		// The replacement refusal has a message of its own: the table above only saw an error.
		if hasReplacement {
			notAName := r
			notAName.Next = strings.Replace(r.Next, "/"+row.Replacement+";", "/"+row.Replacement+"; upgrade to 9.9.9;", 1)
			if _, err := adviceFromRule(notAName); err == nil || !strings.Contains(err.Error(), "not a version name") {
				t.Errorf("%s: a replacement that is not a version name derived a row or was refused for another reason (%v)", r.ID, err)
			}
		}
		// The limit of a generated row: the storage state follows the text.
		crd := &CRD{Kind: kind, Group: group}
		prefix := strings.TrimSuffix(nextAction(crd, "", []string{"stored"}, r.To), nextAction(crd, "", nil, r.To))
		flipped := r
		if row.StoredVersionsPresent {
			flipped.Next = strings.TrimPrefix(flipped.Next, prefix)
		} else {
			flipped.Next = prefix + flipped.Next
		}
		got, err := adviceFromRule(flipped)
		if err != nil || got.Replacement != row.Replacement || got.StoredVersionsPresent == row.StoredVersionsPresent {
			t.Errorf("%s: a flipped storage prefix derived (replacement %q, stored %v), %v; want the replacement %q and the storage state %v read from the text", r.ID, got.Replacement, got.StoredVersionsPresent, err, row.Replacement, !row.StoredVersionsPresent)
		}
	}
}
