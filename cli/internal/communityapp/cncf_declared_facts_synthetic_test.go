// SPDX-License-Identifier: AGPL-3.0-only

//go:build prufyx_synthetic_knowledge

package communityapp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/extract/supersedeids"
)

// Run with: go test -tags prufyx_synthetic_knowledge ./internal/communityapp/
//
// The default human report of the generic check route states, under each claim
// of a rule that reads a declared fact through its applicability, the state
// and the value the input declared for the fact, in the words of the JSON
// report (`declaredFacts`). The synthetic rules are never published.

const (
	fateRouteComponent = "pkg:github/openyurtio/openyurt"
	fateRouteFact      = "component.openyurt.removed_definition_fate"
	fateRouteSetFact   = "component.openyurt.custom_resource_versions_set"
	fateRouteMember    = "apps.openyurt.io/v1alpha1/YurtAppOverrider"
)

// fateRouteEntry is a reviewed forbid_set_member rule of openyurt 1.6.0 ->
// 1.7.0 over the project's set fact, with the applicability given (none, or
// the fate fact with a token).
func fateRouteEntry(id, description, nextAction, applicability string) cncfcheck.Entry {
	reviewedAt, validUntil := syntheticReviewed, syntheticUntil
	const revision = "0000000000000000000000000000000000000001"
	rule := `{"id":"` + id + `","operator":"forbid_set_member","subject":{"component":"` + fateRouteComponent + `","from":"1.6.0","to":"1.7.0"},` +
		`"setCondition":{"side":"proposed","component":"` + fateRouteComponent + `","factId":"` + fateRouteSetFact + `","members":["` + fateRouteMember + `"]},` + applicability +
		`"evidence":{"state":"active","reviewedAt":"` + reviewedAt + `","validUntil":"` + validUntil + `","sources":[{"id":"synthetic-source","url":"https://github.com/openyurtio/openyurt/blob/` + revision + `/charts/yurt-manager/crds/yurtappoverriders.yaml","revision":"` + revision + `","contentDigest":"sha256:` + strings.Repeat("0", 64) + `","startLine":1,"endLine":2}]},` +
		`"reasonCode":"CRD_VERSION_NOT_SERVED","nextAction":"` + nextAction + `"}`
	facts := []cncfcheck.Fact{{Side: "proposed", ID: fateRouteSetFact, Component: fateRouteComponent, Type: constraintengine.FactSet, Description: "Custom-resource versions of OpenYurt in the complete target apply set."}}
	if applicability != "" {
		facts = append(facts, cncfcheck.Fact{Side: "proposed", ID: fateRouteFact, Component: fateRouteComponent, Type: constraintengine.FactEnum, EnumTokens: []string{"deleted", "kept"}, Description: "Declared by you: what the upgrade route does with a removed definition."})
	}
	return cncfcheck.Entry{Project: "openyurt", Description: description, RequiredFacts: facts, Rule: json.RawMessage(rule)}
}

// fateRouteInput is an openyurt 1.6.0 -> 1.7.0 input whose proposed side
// declares the given facts, in ascending id order, written to a private file.
func fateRouteInput(t *testing.T, facts ...string) string {
	t.Helper()
	doc := `{"schema":"` + constraintengine.InputSchema + `","authority":"` + constraintengine.InputAuthority + `","current":{"components":[{"component":"` + fateRouteComponent + `","version":"1.6.0","facts":[]}]},` +
		`"proposed":{"components":[{"component":"` + fateRouteComponent + `","version":"1.7.0","facts":[` + strings.Join(facts, ",") + `]}]}}`
	return writeCNCFFile(t, "input.json", []byte(doc), 0o600)
}

func TestSyntheticDeclaredFactThroughTheHumanRoute(t *testing.T) {
	const (
		deletedID    = "openyurt.synthetic-removed-definition.1-6-0-to-1-7-0.deleted"
		keptID       = "openyurt.synthetic-removed-definition.1-6-0-to-1-7-0.kept"
		plainID      = "openyurt.synthetic-set-rule.1-6-0-to-1-7-0"
		deletedTitle = "Synthetic removed-definition rule, fate deleted"
		keptTitle    = "Synthetic removed-definition rule, fate kept"
		plainTitle   = "Synthetic plain set rule"
	)
	onFate := func(token string) string {
		return `"appliesWhen":[{"side":"proposed","component":"` + fateRouteComponent + `","factId":"` + fateRouteFact + `","enumValue":"` + token + `"}],`
	}
	restore, err := cncfcheck.UseSyntheticKnowledge(nil, []cncfcheck.Entry{
		fateRouteEntry(deletedID, deletedTitle+".", "migrate or remove the YurtAppOverrider objects before upgrading to 1.7.0", onFate("deleted")),
		fateRouteEntry(keptID, keptTitle+".", "migrate or remove the objects: 1.7.0 defines no YurtAppOverrider", onFate("kept")),
		fateRouteEntry(plainID, plainTitle+".", "remove the objects of the kind before the upgrade", ""),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer restore()
	setWith := `{"id":"` + fateRouteSetFact + `","state":"declared","setValue":{"members":["` + fateRouteMember + `"],"complete":true}}`
	setWithout := `{"id":"` + fateRouteSetFact + `","state":"declared","setValue":{"members":[],"complete":true}}`
	declared := func(token string) string { return `{"id":"` + fateRouteFact + `","state":"declared","enumValue":"` + token + `"}` }
	const line = "    declared fact " + fateRouteFact + " (proposed): state "

	// BLOCKED: the fate is declared deleted and the complete set holds the
	// member. Under each claim of a rule that reads the fate, between the
	// forbidden members and the sources: the line.
	blockedIn := fateRouteInput(t, setWith, declared("deleted"))
	code, stdout, stderr := runCNCFCLI(t, "check", "cncf", "--project", "openyurt", "--input", blockedIn, "--now", supersedeids.ClockString())
	if code != ExitBlocked || stderr != "" {
		t.Fatalf("code=%d stderr=%s stdout:\n%s", code, stderr, stdout)
	}
	const source = "    source: "
	for _, want := range []string{
		"  " + deletedTitle + "\n    forbidden members present: " + fateRouteMember + "\n" + line + "declared, enumValue deleted\n" + source,
		"  " + keptTitle + "\n" + line + "declared, enumValue kept\n" + source,
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("the human report does not state the declared fact under the claim, want %q:\n%s", want, stdout)
		}
	}
	if !strings.Contains(stdout, "    fix: migrate or remove the YurtAppOverrider objects before upgrading to 1.7.0\n") || !strings.Contains(stdout, "    to decide: this rule does not apply: the declared `"+fateRouteFact+"` does not match") {
		t.Fatalf("the claims lost their actions:\n%s", stdout)
	}
	// A claim whose rule reads no declared fact prints no such line.
	if plain := "  " + plainTitle + "\n    forbidden members present: " + fateRouteMember + "\n" + source; !strings.Contains(stdout, plain) {
		t.Fatalf("the claim of the rule that reads no declared fact:\n%s", stdout)
	}
	if n := strings.Count(stdout, "declared fact "); n != 2 {
		t.Fatalf("%d declared fact lines, want 2:\n%s", n, stdout)
	}

	// UNKNOWN: the fate is not declared; both rules say the same thing and
	// are collapsed. The default report states the line once under the group;
	// -v lists each rule with its line.
	unknownIn := fateRouteInput(t, setWithout)
	code, stdout, stderr = runCNCFCLI(t, "check", "cncf", "--project", "openyurt", "--input", unknownIn, "--now", supersedeids.ClockString())
	if code != ExitUnknown || stderr != "" {
		t.Fatalf("code=%d stderr=%s stdout:\n%s", code, stderr, stdout)
	}
	if want := "  2 rules with the same action (-v lists them)\n" + line + "absent\n    to decide: "; !strings.Contains(stdout, want) || strings.Count(stdout, "declared fact ") != 1 {
		t.Fatalf("the collapsed group does not state the declared fact once, want %q:\n%s", want, stdout)
	}
	_, verbose, stderr := runCNCFCLI(t, "check", "cncf", "--project", "openyurt", "--input", unknownIn, "--now", supersedeids.ClockString(), "-v")
	if stderr != "" {
		t.Fatalf("stderr=%s", stderr)
	}
	for _, id := range []string{deletedID, keptID} {
		if want := "    " + id + "\n" + line + "absent\n"; !strings.Contains(verbose, want) {
			t.Fatalf("-v does not state the declared fact under %s, want %q:\n%s", id, want, verbose)
		}
	}
	if n := strings.Count(verbose, "declared fact "); n != 2 {
		t.Fatalf("-v: %d declared fact lines, want 2:\n%s", n, verbose)
	}
}
