// SPDX-License-Identifier: AGPL-3.0-only

//go:build prufyx_synthetic_knowledge

package scanrun

// Run with: go test -tags prufyx_synthetic_knowledge ./internal/scanrun/

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/communityidentity"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// A project of the community identity list (never published: the shipped list
// is empty) is named by owner/repository. Its change-list records come
// through the real loader, the real pack schema level and the real scan.

const (
	idName      = "acme-labs/widget"
	idSlug      = "acme-labs-widget"
	idComponent = "pkg:github/acme-labs/widget"
)

func idList(t *testing.T) communityidentity.List {
	t.Helper()
	repository := "https://github.com/acme-labs/widget"
	list, err := communityidentity.NewList([]communityidentity.Identity{{
		Slug: idSlug, Repository: repository, RepositoryID: 42, License: "Apache-2.0",
		LicenseSource: repository + "/blob/" + strings.Repeat("a", 40) + "/LICENSE",
	}})
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func idCommit(version string) string { return jumpCommit("widget " + version) }

func idReleases(versions ...string) []lineattest.Release {
	var out []lineattest.Release
	for _, v := range versions {
		out = append(out, lineattest.Release{Version: v, Commit: idCommit(v)})
	}
	return out
}

func idRecord(line string, from, to []string) lineattest.LineAttestation {
	a := lineattest.LineAttestation{
		Component: idComponent, Line: line, FactFamily: lineattest.FamilyChangelogListedEntries, Completeness: lineattest.Completeness, RuleIDs: []string{},
		Releases: &lineattest.Releases{From: idReleases(from...), To: idReleases(to...)},
		Evidence: lineattest.Evidence{
			Basis: constraintengine.BasisMechanical, ReviewedAt: currentReviewed, ValidUntil: currentUntil, DerivedAt: currentReviewed,
			Extractor: &constraintengine.Extractor{ID: "changelog.listed.widget", Version: "1.0.0", CodeDigest: "sha256:" + strings.Repeat("c", 64)},
		},
	}
	for i, v := range to {
		a.Evidence.Sources = append(a.Evidence.Sources, constraintengine.SourceEvidence{
			ID: "changelog-" + v, URL: "https://github.com/acme-labs/widget/blob/" + idCommit(v) + "/CHANGELOG/CHANGELOG-" + line + ".md",
			Revision: idCommit(v), ContentDigest: "sha256:" + strings.Repeat("0", 63) + string(rune('1'+i)), StartLine: 10 + i, EndLine: 20 + i,
		})
	}
	if err := a.Validate(); err != nil {
		panic(err)
	}
	return a
}

func idRecords(t *testing.T) cncfcheck.SyntheticRecords {
	t.Helper()
	raw, err := json.Marshal([]lineattest.LineAttestation{
		idRecord("3.5", []string{"3.4.0", "3.4.1"}, []string{"3.5.0", "3.5.1"}),
		idRecord("3.6", []string{"3.5.0", "3.5.1"}, []string{"3.6.0", "3.6.1"}),
	})
	if err != nil {
		t.Fatal(err)
	}
	return cncfcheck.SyntheticRecords{LineAttestations: raw}
}

func installIdentity(t *testing.T, records cncfcheck.SyntheticRecords) Knowledge {
	t.Helper()
	restore, err := cncfcheck.UseSyntheticIdentities(idList(t), records)
	if err != nil {
		t.Fatalf("knowledge refused: %v", err)
	}
	t.Cleanup(restore)
	embedded, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	return embedded
}

func idScan(t *testing.T, k Knowledge, extra ...string) (Result, error) {
	t.Helper()
	_, paths := files(t, map[string]string{"cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: m}\n"})
	return scan(t, k, args(paths, extra...)...)
}

// idRoute runs a scan through the database route (--knowledge-db), where the
// compiled catalog answers before the database is opened.
func idRoute(t *testing.T, store string, extra ...string) (Result, error) {
	t.Helper()
	_, paths := files(t, map[string]string{"cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: m}\n"})
	request, err := ParseArgs(append(append(append([]string{}, paths...), declared...), append(extra, "--knowledge-db", store)...))
	if err != nil {
		t.Fatal(err)
	}
	return Run(request, Options{Build: &testBuild})
}

// answerOf is the text of the usage refusal of a scan, or fails.
func answerOf(t *testing.T, err error) string {
	t.Helper()
	if err == nil || !isUsage(err) {
		t.Fatalf("want a usage refusal, got %v", err)
	}
	return err.Error()
}

// With a record the project is shown by scan as ATTENTION (exit 11): never
// PASS, never BLOCKED. Every output names owner/repository and the community
// label, and none names the slug.
func TestScanListedProjectWithRecordIsAttention(t *testing.T) {
	k := installIdentity(t, idRecords(t))
	result, err := idScan(t, k, "--from", idName+"=3.5.0", "--to", idName+"=3.6.0")
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, result.Report)
	if result.Exit != scanreport.ExitUnknown || result.Report.Verdict != scanreport.VerdictUnknown || len(result.Report.Findings) != 0 {
		t.Fatalf("exit %d verdict %s findings %d gaps %v", result.Exit, result.Report.Verdict, len(result.Report.Findings), gapReasons(result.Report))
	}
	if result.Exit == scanreport.ExitBlocked || result.Report.Verdict == scanreport.VerdictPass {
		t.Fatal("a listed project is never PASS and never BLOCKED")
	}
	var jump *scanreport.Jump
	for _, path := range result.Report.Paths {
		if path.Component == idName {
			jump = path.Jump
		}
	}
	if jump == nil || jump.Status != scanreport.JumpAttention || len(jump.Hops) != 1 || jump.Hops[0].Status != scanreport.JumpHopAttention || len(jump.Hops[0].Entries) != 1 {
		t.Fatalf("jump %+v", jump)
	}
	if !strings.Contains(jump.Hops[0].Entries[0], "lists changes for "+idName+";") {
		t.Fatalf("citation %s", jump.Hops[0].Entries[0])
	}
	var found scanreport.Component
	for _, c := range result.Report.Inventory {
		if c.Name == idName {
			found = c
		}
	}
	if found.Catalog != cncfcheck.CatalogCommunity || found.Component != idComponent || found.Covered {
		t.Fatalf("inventory %+v", found)
	}
	label := scanreport.Text(scanreport.NoteCommunityCatalog, idName)
	if !strings.Contains(label, "no CNCF status asserted") || !strings.Contains(label, customresources.CommunityLabel) {
		t.Fatalf("label %q", label)
	}
	notes := 0
	for _, note := range result.Report.Notes {
		if note == label {
			notes++
		}
	}
	if notes != 1 {
		t.Fatalf("notes %v", result.Report.Notes)
	}
	sarif, err := scanreport.SARIF(result.Report)
	if err != nil {
		t.Fatal(err)
	}
	outputs := map[string]string{
		"human":    string(scanreport.Human(result.Report, scanreport.HumanOptions{})),
		"markdown": string(scanreport.Markdown(result.Report, scanreport.MarkdownOptions{})),
		"sarif":    string(sarif),
		"json":     string(jsonOf(t, result.Report)),
	}
	for name, out := range outputs {
		if !strings.Contains(out, idName) {
			t.Errorf("%s output does not name %s", name, idName)
		}
		if strings.Contains(out, idSlug) {
			t.Errorf("%s output shows the internal slug", name)
		}
	}
	for _, name := range []string{"human", "markdown"} {
		if !strings.Contains(outputs[name], label) {
			t.Errorf("%s output lacks the community label", name)
		}
	}
	if !strings.Contains(outputs["sarif"], `"communityCatalog": [`) || !strings.Contains(outputs["json"], `"catalog":"community"`) {
		t.Errorf("sarif or json lack the community catalog")
	}
	conformReport(t, "listed project", result.Report)
}

// The slug does not resolve as input: the answer is the one for an unknown
// project, byte for byte what the same name gets without the list.
func TestScanListedSlugIsAnUnknownProject(t *testing.T) {
	_, before := idScan(t, mustEmbedded(t), "--from", idSlug+"=3.5.0", "--to", idSlug+"=3.6.0")
	want := answerOf(t, before)
	k := installIdentity(t, idRecords(t))
	_, after := idScan(t, k, "--from", idSlug+"=3.5.0", "--to", idSlug+"=3.6.0")
	if got := answerOf(t, after); got != want {
		t.Fatalf("the slug answers differently with the list:\nwithout: %s\nwith:    %s", want, got)
	}
	if !strings.Contains(want, "unknown component") {
		t.Fatalf("not the unknown-project answer: %s", want)
	}
}

// A row without data answers exactly as an unknown project.
func TestScanListedRowWithoutDataIsAnUnknownProject(t *testing.T) {
	_, before := idScan(t, mustEmbedded(t), "--from", idName+"=3.5.0", "--to", idName+"=3.6.0")
	want := answerOf(t, before)
	k := installIdentity(t, cncfcheck.SyntheticRecords{})
	_, after := idScan(t, k, "--from", idName+"=3.5.0", "--to", idName+"=3.6.0")
	if got := answerOf(t, after); got != want {
		t.Fatalf("a row alone changes the answer:\nwithout: %s\nwith:    %s", want, got)
	}
}

// A database that holds data for the listed project answers for it, by
// owner/repository (in any letter case), ATTENTION and exit 11; the compiled
// catalog that serves the database route names it before the database is open.
//
// Both layouts. The fixture holds the listed project and an ordinary project
// with rules, as a real database does. A single-target fixture that held only
// the listed project (records, no rule at all) imported but did not open: it
// failed with a knowledge integrity failure. Which check refuses it is not
// established.
func TestScanListedProjectFromADatabaseIsAttention(t *testing.T) {
	for _, layout := range storeLayouts {
		t.Run(layout, func(t *testing.T) {
			installIdentity(t, idRecords(t))
			fixture := newStoreFixture(t, layout, idSlug, kubernetesSlug)
			fixture.importPack(nil, "5")
			opened, err := OpenStore(fixture.store, []string{idSlug})
			if err != nil {
				t.Fatal(err)
			}
			moved := *opened
			instant, _ := time.Parse(time.RFC3339, testNow)
			moved.info.EvaluatedAt = instant
			for _, typed := range []string{idName, "Acme-Labs/WIDGET"} {
				_, paths := files(t, map[string]string{"cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: m}\n"})
				result := mustScan(t, &moved, storeArgs(paths, "--from", typed+"=3.5.0", "--to", typed+"=3.6.0")...)
				if result.Exit != scanreport.ExitUnknown || result.Report.Verdict != scanreport.VerdictUnknown {
					t.Fatalf("%s: exit %d verdict %s gaps %v", typed, result.Exit, result.Report.Verdict, gapReasons(result.Report))
				}
				shown := false
				for _, c := range result.Report.Inventory {
					if c.Name == idSlug {
						t.Fatalf("the inventory shows the slug: %+v", c)
					}
					if c.Name == idName && c.Catalog == cncfcheck.CatalogCommunity {
						shown = true
					}
				}
				if !shown {
					t.Fatalf("%s: inventory %+v", typed, result.Report.Inventory)
				}
				if ks := result.Report.Provenance.KnowledgeStore; ks != nil {
					for _, p := range ks.Projects {
						if p.Project == idSlug {
							t.Fatalf("the provenance shows the slug: %+v", p)
						}
					}
				}
			}

			// The same database through the real route.
			viaRoute, err := idRoute(t, fixture.store, "--from", idName+"=3.5.0", "--to", idName+"=3.6.0")
			if err != nil {
				t.Fatalf("the database route refused the listed project: %v", err)
			}
			named := false
			for _, c := range viaRoute.Report.Inventory {
				named = named || c.Name == idName
				if c.Name == idSlug {
					t.Fatalf("the route shows the slug: %+v", c)
				}
			}
			if !named {
				t.Fatalf("route inventory %+v", viaRoute.Report.Inventory)
			}
		})
	}
}

// A database without data for the listed project answers exactly as for an
// unknown project: the same words as the same name gets without a row.
func TestScanListedProjectFromADatabaseWithoutDataIsAnUnknownProject(t *testing.T) {
	for _, layout := range storeLayouts {
		t.Run(layout, func(t *testing.T) {
			before := newStoreFixture(t, layout)
			before.importPack(nil, "5")
			_, unlisted := idRoute(t, before.store, "--from", idName+"=3.5.0", "--to", idName+"=3.6.0")
			want := answerOf(t, unlisted)
			if !strings.Contains(want, "unknown component") {
				t.Fatalf("not the unknown-project answer: %s", want)
			}

			installIdentity(t, cncfcheck.SyntheticRecords{})
			after := newStoreFixture(t, layout)
			after.importPack(nil, "5")
			for _, typed := range []string{idName, "ACME-LABS/Widget"} {
				_, listed := idRoute(t, after.store, "--from", typed+"=3.5.0", "--to", typed+"=3.6.0")
				got := answerOf(t, listed)
				if typed == idName && got != want {
					t.Fatalf("a row without data in the database answers differently:\nwithout a row: %s\nwith a row:    %s", want, got)
				}
				if !strings.Contains(got, "unknown component") || strings.Contains(got, idSlug) {
					t.Fatalf("%s: %s", typed, got)
				}
			}
			// The slug is no input name in a database scan either.
			_, slug := idRoute(t, after.store, "--from", idSlug+"=3.5.0", "--to", idSlug+"=3.6.0")
			if got := answerOf(t, slug); !strings.Contains(got, "unknown component") {
				t.Fatalf("the slug: %s", got)
			}
		})
	}
}

// A record that names a project that has no row does not make the project
// known: the pack refuses it, or the scan answers as for an unknown project.
func TestScanListedProjectOnlyThroughItsRow(t *testing.T) {
	restore, err := cncfcheck.UseSyntheticRecords(nil, nil, idRecords(t))
	if err != nil {
		// The pack refuses a record for a project that has no row. It is a
		// refusal of the pack, not some other failure, and the project stays
		// unknown to a scan of the knowledge without the record.
		if !errors.Is(err, cncfcheck.ErrIntegrity) {
			t.Fatalf("the pack failed for another reason than a refusal: %v", err)
		}
	} else {
		t.Cleanup(restore)
	}
	k := mustEmbedded(t)
	if _, err := idScan(t, k, "--from", idName+"=3.5.0", "--to", idName+"=3.6.0"); err == nil {
		t.Fatal("a record without a row made the project known")
	}
}
