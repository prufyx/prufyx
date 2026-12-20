// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
)

// The spec.version-only form of an apiextensions.k8s.io/v1beta1 definition:
// no spec.versions list, the one version stated as spec.version, served and
// stored by the default of the API server. The gate's own dry run (O6) runs
// the extractor of this build in process, so a target whose listed
// definitions are in the form is read: its newest pair is derived, the dry
// run passes for a new member and for an attest member, and the listing holds
// the form as one served and stored version. It is not refused for a
// definition the listing cannot read (the newest pair withheld), as the same
// target was by a listing that did not read the form.

// obSpecVersionOnlyDoc is the fixture's CRD in the spec.version-only form,
// with the keys and their order of the kuberhealthy files under
// cli/internal/extract/crdversions/testdata/kuberhealthy-v2.3.0.
func obSpecVersionOnlyDoc(group, version string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "---\napiVersion: apiextensions.k8s.io/v1beta1\nkind: CustomResourceDefinition\nmetadata:\n  name: widgets.%s\nspec:\n  group: %s\n  version: %s\n  scope: Namespaced\n  names:\n    plural: widgets\n    singular: widget\n    kind: Widget\n", group, group, version)
	return b.String()
}

// The real kuberhealthy definition in the form: the file of tag v2.3.0
// (commit 687c3d5574117bfd77425918a9a324eefd5af8e5, path
// deploy/helm/kuberhealthy/crds/khcheck.yaml, Apache License 2.0), copied
// byte for byte under the crdversions testdata, and the sha256 that
// directory's PROVENANCE.txt pins it by.
const (
	khCheckPath = "cli/internal/extract/crdversions/testdata/kuberhealthy-v2.3.0/khcheck.yaml"
	khCheckSHA  = "02bdf9190d9d4913b81ad868859a770f04efe2ffc29e2e12e1861038539b7973"
	khGroup     = "comcast.github.io"
)

// dryRunProof runs the fixture project's newest pair once, as the dry run
// does (the extractor of this build, the head table's index), and returns the
// pair's proof, so a test can read what the listing made of a listed
// definition.
func dryRunProof(t *testing.T, f *onboardingFixture) crdversions.PairProof {
	t.Helper()
	ol := DefaultLayout().Onboarding
	slug := f.draft.Projects[0].Slug
	raw, err := f.head.Read(targetPath(ol, slug), MaxFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	tg, err := crdversions.LoadTarget(crdversions.TargetFileName(slug), raw)
	if err != nil {
		t.Fatal(err)
	}
	table, err := f.head.Read(ol.TablePath, MaxFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	projects, _, err := customresources.LoadTable(table)
	if err != nil {
		t.Fatal(err)
	}
	repo, err := extract.ParseRepo(tg.Repo)
	if err != nil {
		t.Fatal(err)
	}
	ex := &newestPairOnly{Extractor: crdversions.New(tg).WithIndex(customresources.NewIndex(projects))}
	out, err := extract.Run(t.Context(), ex, f.src, f.src, extract.Options{Repo: repo, DerivedAt: gateNow})
	if err != nil || len(out.Manifest.Pairs) != 1 {
		t.Fatalf("the newest pair did not run: %v", err)
	}
	pr := out.Manifest.Pairs[0]
	if pr.Status != extract.PairDerived {
		t.Fatalf("the newest pair is %s: %s", pr.Status, pr.Reason)
	}
	var proof crdversions.PairProof
	b, _ := json.Marshal(pr.Proof)
	if err := json.Unmarshal(b, &proof); err != nil || proof.Lines == nil {
		t.Fatalf("the run recorded no line scan for the pair: %v", err)
	}
	return proof
}

// listedDefinition is the definition name of the inventory inv.
func listedDefinition(t *testing.T, inv *crdversions.Inventory, name string) crdversions.CRD {
	t.Helper()
	for _, c := range inv.CRDs {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("the inventory of %s does not hold %s: %+v", inv.Tag, name, inv.CRDs)
	return crdversions.CRD{}
}

// requireServedForm fails unless c was read from the spec.version-only form
// as its one version, served and stored by the API server's default. The
// marker is read from the version record's JSON, as the reader's own tests
// read it, so this file also builds against a listing without the marker.
func requireServedForm(t *testing.T, c crdversions.CRD, version string) {
	t.Helper()
	if c.SourceAPIVersion != "apiextensions.k8s.io/v1beta1" {
		t.Fatalf("%s was not read as a v1beta1 source (sourceApiVersion %q): %+v", c.Name, c.SourceAPIVersion, c)
	}
	if len(c.Versions) != 1 {
		t.Fatalf("%s was not read as one version: %+v", c.Name, c.Versions)
	}
	v := c.Versions[0]
	marker, _ := json.Marshal(v)
	if v.Name != version || !v.Served || !v.Storage || !strings.Contains(string(marker), `"impliedFlags":true`) {
		t.Fatalf("%s was not read from the spec.version-only form as one served and stored version %s: %+v", c.Name, version, c)
	}
}

// requireDryRunPassed fails unless the one verdict is a dry-run pass: passed,
// no reason, and requests counted. DryRunPassed is only the O6 dry run, never
// a gate pass.
func requireDryRunPassed(t *testing.T, got []DraftDryRunResult, err error, what string) {
	t.Helper()
	if err != nil || len(got) != 1 {
		t.Fatalf("got %+v, %v", got, err)
	}
	if !got[0].DryRunPassed || got[0].Reason != "" || got[0].RESTRequests <= 0 {
		t.Fatalf("the dry run did not pass for %s whose listed definition is in the spec.version-only form: %+v", what, got[0])
	}
}

// A target whose listed definitions are in the spec.version-only form passes
// the onboarding dry run: the listing reads the form as one served and stored
// version, the newest pair is derived, and the project is not refused for a
// definition the listing cannot read.
func TestOnboardingDryRunPassesForListedDefinitionsInSpecVersionOnlyForm(t *testing.T) {
	t.Parallel()
	t.Run("a new member", func(t *testing.T) {
		f := newOnboardingFixture(t)
		for _, c := range []string{obFrom, obTo} {
			writeUpstream(t, f.upstream, c, obCRD, obSpecVersionOnlyDoc(obGroup, "v1"))
		}
		got, err := draftDryRun(t, f, f.draft, f.src)
		requireDryRunPassed(t, got, err, "a new member")
		requireServedForm(t, listedDefinition(t, dryRunProof(t, f).To, "widgets."+obGroup), "v1")
	})
	t.Run("an attest member", func(t *testing.T) {
		f := attestFixture(t, nil)
		tg, row := atPick(t)
		group := row.Groups[0].Name
		// The attest fixture stands in for a real target, so its upstream
		// lies under that target's repository, not the synthetic project's.
		rel := filepath.Join(tg.Paths[0].Path, group+"_widgets-crd.yaml")
		for _, c := range []string{atFrom, atTo} {
			writeFile(t, filepath.Join(f.upstream, filepath.FromSlash(tg.Repo), "commits", c, filepath.FromSlash(rel)), []byte(obSpecVersionOnlyDoc(group, "v1beta1")))
		}
		got, err := draftDryRun(t, f, f.draft, f.src)
		requireDryRunPassed(t, got, err, "an attest member")
		requireServedForm(t, listedDefinition(t, dryRunProof(t, f).To, "widgets."+group), "v1beta1")
	})
	t.Run("the kuberhealthy v2.3.0 khcheck file", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(khCheckPath)))
		if err != nil {
			t.Fatalf("the kuberhealthy file of the form: %v", err)
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != khCheckSHA {
			t.Fatalf("%s is not the file of tag v2.3.0 its provenance pins: sha256 %s", khCheckPath, hex.EncodeToString(sum[:]))
		}
		// The synthetic project, onboarded under the file's own group with
		// the file as its one listed definition.
		f := newOnboardingFixture(t)
		f.editTable(t, func(ps []customresources.Project) []customresources.Project {
			for i := range ps {
				if ps[i].Slug == obSlug {
					ps[i].Groups = []customresources.Group{{Name: khGroup, Source: "https://github.com/" + obOwnerRepo + "/blob/" + obTo + "/" + obCRD}}
				}
			}
			return ps
		})
		f.draft.Projects[0] = f.project(obSlug, OnboardingKindNew, khGroup)
		for _, c := range []string{obFrom, obTo} {
			writeUpstream(t, f.upstream, c, obCRD, string(raw))
		}
		got, err := draftDryRun(t, f, f.draft, f.src)
		requireDryRunPassed(t, got, err, "a new member whose listed definition is the kuberhealthy khcheck file")
		requireServedForm(t, listedDefinition(t, dryRunProof(t, f).To, "khchecks."+khGroup), "v1")
	})
	// The control: a document that only looks like the form (an empty
	// spec.versions list beside spec.version) is not the form. The listing
	// does not read it, the newest pair is withheld, and the dry run refuses
	// the project for it: the passes above are the form's, not the listing's
	// indifference to what a listed file holds.
	t.Run("a document that only looks like the form", func(t *testing.T) {
		f := newOnboardingFixture(t)
		for _, c := range []string{obFrom, obTo} {
			writeUpstream(t, f.upstream, c, obCRD, obSpecVersionOnlyDoc(obGroup, "v1")+"  versions: []\n")
		}
		got, err := draftDryRun(t, f, f.draft, f.src)
		if err != nil || len(got) != 1 {
			t.Fatalf("got %+v, %v", got, err)
		}
		if got[0].DryRunPassed || !strings.Contains(got[0].Reason, "the newest pair is withheld") {
			t.Fatalf("a document with a spec.versions list beside spec.version passed, or was refused for another cause: %+v", got[0])
		}
	})
}
