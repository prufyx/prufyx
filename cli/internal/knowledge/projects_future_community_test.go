// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
)

// A package that lists a community project this build does not know is read,
// not refused: the project is kept as signed bytes, never evaluated, and told
// in the receipt. Every integrity check of any target still holds.

const futureCommunity = "zz-future-operator"

func futureCommunityTargets(t *testing.T, revision string, o knowledgefixture.FutureCommunityOptions) map[string][]byte {
	t.Helper()
	if o.Slug == "" {
		o.Slug = futureCommunity
	}
	targets, err := knowledgefixture.WithFutureCommunityProject(projectsTargets(t, revision, nil), o)
	if err != nil {
		t.Fatal(err)
	}
	return targets
}

// aKnownProject is a project target of the plain package this build reads.
func aKnownProject(t *testing.T, plain map[string][]byte) string {
	t.Helper()
	first, _ := firstProjects(plain)
	return projectOf(t, first)
}

func TestUnknownCommunityProjectIsKeptUnreadAndTold(t *testing.T) {
	plain := projectsTargets(t, "5", nil)
	known := aKnownProject(t, plain)
	path := cncfcheck.ExternalCommunityTargetPrefix + futureCommunity + cncfcheck.ExternalProjectTargetSuffix

	f := newProjectsFixture(t)
	receipt, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: futureCommunityTargets(t, "5", knowledgefixture.FutureCommunityOptions{})}))
	if err != nil {
		t.Fatalf("a package with one unknown community project: %v", err)
	}
	listed := false
	for _, project := range receipt.ProjectTargets {
		if project.Project == futureCommunity {
			listed = project.TargetPath == path
		}
	}
	if !listed {
		t.Fatal("the receipt does not list the unknown project at its path")
	}
	// The client says how many projects it does not know.
	if !receipt.Compat || len(receipt.UnreadableProjects) != 1 || receipt.UnreadableProjects[0] != futureCommunity {
		t.Fatalf("receipt: compat %v, unreadable %v", receipt.Compat, receipt.UnreadableProjects)
	}
	status, err := InspectConstraintsProjects(f.store)
	if err != nil || status.State != "READY" || !status.Compat || len(status.UnreadableProjects) != 1 || status.UnreadableProjects[0] != futureCommunity {
		t.Fatalf("status of a store holding it: %+v %v", status, err)
	}
	// The store re-verifies when read again, with and without the project asked for.
	opened, err := OpenSelectedCNCF(SelectionRequest{StoreRoot: f.store}, []string{known, futureCommunity})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if _, ok := opened.ProjectTarget(futureCommunity); !ok {
		t.Fatal("the signed bytes of the unknown project are not kept")
	}

	// Known projects are the same bytes with and without it.
	g := newProjectsFixture(t)
	if _, err := g.importPackage(g.write(t, knowledgefixture.ProjectsPackage{Targets: plain})); err != nil {
		t.Fatal(err)
	}
	plainOpened, err := OpenSelectedCNCF(SelectionRequest{StoreRoot: g.store}, []string{known})
	if err != nil {
		t.Fatal(err)
	}
	a, okA := opened.ProjectTarget(known)
	b, okB := plainOpened.ProjectTarget(known)
	if !okA || !okB || a.Digest != b.Digest || a.Revision != b.Revision || a.Path != b.Path || !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatalf("known project %s differs: %+v %+v", known, a, b)
	}
	// A plain package is not told as compat.
	if status, err := InspectConstraintsProjects(g.store); err != nil || status.Compat || len(status.UnreadableProjects) != 0 {
		t.Fatalf("plain package status: %+v %v", status, err)
	}
	if plainReceipt, err := g.importPackage(g.write(t, knowledgefixture.ProjectsPackage{Targets: projectsTargets(t, "6", nil)})); err != nil || plainReceipt.Compat || len(plainReceipt.UnreadableProjects) != 0 {
		t.Fatalf("plain receipt: %+v %v", plainReceipt, err)
	}
}

// Every refusal that holds for a target holds for the unknown community
// project too, and nothing of a refused package stays selected.
func TestUnknownCommunityProjectKeepsEveryRefusal(t *testing.T) {
	path := cncfcheck.ExternalCommunityTargetPrefix + futureCommunity + cncfcheck.ExternalProjectTargetSuffix
	with := func(o knowledgefixture.FutureCommunityOptions) knowledgefixture.ProjectsPackage {
		return knowledgefixture.ProjectsPackage{Targets: futureCommunityTargets(t, "5", o)}
	}
	good := futureCommunityTargets(t, "5", knowledgefixture.FutureCommunityOptions{})
	tampered := with(knowledgefixture.FutureCommunityOptions{})
	tampered.Replace = map[string][]byte{path: flipByte(good[path])}
	missing := with(knowledgefixture.FutureCommunityOptions{})
	missing.Omit = []string{path}
	many := projectsTargets(t, "5", nil)
	for i := 0; i <= cncfcheck.MaxExternalIndexProjects; i++ {
		var err error
		if many, err = knowledgefixture.WithFutureCommunityProject(many, knowledgefixture.FutureCommunityOptions{Slug: fmt.Sprintf("zz-many-%04d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	duplicate, err := knowledgefixture.WithFutureCommunityProject(good, knowledgefixture.FutureCommunityOptions{Slug: futureCommunity})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		pkg  knowledgefixture.ProjectsPackage
	}{
		{"bytes of the unknown target tampered", tampered},
		{"signed bytes of the unknown target missing", missing},
		{"index digest of the unknown target differs", with(knowledgefixture.FutureCommunityOptions{EntryDigest: "sha256:" + strings.Repeat("ab", 32)})},
		{"index length of the unknown target differs", with(knowledgefixture.FutureCommunityOptions{EntryLength: 7})},
		{"index lists a path that is not signed", with(knowledgefixture.FutureCommunityOptions{EntryPath: cncfcheck.ExternalCommunityTargetPrefix + "zz-other.v1.json"})},
		{"entry without the community marker", with(knowledgefixture.FutureCommunityOptions{EntryCatalog: knowledgefixture.NoCatalog})},
		{"landscape project under the community prefix", with(knowledgefixture.FutureCommunityOptions{Slug: "visual-studio-code-kubernetes-tools"})},
		{"community project of this build under the CNCF prefix", with(knowledgefixture.FutureCommunityOptions{Slug: "gateway-api", TargetPath: cncfcheck.ExternalProjectTargetPrefix + "gateway-api.v1.json", EntryPath: cncfcheck.ExternalProjectTargetPrefix + "gateway-api.v1.json"})},
		{"unknown slug under the CNCF prefix at an equal capability", with(knowledgefixture.FutureCommunityOptions{TargetPath: cncfcheck.ExternalProjectTargetPrefix + futureCommunity + ".v1.json", EntryCatalog: knowledgefixture.NoCatalog})},
		{"uppercase slug", with(knowledgefixture.FutureCommunityOptions{Slug: "Zz-Future"})},
		{"another version in the path", with(knowledgefixture.FutureCommunityOptions{TargetPath: cncfcheck.ExternalCommunityTargetPrefix + futureCommunity + ".v2.json"})},
		{"nested path", with(knowledgefixture.FutureCommunityOptions{TargetPath: cncfcheck.ExternalCommunityTargetPrefix + "x/" + futureCommunity + ".v1.json"})},
		{"slug over 64 characters", with(knowledgefixture.FutureCommunityOptions{Slug: strings.Repeat("a", 65)})},
		{"the same project listed twice", knowledgefixture.ProjectsPackage{Targets: duplicate}},
		{"more project targets than an index may list", knowledgefixture.ProjectsPackage{Targets: many}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newProjectsFixture(t)
			if _, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: projectsTargets(t, "5", nil)})); err != nil {
				t.Fatal(err)
			}
			kept, err := loadSelectionAt(f.store)
			if err != nil {
				t.Fatal(err)
			}
			receipt, err := f.importPackage(f.write(t, tc.pkg))
			if err == nil {
				t.Fatalf("accepted: %+v", receipt)
			}
			if !errors.Is(err, ErrIntegrity) && !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrUnsupportedKnowledge) {
				t.Fatalf("refused with an unclassified error: %v", err)
			}
			// Only an integrity failure of a target the signed metadata already
			// vouched for moves the trust state (the same as for a known
			// project); an unsupported or invalid package never does.
			if receipt.TrustStateAdvanced && !errors.Is(err, ErrIntegrity) {
				t.Fatalf("a refused package advanced the trust state without an integrity failure: %+v", receipt)
			}
			assertSelectionKept(t, f.store, kept, receipt)
		})
	}
}

// An unknown community project keeps its own rollback floor, as a known
// project does: its revision may not go back, also after a later index dropped
// it, and the refused package leaves the selection as it was.
func TestUnknownCommunityProjectKeepsItsRollbackFloor(t *testing.T) {
	f := newProjectsFixture(t)
	if _, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: futureCommunityTargets(t, "6", knowledgefixture.FutureCommunityOptions{})})); err != nil {
		t.Fatal(err)
	}
	kept, err := loadSelectionAt(f.store)
	if err != nil {
		t.Fatal(err)
	}
	// The index advances to 7 but the unknown project goes back to revision 4.
	back := futureCommunityTargets(t, "7", knowledgefixture.FutureCommunityOptions{Revision: "4"})
	receipt, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: back}))
	if !errors.Is(err, ErrRollback) || !strings.Contains(err.Error(), futureCommunity) {
		t.Fatalf("rollback of the unknown project accepted: receipt=%+v err=%v", receipt, err)
	}
	assertSelectionKept(t, f.store, kept, receipt)
	// A later index drops it; the floor is retained.
	dropped := projectsTargets(t, "7", nil)
	if _, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: dropped})); err != nil {
		t.Fatalf("index without the unknown project: %v", err)
	}
	receipt, err = f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: futureCommunityTargets(t, "8", knowledgefixture.FutureCommunityOptions{Revision: "4"})}))
	if !errors.Is(err, ErrRollback) {
		t.Fatalf("re-added unknown project below its retained floor accepted: receipt=%+v err=%v", receipt, err)
	}
	// Above its floor it is read again.
	if _, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: futureCommunityTargets(t, "8", knowledgefixture.FutureCommunityOptions{Revision: "7"})})); err != nil {
		t.Fatalf("re-added unknown project above its floor: %v", err)
	}
}

// A tampered target is an integrity failure, as for a known project.
func TestUnknownCommunityProjectTamperedBytesAreAnIntegrityFailure(t *testing.T) {
	path := cncfcheck.ExternalCommunityTargetPrefix + futureCommunity + cncfcheck.ExternalProjectTargetSuffix
	good := futureCommunityTargets(t, "5", knowledgefixture.FutureCommunityOptions{})
	f := newProjectsFixture(t)
	_, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: good, Replace: map[string][]byte{path: flipByte(good[path])}}))
	if err == nil || !(errors.Is(err, ErrIntegrity) || errors.Is(err, ErrInvalid)) || errors.Is(err, ErrUnsupportedKnowledge) {
		t.Fatalf("err=%v", err)
	}
	if !strings.Contains(err.Error(), "does not match its signed length and hash") {
		t.Fatalf("refused for another reason: %v", err)
	}
}
