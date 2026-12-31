// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

type projectsFixture struct {
	repo    *knowledgefixture.ProjectsRepository
	dir     string
	store   string
	root    string
	version int64
	// unreadable is set on a copy of a built older store whose unreadability
	// was already proved on the original.
	unreadable *selectionPointer
}

func newProjectsFixture(t *testing.T) *projectsFixture {
	t.Helper()
	return newProjectsFixtureKeys(t, true)
}

// newProjectsFixtureKeys is newProjectsFixture; with clearKeys false the
// signing keys outlive the test, for a repository shared by the copies of a
// store that is built once per run.
func newProjectsFixtureKeys(t *testing.T, clearKeys bool) *projectsFixture {
	t.Helper()
	repo, err := knowledgefixture.NewProjectsRepository(time.Now().UTC().Truncate(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if clearKeys {
		t.Cleanup(repo.Close)
	}
	dir := t.TempDir()
	return &projectsFixture{repo: repo, dir: dir, store: filepath.Join(dir, "projects-store"), root: writeConstraintsFixtureFile(t, dir, "root.json", repo.Root)}
}

// projectsTargetsBy holds the packs built by projectsTargets, once per key for
// the whole run. The key is the revision, the per-project revisions (and
// whether there are any) and the digest of the rule pack the build reads: the
// shipped pack, or the one of the current synthetic generation under the
// synthetic tag. RULE: nothing built here is handed to a test; every call
// returns a new map with new bytes, so a caller that changes an entry or a
// byte of it cannot change what another caller reads. The mutex is held
// through the build, so one key is built once, also when callers ask at the
// same time.
var (
	projectsTargetsMu sync.Mutex
	projectsTargetsBy = map[string]map[string][]byte{}
)

// projectsTargetsKey names what one build reads.
func projectsTargetsKey(revision string, projectRevisions map[string]string) (string, error) {
	pack, err := cncfcheck.EmbeddedRulePack()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(pack)
	return fmt.Sprintf("%s|%t|%v|%x", revision, projectRevisions == nil, projectRevisions, sum), nil
}

// projectsTargets builds the embedded pack as index plus project targets,
// keyed by TUF target path: once per revision, per-project revisions and rule
// pack for the whole run (projectsTargetsBy), as a copy a caller may change.
// A failed build is not kept.
func projectsTargets(t *testing.T, revision string, projectRevisions map[string]string) map[string][]byte {
	t.Helper()
	key, err := projectsTargetsKey(revision, projectRevisions)
	if err != nil {
		t.Fatal(err)
	}
	projectsTargetsMu.Lock()
	defer projectsTargetsMu.Unlock()
	built, ok := projectsTargetsBy[key]
	if !ok {
		built = buildProjectsTargets(t, revision, projectRevisions)
		// The pack is kept only under the rule pack it read.
		after, err := projectsTargetsKey(revision, projectRevisions)
		if err != nil {
			t.Fatal(err)
		}
		if after != key {
			t.Fatal("the embedded rule pack changed while the pack was built")
		}
		projectsTargetsBy[key] = built
	}
	out := make(map[string][]byte, len(built))
	for name, raw := range built {
		out[name] = append([]byte(nil), raw...)
	}
	return out
}

// buildProjectsTargets is projectsTargets without the cache: one build of the
// embedded pack.
func buildProjectsTargets(t *testing.T, revision string, projectRevisions map[string]string) map[string][]byte {
	t.Helper()
	var (
		index    cncfcheck.ExternalTarget
		projects []cncfcheck.ExternalTarget
		err      error
	)
	if projectRevisions == nil {
		// The publisher path while the oldest supported client is below the
		// listed-family floor: the real exclusion runs.
		index, projects, _, err = cncfcheck.BuildEmbeddedExternalTargetsPinned(revision, nil, "v0.1.0-beta.0")
	} else {
		// Upgrade tests with per-project revisions run under the test binary's
		// own (development) client version, which is at or above the
		// listed-family floor, so a pack carrying the family imports as is;
		// the pinned builder has no per-project revision input. These callers
		// pass with and without listed records in the embedded pack.
		index, projects, err = cncfcheck.BuildEmbeddedExternalTargets(revision, projectRevisions)
	}
	if err != nil {
		t.Fatal(err)
	}
	targets := map[string][]byte{index.Path: index.Bytes}
	for _, project := range projects {
		targets[project.Path] = project.Bytes
	}
	return targets
}

func (f *projectsFixture) write(t *testing.T, p knowledgefixture.ProjectsPackage) string {
	t.Helper()
	f.version++
	p.Version = f.version
	raw, err := f.repo.Package(p)
	if err != nil {
		t.Fatal(err)
	}
	return writeConstraintsFixtureFile(t, f.dir, "package-"+strconv.FormatInt(f.version, 10)+".tar", raw)
}

func (f *projectsFixture) importPackage(packagePath string) (ImportReceipt, error) {
	req := ImportRequest{PackagePath: packagePath, StoreRoot: f.store}
	if _, err := loadSelectionAt(f.store); err != nil {
		req.BootstrapRootPath, req.BootstrapRootDigest = f.root, f.repo.RootDigest
	}
	return ImportConstraintsProjects(req)
}

func loadSelectionAt(storeRoot string) (selectionPointer, error) {
	store, err := ensureStoreRoot(storeRoot)
	if err != nil {
		return selectionPointer{}, err
	}
	defer store.Close()
	return loadSelection(store)
}

// firstProjects returns two project target paths in index order.
func firstProjects(targets map[string][]byte) (string, string) {
	var paths []string
	for name := range targets {
		if name != ConstraintsProjectsIndexTargetPath {
			paths = append(paths, name)
		}
	}
	if len(paths) < 2 {
		return "", ""
	}
	for i := range paths {
		for j := i + 1; j < len(paths); j++ {
			if paths[j] < paths[i] {
				paths[i], paths[j] = paths[j], paths[i]
			}
		}
	}
	return paths[0], paths[1]
}

func projectOf(t *testing.T, targetPath string) string {
	t.Helper()
	project, ok := cncfcheck.ProjectFromTargetPath(targetPath)
	if !ok {
		t.Fatalf("not a project target: %s", targetPath)
	}
	return project
}

func assertSelectionKept(t *testing.T, store string, want selectionPointer, receipt ImportReceipt) {
	t.Helper()
	got, err := loadSelectionAt(store)
	if err != nil || got != want || receipt.SelectionChanged {
		t.Fatalf("selection changed after rejection: got=%+v want=%+v receipt=%+v err=%v", got, want, receipt, err)
	}
}

func TestConstraintsProjectsHappyPathLazyOpenAndUpgrade(t *testing.T) {
	f := newProjectsFixture(t)
	targets := projectsTargets(t, "5", nil)
	receipt, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: targets}))
	if err != nil || receipt.Status != "IMPORTED" || receipt.TrustReceipt.TargetPath != ConstraintsProjectsIndexTargetPath || receipt.TrustReceipt.KnowledgeRevision != "5" || len(receipt.ProjectTargets) != len(targets)-1 {
		t.Fatalf("import receipt=%+v err=%v", receipt, err)
	}
	status, err := InspectConstraintsProjects(f.store)
	if err != nil || status.State != "READY" || status.SelectedRevision != "5" || !status.CurrentEligible {
		t.Fatalf("status=%+v err=%v", status, err)
	}
	first, second := firstProjects(targets)
	opened, err := OpenSelectedCNCF(SelectionRequest{StoreRoot: f.store}, []string{projectOf(t, first)})
	if err != nil || !opened.Valid() || !opened.PerProject() || opened.TrustReceipt().TargetPath != ConstraintsProjectsIndexTargetPath {
		t.Fatalf("open=%+v err=%v", opened, err)
	}
	target, ok := opened.ProjectTarget(projectOf(t, first))
	if !ok || !bytes.Equal(target.Bytes(), targets[first]) || target.Revision != "5" || target.Path != first {
		t.Fatalf("project target=%+v ok=%t", target, ok)
	}
	if _, ok := opened.ProjectTarget(projectOf(t, second)); ok {
		t.Fatal("a project that was not requested was loaded")
	}
	absent, err := OpenSelectedCNCF(SelectionRequest{StoreRoot: f.store}, []string{"visual-studio-code-kubernetes-tools"})
	if err != nil || !absent.Valid() {
		t.Fatalf("open with a project outside the index: err=%v", err)
	}
	if _, ok := absent.ProjectTarget("visual-studio-code-kubernetes-tools"); ok {
		t.Fatal("a project outside the index produced a target")
	}
	if _, err := OpenSelectedCNCF(SelectionRequest{StoreRoot: f.store}, []string{"../etc"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid project name accepted: %v", err)
	}

	// Revision 6 changes only the second project; the first keeps revision 5.
	upgraded := projectsTargets(t, "6", map[string]string{projectOf(t, first): "5"})
	if !bytes.Equal(upgraded[first], targets[first]) || bytes.Equal(upgraded[second], targets[second]) {
		t.Fatal("unexpected upgrade fixture")
	}
	receipt, err = f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: upgraded}))
	if err != nil || !receipt.SelectionChanged || receipt.TrustReceipt.KnowledgeRevision != "6" {
		t.Fatalf("upgrade receipt=%+v err=%v", receipt, err)
	}
	opened, err = OpenSelectedCNCF(SelectionRequest{StoreRoot: f.store}, []string{projectOf(t, second)})
	if err != nil {
		t.Fatal(err)
	}
	if target, ok := opened.ProjectTarget(projectOf(t, second)); !ok || target.Revision != "6" {
		t.Fatalf("upgraded project=%+v ok=%t", target, ok)
	}
	verifiedAt, err := time.Parse(time.RFC3339, receipt.TrustReceipt.VerifiedAt)
	if err != nil {
		t.Fatal(err)
	}
	historical, err := OpenHistoricalCNCF(SelectionRequest{StoreRoot: f.store, ExpectedRevision: "6", ExpectedBundleDigest: receipt.TrustReceipt.TargetDigest, ExpectedTrustReceiptDigest: receipt.TrustReceiptDigest}, verifiedAt, []string{projectOf(t, first)})
	if err != nil || historical.Mode() != SelectionHistorical {
		t.Fatalf("historical open err=%v", err)
	}
	if target, ok := historical.ProjectTarget(projectOf(t, first)); !ok || target.Revision != "5" {
		t.Fatalf("historical project=%+v ok=%t", target, ok)
	}
}

func TestConstraintsProjectsVerifyListsEveryProject(t *testing.T) {
	f := newProjectsFixture(t)
	targets := projectsTargets(t, "3", nil)
	receipt, err := VerifyConstraintsProjects(VerifyRequest{PackagePath: f.write(t, knowledgefixture.ProjectsPackage{Targets: targets}), BootstrapRootPath: f.root, BootstrapRootDigest: f.repo.RootDigest})
	if err != nil || receipt.Profile != "cncf-projects" || len(receipt.ProjectTargets) != len(targets)-1 || receipt.TargetPath != ConstraintsProjectsIndexTargetPath {
		t.Fatalf("verify receipt=%+v err=%v", receipt, err)
	}
	for _, project := range receipt.ProjectTargets {
		if project.Length < 1 || project.Length > cncfcheck.MaxExternalTargetBytes || digestBytes(targets[project.TargetPath]) != project.Digest {
			t.Fatalf("project receipt %+v", project)
		}
	}
}

func TestConstraintsProjectsRejectTamperedMissingExtraAndMismatchedTargets(t *testing.T) {
	base := projectsTargets(t, "5", nil)
	first, second := firstProjects(base)
	otherIndex, otherProjects, err := cncfcheck.BuildEmbeddedExternalTargets("5", map[string]string{projectOf(t, first): "4"})
	if err != nil {
		t.Fatal(err)
	}
	var olderFirst []byte
	for _, project := range otherProjects {
		if project.Path == first {
			olderFirst = project.Bytes
		}
	}
	without := func(name string) map[string][]byte {
		copy := map[string][]byte{}
		for k, v := range base {
			if k != name {
				copy[k] = v
			}
		}
		return copy
	}
	withIndex := func(index []byte) map[string][]byte {
		copy := without(ConstraintsProjectsIndexTargetPath)
		copy[ConstraintsProjectsIndexTargetPath] = index
		return copy
	}
	// The index binds the first project to the exact bytes of the second
	// project's target, so TUF and the index agree but the rules belong to
	// another project. Its revision is above the floor, so only semantic
	// admission of the project target can reject it.
	foreign := without(first)
	foreign[first] = base[second]
	foreign[ConstraintsProjectsIndexTargetPath] = rebindIndexEntry(t, base[ConstraintsProjectsIndexTargetPath], projectOf(t, first), base[second], "6", "6")
	extraProject := "visual-studio-code-kubernetes-tools"
	extraTargets := without("")
	extraTargets[cncfcheck.ProjectTargetPath(extraProject)] = base[first]
	cases := []struct {
		name string
		pkg  knowledgefixture.ProjectsPackage
		want string
		// unsupported marks a hash-verified, pinned-root-signed package this
		// build cannot read: it must not advance trust.
		unsupported bool
	}{
		{"tampered project bytes", knowledgefixture.ProjectsPackage{Targets: base, Replace: map[string][]byte{first: flipByte(base[first])}}, "does not match its signed length and hash", false},
		{"tampered index bytes", knowledgefixture.ProjectsPackage{Targets: base, Replace: map[string][]byte{ConstraintsProjectsIndexTargetPath: bytes.Replace(base[ConstraintsProjectsIndexTargetPath], []byte(`"revision":"5"`), []byte(`"revision":"9"`), 1)}}, "TUF verification", false},
		{"project member missing from package", knowledgefixture.ProjectsPackage{Targets: base, Omit: []string{second}}, "does not match its signed length and hash", false},
		{"project listed in index but not signed", knowledgefixture.ProjectsPackage{Targets: without(second)}, "listed in the index but not signed", true},
		{"project signed but not in index", knowledgefixture.ProjectsPackage{Targets: extraTargets}, "signed but not listed in the index", true},
		{"unsigned extra package member", knowledgefixture.ProjectsPackage{Targets: base, Extra: map[string][]byte{knowledgefixture.ProjectsPackageMember(cncfcheck.ProjectTargetPath(extraProject), base[first]): base[first]}}, "unused package member", false},
		{"project target holds another project's rules", knowledgefixture.ProjectsPackage{Targets: foreign}, "semantic admission", false},
		{"index digest differs from signed target", knowledgefixture.ProjectsPackage{Targets: withIndex(otherIndex.Bytes)}, "differs between index and targets metadata", true},
		{"signed project differs from index", knowledgefixture.ProjectsPackage{Targets: func() map[string][]byte { c := without(first); c[first] = olderFirst; return c }()}, "differs between index and targets metadata", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newProjectsFixture(t)
			good, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: base}))
			if err != nil {
				t.Fatal(err)
			}
			kept, err := loadSelectionAt(f.store)
			if err != nil {
				t.Fatal(err)
			}
			receipt, err := f.importPackage(f.write(t, tc.pkg))
			if tc.unsupported {
				if !errors.Is(err, ErrUnsupportedKnowledge) || errors.Is(err, ErrIntegrity) || receipt.TrustStateAdvanced || receipt.TrustStateDigest != good.TrustStateDigest {
					t.Fatalf("unsupported package: receipt=%+v err=%v", receipt, err)
				}
			} else if err == nil || !(errors.Is(err, ErrIntegrity) || errors.Is(err, ErrInvalid)) {
				t.Fatalf("accepted: receipt=%+v err=%v", receipt, err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("rejected for another reason: %v", err)
			}
			assertSelectionKept(t, f.store, kept, receipt)
			// The last good revision stays available for exact replay, and a
			// later valid package recovers current use.
			verifiedAt, _ := time.Parse(time.RFC3339, good.TrustReceipt.VerifiedAt)
			if _, err := OpenHistoricalCNCF(SelectionRequest{StoreRoot: f.store, ExpectedRevision: "5", ExpectedBundleDigest: good.TrustReceipt.TargetDigest, ExpectedTrustReceiptDigest: good.TrustReceiptDigest}, verifiedAt, []string{projectOf(t, first)}); err != nil {
				t.Fatalf("last good revision unavailable: %v", err)
			}
			recovered, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: projectsTargets(t, "6", nil)}))
			if err != nil || recovered.TrustReceipt.KnowledgeRevision != "6" {
				t.Fatalf("recovery receipt=%+v err=%v", recovered, err)
			}
		})
	}
}

func TestConstraintsProjectsRollbackOfOneProjectAndIndex(t *testing.T) {
	f := newProjectsFixture(t)
	base := projectsTargets(t, "5", nil)
	first, _ := firstProjects(base)
	if _, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: base})); err != nil {
		t.Fatal(err)
	}
	kept, err := loadSelectionAt(f.store)
	if err != nil {
		t.Fatal(err)
	}
	// The index advances to 6 but one project goes back to revision 4.
	receipt, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: projectsTargets(t, "6", map[string]string{projectOf(t, first): "4"})}))
	if !errors.Is(err, ErrRollback) || !strings.Contains(err.Error(), first) {
		t.Fatalf("one-project rollback accepted: receipt=%+v err=%v", receipt, err)
	}
	assertSelectionKept(t, f.store, kept, receipt)
	// The index itself goes back to revision 4.
	receipt, err = f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: projectsTargets(t, "4", nil)}))
	if !errors.Is(err, ErrRollback) {
		t.Fatalf("index rollback accepted: receipt=%+v err=%v", receipt, err)
	}
	assertSelectionKept(t, f.store, kept, receipt)
	// A project dropped from a later index keeps its floor.
	dropped := projectsTargets(t, "7", nil)
	delete(dropped, first)
	index := rebuildIndexWithout(t, dropped[ConstraintsProjectsIndexTargetPath], projectOf(t, first))
	dropped[ConstraintsProjectsIndexTargetPath] = index
	if _, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: dropped})); err != nil {
		t.Fatalf("index without one project rejected: %v", err)
	}
	reAdded := projectsTargets(t, "8", map[string]string{projectOf(t, first): "4"})
	if _, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: reAdded})); !errors.Is(err, ErrRollback) {
		t.Fatalf("re-added project below its retained floor accepted: %v", err)
	}
	if _, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: projectsTargets(t, "8", nil)})); err != nil {
		t.Fatalf("valid re-add rejected: %v", err)
	}
}

func rebuildIndexWithout(t *testing.T, raw []byte, project string) []byte {
	t.Helper()
	var document struct {
		Schema                 string                         `json:"schema"`
		Revision               string                         `json:"revision"`
		Purpose                string                         `json:"purpose"`
		EngineCapabilityDigest string                         `json:"engineCapabilityDigest"`
		Projects               []cncfcheck.ExternalIndexEntry `json:"projects"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	kept := document.Projects[:0]
	for _, entry := range document.Projects {
		if entry.Project != project {
			kept = append(kept, entry)
		}
	}
	document.Projects = kept
	out, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cncfcheck.ParseExternalIndex(out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestConstraintsProjectsRejectOversizeTargetBeforeStoreUse(t *testing.T) {
	f := newProjectsFixture(t)
	base := projectsTargets(t, "5", nil)
	if _, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: base})); err != nil {
		t.Fatal(err)
	}
	before := snapshotConstraintsStatusFiles(t, f.store)
	oversize := map[string][]byte{}
	for k, v := range base {
		oversize[k] = v
	}
	first, _ := firstProjects(base)
	oversize[first] = bytes.Repeat([]byte(" "), cncfcheck.MaxExternalTargetBytes+1)
	if _, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: oversize})); err == nil {
		t.Fatal("oversize project target accepted")
	}
	assertStatusDurableFilesUnchanged(t, before, snapshotConstraintsStatusFiles(t, f.store))
}

// TestSplitTargetsRoleEnforcesPerTargetCap exercises the trusted-set check
// directly, below the package and metadata gates that also reject oversize
// targets.
func TestSplitTargetsRoleEnforcesPerTargetCap(t *testing.T) {
	profile := constraintsProjectsProfile()
	role := metadata.Targets(time.Now().Add(time.Hour))
	hash := metadata.Hashes{"sha256": make([]byte, sha256Size)}
	role.Signed.Targets[profile.targetPath] = &metadata.TargetFiles{Length: 10, Hashes: hash, Path: profile.targetPath}
	project := cncfcheck.ProjectTargetPath("kubernetes")
	role.Signed.Targets[project] = &metadata.TargetFiles{Length: int64(cncfcheck.MaxExternalTargetBytes), Hashes: hash, Path: project}
	if err := validateSplitTargetsRole(role, profile); err != nil {
		t.Fatalf("target at the cap rejected: %v", err)
	}
	role.Signed.Targets[project].Length = int64(cncfcheck.MaxExternalTargetBytes) + 1
	if err := validateSplitTargetsRole(role, profile); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("target over the cap accepted: %v", err)
	}
	role.Signed.Targets[project].Length = 10
	role.Signed.Targets["knowledge/constraints.v1.json"] = &metadata.TargetFiles{Length: 10, Hashes: hash}
	if err := validateSplitTargetsRole(role, profile); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("foreign target accepted: %v", err)
	}
}

func TestConstraintsLayoutsFailClosedAcrossProfiles(t *testing.T) {
	// A single-target store keeps working with the new client.
	single := makeConstraintsFixture(t)
	if _, err := ImportConstraints(constraintsInitialRequest(single)); err != nil {
		t.Fatal(err)
	}
	opened, err := OpenSelectedCNCF(SelectionRequest{StoreRoot: single.store}, []string{"kubernetes"})
	if err != nil || !opened.Valid() || opened.PerProject() || opened.TrustReceipt().TargetPath != ConstraintsTargetPath {
		t.Fatalf("single-target store not readable: %+v err=%v", opened, err)
	}
	before := snapshotConstraintsStatusFiles(t, single.store)

	f := newProjectsFixture(t)
	split := f.write(t, knowledgefixture.ProjectsPackage{Targets: projectsTargets(t, "5", nil)})
	// The single-target profile refuses a per-project package before it
	// opens the store, with a layout error.
	_, err = ImportConstraints(ImportRequest{PackagePath: split, StoreRoot: single.store})
	if !errors.Is(err, ErrLayout) || !errors.Is(err, ErrInvalid) {
		t.Fatalf("single-target profile accepted per-project package: %v", err)
	}
	assertStatusDurableFilesUnchanged(t, before, snapshotConstraintsStatusFiles(t, single.store))
	if status, err := InspectConstraints(single.store); err != nil || status.State != "READY" {
		t.Fatalf("single-target store disturbed: %+v err=%v", status, err)
	}
	// The per-project profile refuses the single-target store.
	if _, err := ImportConstraintsProjects(ImportRequest{PackagePath: split, StoreRoot: single.store}); !errors.Is(err, ErrLayout) || !errors.Is(err, ErrIntegrity) {
		t.Fatalf("per-project profile used a single-target store: %v", err)
	}
	assertStatusDurableFilesUnchanged(t, before, snapshotConstraintsStatusFiles(t, single.store))
	// ... and a single-target package.
	if _, err := ImportConstraintsProjects(ImportRequest{PackagePath: single.p1, StoreRoot: filepath.Join(f.dir, "fresh"), BootstrapRootPath: single.root, BootstrapRootDigest: single.manifest.BootstrapRoot.Digest}); !errors.Is(err, ErrLayout) {
		t.Fatalf("per-project profile accepted single-target package: %v", err)
	}
	// A per-project store is refused by the single-target profile.
	if _, err := f.importPackage(split); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSelectedConstraints(SelectionRequest{StoreRoot: f.store}); !errors.Is(err, ErrLayout) {
		t.Fatalf("single-target profile opened per-project store: %v", err)
	}
}

func flipByte(raw []byte) []byte {
	out := append([]byte(nil), raw...)
	out[len(out)/2] ^= 0x01
	return out
}

func TestConstraintsProjectsStoredProjectTamperFailsClosed(t *testing.T) {
	f := newProjectsFixture(t)
	targets := projectsTargets(t, "5", nil)
	receipt, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: targets}))
	if err != nil {
		t.Fatal(err)
	}
	first, second := firstProjects(targets)
	stored := filepath.Join(f.store, filepath.FromSlash(receipt.AdmissionPath), "projects", projectOf(t, first)+".json")
	if err := os.WriteFile(stored, flipByte(targets[first]), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSelectedCNCF(SelectionRequest{StoreRoot: f.store}, []string{projectOf(t, first)}); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("tampered stored project opened: %v", err)
	}
	// Lazy opening of another project does not read the tampered file.
	if _, err := OpenSelectedCNCF(SelectionRequest{StoreRoot: f.store}, []string{projectOf(t, second)}); err != nil {
		t.Fatalf("untouched project unavailable: %v", err)
	}
	if status, err := InspectConstraintsProjects(f.store); err != nil || status.State != "INTEGRITY_FAILURE" {
		t.Fatalf("status after tamper=%+v err=%v", status, err)
	}
}

// rebindIndexEntry points one index entry at raw, giving the entry and the
// index the given revisions and copying the rule digest and expiry of raw.
func rebindIndexEntry(t *testing.T, indexRaw []byte, project string, raw []byte, indexRevision, entryRevision string) []byte {
	t.Helper()
	bundle, err := cncfcheck.ParseExternalBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	admission, err := bundle.Admission()
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Schema                 string                         `json:"schema"`
		Revision               string                         `json:"revision"`
		Purpose                string                         `json:"purpose"`
		EngineCapabilityDigest string                         `json:"engineCapabilityDigest"`
		Projects               []cncfcheck.ExternalIndexEntry `json:"projects"`
	}
	if err := json.Unmarshal(indexRaw, &document); err != nil {
		t.Fatal(err)
	}
	document.Revision = indexRevision
	for i := range document.Projects {
		if document.Projects[i].Project == project {
			document.Projects[i].Length, document.Projects[i].Digest = int64(len(raw)), digestBytes(raw)
			document.Projects[i].Revision, document.Projects[i].RuleDigest, document.Projects[i].EvidenceExpiresAt = entryRevision, admission.RuleDigest, admission.EvidenceExpiresAt
		}
	}
	out, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cncfcheck.ParseExternalIndex(out); err != nil {
		t.Fatal(err)
	}
	return out
}

// withoutFirstEntry returns raw, a project envelope, with its first entry
// removed: different bytes, same revision, still an envelope of that project.
func withoutFirstEntry(t *testing.T, raw []byte) []byte {
	t.Helper()
	var document map[string]json.RawMessage
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	var pack map[string]json.RawMessage
	if err := json.Unmarshal(document["pack"], &pack); err != nil {
		t.Fatal(err)
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(pack["entries"], &entries); err != nil || len(entries) < 2 {
		t.Fatalf("project has %d entries: %v", len(entries), err)
	}
	var err error
	if pack["entries"], err = json.Marshal(entries[1:]); err != nil {
		t.Fatal(err)
	}
	if document["pack"], err = json.Marshal(pack); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestConstraintsProjectsEqualRevisionMustKeepTheExactDigest covers the rule
// that a project whose revision equals its floor must also keep the digest it
// had at that revision.
func TestConstraintsProjectsEqualRevisionMustKeepTheExactDigest(t *testing.T) {
	f := newProjectsFixture(t)
	base := projectsTargets(t, "5", nil)
	var victim string
	for name, raw := range base {
		if name == ConstraintsProjectsIndexTargetPath {
			continue
		}
		var probe struct {
			Pack struct {
				Entries []json.RawMessage `json:"entries"`
			} `json:"pack"`
		}
		if json.Unmarshal(raw, &probe) == nil && len(probe.Pack.Entries) >= 2 && (victim == "" || name < victim) {
			victim = name
		}
	}
	if victim == "" {
		t.Fatal("no project with two entries")
	}
	receipt, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: base}))
	if err != nil {
		t.Fatal(err)
	}
	kept, err := loadSelectionAt(f.store)
	if err != nil {
		t.Fatal(err)
	}
	// Index revision 6; the victim keeps revision 5 but carries other bytes.
	changed := withoutFirstEntry(t, base[victim])
	relabelled := map[string][]byte{}
	for name, raw := range base {
		relabelled[name] = raw
	}
	relabelled[victim] = changed
	relabelled[ConstraintsProjectsIndexTargetPath] = rebindIndexEntry(t, base[ConstraintsProjectsIndexTargetPath], projectOf(t, victim), changed, "6", "5")
	rejected, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: relabelled}))
	if !errors.Is(err, ErrRollback) || !strings.Contains(err.Error(), victim) {
		t.Fatalf("equal revision with other bytes accepted: receipt=%+v err=%v", rejected, err)
	}
	assertSelectionKept(t, f.store, kept, rejected)
	verifiedAt, _ := time.Parse(time.RFC3339, receipt.TrustReceipt.VerifiedAt)
	if _, err := OpenHistoricalCNCF(SelectionRequest{StoreRoot: f.store, ExpectedRevision: "5", ExpectedBundleDigest: receipt.TrustReceipt.TargetDigest, ExpectedTrustReceiptDigest: receipt.TrustReceiptDigest}, verifiedAt, []string{projectOf(t, victim)}); err != nil {
		t.Fatalf("last good revision unavailable: %v", err)
	}
	// The same index revision with identical bytes is still accepted.
	if _, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: projectsTargets(t, "6", map[string]string{projectOf(t, victim): "5"})})); err != nil {
		t.Fatalf("equal revision with equal bytes rejected: %v", err)
	}
}

// TestProjectsTargetsHandsOutCopies: the pack is built once per revision,
// per-project revisions and rule pack, and every caller gets its own copy, so
// a caller that changes an entry or a byte of it cannot change what another
// caller reads, also when callers ask at the same time.
func TestProjectsTargetsHandsOutCopies(t *testing.T) {
	const revision = "77"
	// Callers asking at the same time see one pack, and each changes its own.
	seen := make([]string, 8)
	var wg sync.WaitGroup
	for i := range seen {
		wg.Add(1)
		go func(slot int) {
			defer wg.Done()
			targets := projectsTargets(t, revision, nil)
			first, second := firstProjects(targets)
			if first == "" || len(targets[ConstraintsProjectsIndexTargetPath]) == 0 || len(targets[second]) == 0 {
				t.Error("empty pack")
				return
			}
			seen[slot] = digestOf(targets, first, second)
			targets[ConstraintsProjectsIndexTargetPath] = []byte("{}")
			delete(targets, first)
			targets[second][0] ^= 1
		}(i)
	}
	wg.Wait()
	// A caller after them sees the whole pack, as every one of them saw it.
	targets := projectsTargets(t, revision, nil)
	first, second := firstProjects(targets)
	if first == "" || len(targets[second]) == 0 {
		t.Fatal("empty pack")
	}
	want := digestOf(targets, first, second)
	for _, got := range seen {
		if got != want {
			t.Fatal("a caller saw a changed pack")
		}
	}
	// The change on this copy is not seen by the next caller.
	targets[ConstraintsProjectsIndexTargetPath] = []byte("{}")
	delete(targets, first)
	targets[second][0] ^= 1
	again := projectsTargets(t, revision, nil)
	if got := digestOf(again, first, second); got != want {
		t.Fatal("the pack changed")
	}
}

// digestOf names the content of the index and of two project targets of a pack.
func digestOf(targets map[string][]byte, first, second string) string {
	return digestBytes(targets[ConstraintsProjectsIndexTargetPath]) + digestBytes(targets[first]) + digestBytes(targets[second])
}
