// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
)

// An intact, correctly signed store that this build cannot read (another
// engine capability, or a minimum client version above the build) is a prior
// selection the import may replace; every tamper of it stays an integrity
// failure and every rollback floor still holds.

// installForeignCapability adds, on top of the store the fixture already
// holds, one revision whose index carries another engine capability. This
// store is hand-built, because this build's import refuses such an index: the
// function does by hand what the import does after verification, and the
// resulting files are those an older program writes. skewProject, when set, stores another digest in that
// project's rollback floor at the same revision.
func installForeignCapability(t *testing.T, f *projectsFixture, revision, skewProject string, at time.Time) {
	t.Helper()
	readable := cachedTargets(t, revision, nil)
	index := readable[ConstraintsProjectsIndexTargetPath]
	foreign := regexp.MustCompile(`"engineCapabilityDigest":"sha256:[0-9a-f]{64}"`).ReplaceAll(index, []byte(`"engineCapabilityDigest":"sha256:`+strings.Repeat("cd", 32)+`"`))
	foreign = regexp.MustCompile(`"baseCapabilityDigest":"sha256:[0-9a-f]{64}"`).ReplaceAll(foreign, []byte(`"baseCapabilityDigest":"sha256:`+strings.Repeat("ef", 32)+`"`))
	if string(foreign) == string(index) {
		t.Fatal("capability digest not found in the index")
	}
	signed := map[string][]byte{}
	for name, raw := range readable {
		signed[name] = raw
	}
	signed[ConstraintsProjectsIndexTargetPath] = foreign
	path := f.write(t, knowledgefixture.ProjectsPackage{Targets: signed, SignedAt: at})

	profile := constraintsProjectsProfile()
	store, err := ensureStoreRoot(f.store)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	prior, err := loadCurrentTrustForProfile(store, profile)
	if err != nil {
		t.Fatal(err)
	}
	priorSelection, err := selectionDigestForProfile(store, profile, profile.admit)
	if err != nil {
		t.Fatal(err)
	}
	pkg, err := readImportPackageForProfile(path, profile)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if !at.IsZero() {
		now = at.UTC()
	}
	verified, err := verifyPackageForProfile(pkg, profile, prior, nil, "", &now, nil)
	if err != nil || !errors.Is(verified.refreshErr, ErrUnsupportedKnowledge) {
		t.Fatalf("the foreign package must verify and be unsupported: %v %v", err, verified.refreshErr)
	}
	admission, err := profile.admit(index)
	if err != nil {
		t.Fatal(err)
	}
	admission.EngineCapabilityDigest = "sha256:" + strings.Repeat("cd", 32)
	floors, err := advanceProjectFloors(verified.material.state.ProjectFloors, index)
	if err != nil {
		t.Fatal(err)
	}
	if skewProject != "" {
		for i := range floors {
			if floors[i].Project == skewProject {
				floors[i].Digest = "sha256:" + strings.Repeat("ab", 32)
			}
		}
	}
	material := verified.material
	material.state.ProjectFloors = floors
	material.state.RevisionFloor = revision
	material.state.RevisionFloorBundleDigest = digestBytes(foreign)
	stateRaw, err := marshalCanonical(material.state)
	if err != nil {
		t.Fatal(err)
	}
	material.stateDigest = digestBytes(stateRaw)
	if _, err = beginImportTransaction(store, importPending{PriorTrustStateDigest: prior.stateDigest, PriorSelectionDigest: priorSelection, InitialRootDigest: prior.state.InitialRootDigest, PackageDigest: pkg.digest, StartedAt: now.Format(time.RFC3339)}); err != nil {
		t.Fatal(err)
	}
	if _, err = persistTrustMaterial(store, material, now, nil); err != nil {
		t.Fatal(err)
	}
	receipt := TrustReceipt{
		APIVersion: trustReceiptV1, TrustSource: "OPERATOR_PROVISIONED",
		VerifiedAt: verified.verifiedAt.Format(time.RFC3339), InitialRootDigest: material.state.InitialRootDigest,
		RootHistory: append([]RootHistoryEntry(nil), material.state.RootHistory...), Root: material.state.Root,
		Timestamp: material.state.Timestamp, Snapshot: material.state.Snapshot, Targets: material.state.Targets,
		TargetPath: profile.targetPath, TargetLength: int64(len(foreign)), TargetDigest: digestBytes(foreign),
		KnowledgeRevision: admission.Revision, Purpose: admission.Purpose, EngineCapabilityDigest: admission.EngineCapabilityDigest, HasRule: admission.HasRule,
		RuleDigest: admission.RuleDigest, EvidenceExpiresAt: admission.EvidenceExpiresAt,
	}
	receiptRaw, err := marshalCanonical(receipt)
	if err != nil {
		t.Fatal(err)
	}
	receiptDigest := digestBytes(receiptRaw)
	rel := admissionRelative(digestBytes(foreign), receiptDigest)
	projects := map[string][]byte{}
	for name, raw := range readable {
		if name != ConstraintsProjectsIndexTargetPath {
			projects[projectOf(t, name)] = raw
		}
	}
	if err = persistProjects(store, rel, projects); err != nil {
		t.Fatal(err)
	}
	if err = persistAdmission(store, rel, foreign, receiptRaw, material.stateDigest); err != nil {
		t.Fatal(err)
	}
	selection := selectionPointer{APIVersion: selectionAPIVersion, Revision: revision, BundleDigest: digestBytes(foreign), TrustReceiptDigest: receiptDigest, TrustStateDigest: material.stateDigest}
	selectionRaw, err := marshalCanonical(selection)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.write("selection.json", selectionRaw, false); err != nil {
		t.Fatal(err)
	}
	if err = store.remove("import-pending.json"); err != nil {
		t.Fatal(err)
	}
}

// cachedTargets is projectsTargets, built once per revision and project
// revisions for the whole run and handed out as a fresh map, so a caller may
// replace entries.
func cachedTargets(t *testing.T, revision string, projectRevisions map[string]string) map[string][]byte {
	t.Helper()
	return projectsTargets(t, revision, projectRevisions)
}

// olderStores are the two ways a store is intact but unreadable here.
var olderStoreKinds = []string{"capability", "min-client"}

func buildOlderStore(t *testing.T, kind, skewProject string) *projectsFixture {
	t.Helper()
	return buildOlderStoreAt(t, kind, skewProject, time.Time{})
}

// importAtTime imports with a fixed clock, as a user did at that time.
func (f *projectsFixture) importAtTime(path string, at time.Time) (ImportReceipt, error) {
	if at.IsZero() {
		return f.importPackage(path)
	}
	req := ImportRequest{PackagePath: path, StoreRoot: f.store}
	if _, err := loadSelectionAt(f.store); err != nil {
		req.BootstrapRootPath, req.BootstrapRootDigest = f.root, f.repo.RootDigest
	}
	p := constraintsProjectsProfile()
	return importWithProfile(req, p, p.admit, at.UTC(), &at, nil)
}

// buildOlderStoreAt builds the store as of time at (zero is now): its
// metadata is signed at that time, so a time of five days ago leaves the
// stored timestamp, snapshot and targets expired today.
func buildOlderStoreAt(t *testing.T, kind, skewProject string, at time.Time) *projectsFixture {
	t.Helper()
	key := fmt.Sprintf("%s|%s|%d", kind, skewProject, at.Truncate(time.Hour).Unix())
	olderMu.Lock()
	tpl := olderTemplates[key]
	olderMu.Unlock()
	if tpl == nil {
		// Built once per kind, skew and hour for the whole run; every case
		// works on a copy (regular files and directories, same modes).
		f := buildOlderStoreUncached(t, kind, skewProject, at)
		selected := requireUnreadableUncached(t, f)
		tdir, err := os.MkdirTemp(olderTemplateRoot(t), "store-")
		if err != nil {
			t.Fatal(err)
		}
		store := filepath.Join(tdir, "projects-store")
		copyTree(t, f.store, store)
		tpl = &olderStoreTemplate{store: store, root: copyFixtureFile(t, f.root, tdir), repo: f.repo, version: f.version, selected: selected}
		olderMu.Lock()
		olderTemplates[key] = tpl
		olderMu.Unlock()
	}
	f := &projectsFixture{repo: tpl.repo, dir: t.TempDir(), version: tpl.version}
	f.store = filepath.Join(f.dir, "projects-store")
	copyTree(t, tpl.store, f.store)
	f.root = copyFixtureFile(t, tpl.root, f.dir)
	selected := tpl.selected
	f.unreadable = &selected
	withBuildVersion(t, "v0.1.0-beta.2")
	return f
}

type olderStoreTemplate struct {
	store, root string
	repo        *knowledgefixture.ProjectsRepository
	version     int64
	selected    selectionPointer
}

var (
	olderMu        sync.Mutex
	olderRoot      string
	olderTemplates = map[string]*olderStoreTemplate{}
)

// olderTemplateRoot is the folder of the built stores; TestMain removes it.
func olderTemplateRoot(t *testing.T) string {
	t.Helper()
	olderMu.Lock()
	defer olderMu.Unlock()
	if olderRoot == "" {
		dir, err := os.MkdirTemp("", "prufyx-older-")
		if err != nil {
			t.Fatal(err)
		}
		olderRoot = dir
	}
	return olderRoot
}

// A staged store that many cases start from is built once for the whole run
// as a template (stagedTemplate) and copied for each case (copyFixture): one
// import under the race detector takes about eighteen seconds, and no case
// needs a staging of its own unless the staging is what the case is about.

// storeTemplate is a store built once for the whole run, in a folder of the
// template root that TestMain removes. The kinds of template add what a case
// reads beside the store.
type storeTemplate struct {
	f *projectsFixture
}

// copyTo hands out a copy of the template's store in dir (a folder of the
// calling test).
func (tpl *storeTemplate) copyTo(t *testing.T, dir string) *projectsFixture {
	t.Helper()
	return copyFixture(t, tpl.f, dir)
}

// copyFixture hands out a fixture on a copy of the store of f and of its
// bootstrap root file, in dir: regular files and directories with the modes
// the store writes, no file shared with f or with another copy. The repository
// and the package version are shared, so a package the copy signs is the one
// f would sign, at the clock of f.
func copyFixture(t *testing.T, f *projectsFixture, dir string) *projectsFixture {
	t.Helper()
	out := &projectsFixture{repo: f.repo, dir: dir, version: f.version, unreadable: f.unreadable}
	out.store = filepath.Join(dir, "projects-store")
	copyTree(t, f.store, out.store)
	out.root = copyFixtureFile(t, f.root, dir)
	return out
}

// templateDir is a new folder of the template root.
func templateDir(t *testing.T, prefix string) string {
	t.Helper()
	dir, err := os.MkdirTemp(olderTemplateRoot(t), prefix)
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// templateCopy is copyFixture of a store that is a copy itself (an older
// store) into a folder of the template root, for a template built on it.
func templateCopy(t *testing.T, base *projectsFixture, prefix string) *projectsFixture {
	t.Helper()
	return copyFixture(t, base, templateDir(t, prefix))
}

// newTemplateFixture is newProjectsFixture whose store, root file and
// packages live in a folder of the template root, for a store built once for
// the whole run: the signing keys outlive the test that built it.
func newTemplateFixture(t *testing.T, prefix string) *projectsFixture {
	t.Helper()
	f := newProjectsFixtureKeys(t, false)
	f.dir = templateDir(t, prefix)
	f.store = filepath.Join(f.dir, "projects-store")
	f.root = copyFixtureFile(t, f.root, f.dir)
	return f
}

var (
	stagedMu sync.Mutex
	stagedBy = map[string]any{}
)

// stagedTemplate returns the template named key, built by build at its first
// use for the whole run. The mutex is held through the build, so one key is
// built once, also when tests ask at the same time; a failed build is not
// kept. The build runs under the calling test and puts the store in a folder
// of the template root.
func stagedTemplate[T any](t *testing.T, key string, build func(*testing.T) *T) *T {
	t.Helper()
	stagedMu.Lock()
	defer stagedMu.Unlock()
	if got, ok := stagedBy[key]; ok {
		return got.(*T)
	}
	built := build(t)
	stagedBy[key] = built
	return built
}

// TestStoreTemplateCopiesShareNoFile: every helper that hands out a staged
// store goes through copyFixture. Two copies of one template: a file of the
// first is changed and two deleted; the second copy, the template and a third
// copy taken afterwards keep the bytes and the digests they had, the root
// file included.
func TestStoreTemplateCopiesShareNoFile(t *testing.T) {
	tpl := lockStoreTemplate(t, "fresh store")
	want := treeDigest(t, tpl.f.store)
	// The bootstrap root of a fixture is root.json in its folder.
	rootWant := fileBytes(t, tpl.f.dir, "root.json")
	first := tpl.copyTo(t, t.TempDir())
	second := tpl.copyTo(t, t.TempDir())
	requireSameTree(t, want, treeDigest(t, second.store))
	rewrite(t, filepath.Join(first.store, "selection.json"), flipByte)
	deleted := []string{"clock-floor.json", filepath.Join("trust", "current.json")}
	for _, gone := range deleted {
		if err := os.Remove(filepath.Join(first.store, gone)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(first.root, []byte("another root"), 0o600); err != nil {
		t.Fatal(err)
	}
	after := treeDigest(t, first.store)
	if after["selection.json"] == want["selection.json"] {
		t.Fatal("the changed file of the first copy kept its digest")
	}
	for _, gone := range deleted {
		if _, ok := after[gone]; ok {
			t.Fatalf("%s is still in the first copy", gone)
		}
	}
	requireSameTree(t, want, treeDigest(t, second.store))
	requireSameTree(t, want, treeDigest(t, tpl.f.store))
	third := tpl.copyTo(t, t.TempDir())
	requireSameTree(t, want, treeDigest(t, third.store))
	for _, dir := range []string{second.dir, tpl.f.dir, third.dir} {
		if !bytes.Equal(fileBytes(t, dir, "root.json"), rootWant) {
			t.Fatalf("the root file in %s changed", dir)
		}
	}
}

func TestMain(m *testing.M) {
	code := m.Run()
	if olderRoot != "" {
		_ = os.RemoveAll(olderRoot)
	}
	os.Exit(code)
}

func copyFixtureFile(t *testing.T, src, dir string) string {
	t.Helper()
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	return writeConstraintsFixtureFile(t, dir, filepath.Base(src), raw)
}

func buildOlderStoreUncached(t *testing.T, kind, skewProject string, at time.Time) *projectsFixture {
	t.Helper()
	f := newProjectsFixtureKeys(t, false)
	switch kind {
	case "capability":
		if _, err := f.importAtTime(f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "4", nil), SignedAt: at}), at); err != nil {
			t.Fatal(err)
		}
		installForeignCapability(t, f, "5", skewProject, at)
	case "min-client":
		withBuildVersion(t, "dev")
		if _, err := f.importAtTime(f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "4", nil), SignedAt: at}), at); err != nil {
			t.Fatal(err)
		}
		base := cachedTargets(t, "5", nil)
		base[ConstraintsProjectsIndexTargetPath] = indexWithExtra(t, base[ConstraintsProjectsIndexTargetPath], `"minClientVersion":"v0.2.0"`)
		if _, err := f.importAtTime(f.write(t, knowledgefixture.ProjectsPackage{Targets: base, SignedAt: at}), at); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal(kind)
	}
	// The same release build for both kinds once the older store stands: it
	// is below the minimum of the min-client store (v0.2.0) and above the
	// minimum that mixed project revisions put in an index (v0.1.0-beta.2),
	// so a refusal below comes from the rule named by the case.
	withBuildVersion(t, "v0.1.0-beta.2")
	return f
}

// requireUnreadable proves the fixture is what it claims: the strict check
// fails with an integrity error and a read through the open path fails.
func requireUnreadable(t *testing.T, f *projectsFixture) selectionPointer {
	t.Helper()
	if f.unreadable != nil {
		// Proved once on the built store this copy was made from.
		return *f.unreadable
	}
	return requireUnreadableUncached(t, f)
}

func requireUnreadableUncached(t *testing.T, f *projectsFixture) selectionPointer {
	t.Helper()
	store, err := ensureStoreRoot(f.store)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	selected, err := loadSelection(store)
	if err != nil {
		t.Fatal(err)
	}
	profile := constraintsProjectsProfile()
	if err := validateStoredSelection(store, selected, profile, profile.admit); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("fixture store is readable: %v", err)
	}
	if _, err := OpenSelectedCNCF(SelectionRequest{StoreRoot: f.store}, []string{"cert-manager"}); err == nil {
		t.Fatal("fixture store opens")
	}
	return selected
}

func treeDigest(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if d.IsDir() {
			out[rel+"/"] = "dir"
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		out[rel] = hex.EncodeToString(sum[:])
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func requireSameTree(t *testing.T, before, after map[string]string) {
	t.Helper()
	for name, sum := range before {
		if after[name] != sum {
			t.Fatalf("store changed: %s", name)
		}
	}
	for name := range after {
		if _, ok := before[name]; !ok {
			t.Fatalf("store gained: %s", name)
		}
	}
}

func TestOlderStoreIsReplacedByReadablePackage(t *testing.T) {
	for _, kind := range olderStoreKinds {
		if !raceCase(t, kind, 0) {
			continue
		}
		t.Run(kind, func(t *testing.T) {
			f := buildOlderStore(t, kind, "")
			requireUnreadable(t, f)
			receipt, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "6", nil)}))
			if err != nil || receipt.Status != "IMPORTED" || !receipt.SelectionChanged || receipt.TrustReceipt.KnowledgeRevision != "6" {
				t.Fatalf("receipt=%+v err=%v", receipt, err)
			}
			status, err := InspectConstraintsProjects(f.store)
			if err != nil || status.State != "READY" || status.SelectedRevision != "6" {
				t.Fatalf("status=%+v err=%v", status, err)
			}
			first, _ := firstProjects(cachedTargets(t, "6", nil))
			if _, err := OpenSelectedCNCF(SelectionRequest{StoreRoot: f.store}, []string{projectOf(t, first)}); err != nil {
				t.Fatalf("open after the replacement: %v", err)
			}
		})
	}
}

// A package this build cannot read either is refused and leaves the older
// store exactly as it was.
func TestOlderStoreRefusesUnreadablePackage(t *testing.T) {
	for _, kind := range olderStoreKinds {
		if !raceCase(t, kind, 0) {
			continue
		}
		t.Run(kind, func(t *testing.T) {
			f := buildOlderStore(t, kind, "")
			kept := requireUnreadable(t, f)
			bad := cachedTargets(t, "6", nil)
			bad[ConstraintsProjectsIndexTargetPath] = indexWithExtra(t, bad[ConstraintsProjectsIndexTargetPath], `"minClientVersion":"v0.9.0"`)
			receipt, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: bad}))
			if !errors.Is(err, ErrUnsupportedKnowledge) {
				t.Fatalf("receipt=%+v err=%v", receipt, err)
			}
			assertSelectionKept(t, f.store, kept, receipt)
		})
	}
}

type tamper struct {
	name string
	do   func(t *testing.T, store string, selected selectionPointer)
}

func rewrite(t *testing.T, path string, change func([]byte) []byte) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, change(raw), 0o600); err != nil {
		t.Fatal(err)
	}
}

func firstProjectFile(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("no project files in %s: %v", dir, err)
	}
	return filepath.Join(dir, entries[0].Name())
}

var olderStoreTampers = []tamper{
	{"index", func(t *testing.T, store string, s selectionPointer) {
		rewrite(t, filepath.Join(store, admissionRelative(s.BundleDigest, s.TrustReceiptDigest), "target.json"), flipByte)
	}},
	{"empty index file", func(t *testing.T, store string, s selectionPointer) {
		rewrite(t, filepath.Join(store, admissionRelative(s.BundleDigest, s.TrustReceiptDigest), "target.json"), func([]byte) []byte { return nil })
	}},
	{"one project file", func(t *testing.T, store string, s selectionPointer) {
		rewrite(t, firstProjectFile(t, filepath.Join(store, admissionRelative(s.BundleDigest, s.TrustReceiptDigest), "projects")), flipByte)
	}},
	{"project file missing", func(t *testing.T, store string, s selectionPointer) {
		dir := filepath.Join(store, admissionRelative(s.BundleDigest, s.TrustReceiptDigest), "projects")
		victim := firstProjectFile(t, dir)
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(victim); err != nil {
			t.Fatal(err)
		}
	}},
	{"no project files", func(t *testing.T, store string, s selectionPointer) {
		dir := filepath.Join(store, admissionRelative(s.BundleDigest, s.TrustReceiptDigest), "projects")
		_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o700)
			}
			return nil
		})
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
	}},
	{"extra project file", func(t *testing.T, store string, s selectionPointer) {
		dir := filepath.Join(store, admissionRelative(s.BundleDigest, s.TrustReceiptDigest), "projects")
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "zz-extra.json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}},
	{"trust state", func(t *testing.T, store string, s selectionPointer) {
		rewrite(t, filepath.Join(store, "trust", "states", strings.TrimPrefix(s.TrustStateDigest, "sha256:"), "state.json"), flipByte)
	}},
	{"trust receipt", func(t *testing.T, store string, s selectionPointer) {
		rewrite(t, filepath.Join(store, admissionRelative(s.BundleDigest, s.TrustReceiptDigest), "trust-receipt.json"), flipByte)
	}},
	{"binding", func(t *testing.T, store string, s selectionPointer) {
		rewrite(t, filepath.Join(store, admissionRelative(s.BundleDigest, s.TrustReceiptDigest), "trust-state.json"), flipByte)
	}},
	{"selection pointer", func(t *testing.T, store string, s selectionPointer) {
		rewrite(t, filepath.Join(store, "selection.json"), flipByte)
	}},
	{"signed targets metadata", func(t *testing.T, store string, s selectionPointer) {
		rewrite(t, filepath.Join(store, "trust", "states", strings.TrimPrefix(s.TrustStateDigest, "sha256:"), "targets.json"), flipByte)
	}},
}

func TestOlderStoreTamperStaysIntegrity(t *testing.T) {
	for _, kind := range olderStoreKinds {
		for i, tc := range olderStoreTampers {
			if !raceCase(t, kind, i) {
				continue
			}
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				f := buildOlderStore(t, kind, "")
				selected := requireUnreadable(t, f)
				tc.do(t, f.store, selected)
				before := treeDigest(t, f.store)
				// No bootstrap root: the store already has its trust established,
				// whatever the tamper left of the selection pointer.
				_, err := ImportConstraintsProjects(ImportRequest{PackagePath: f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "6", nil)}), StoreRoot: f.store})
				if !errors.Is(err, ErrIntegrity) || errors.Is(err, ErrUnsupportedKnowledge) {
					t.Fatalf("tampered store: err=%v", err)
				}
				requireSameTree(t, before, treeDigest(t, f.store))
			})
		}
	}
}

// Rollback floors live in the trust state, not in the index, so they hold
// for a store whose index cannot be read.
func TestOlderStoreKeepsRollbackFloors(t *testing.T) {
	base := cachedTargets(t, "5", nil)
	first, _ := firstProjects(base)
	project := projectOf(t, first)
	type attempt struct {
		name    string
		skew    string
		targets func(t *testing.T) map[string][]byte
		pkg     func(f *projectsFixture, t *testing.T, targets map[string][]byte) string
	}
	plain := func(f *projectsFixture, t *testing.T, targets map[string][]byte) string {
		return f.write(t, knowledgefixture.ProjectsPackage{Targets: targets})
	}
	attempts := []attempt{
		{"older revision", "", func(t *testing.T) map[string][]byte { return cachedTargets(t, "3", nil) }, plain},
		{"same revision other digest", "", func(t *testing.T) map[string][]byte { return cachedTargets(t, "5", nil) }, plain},
		{"one project older", "", func(t *testing.T) map[string][]byte { return cachedTargets(t, "6", map[string]string{project: "4"}) }, plain},
		{"project same revision other digest", project, func(t *testing.T) map[string][]byte { return cachedTargets(t, "6", map[string]string{project: "5"}) }, plain},
		{"older timestamp, snapshot and targets metadata", "", func(t *testing.T) map[string][]byte { return cachedTargets(t, "6", nil) }, func(f *projectsFixture, t *testing.T, targets map[string][]byte) string {
			raw, err := f.repo.Package(knowledgefixture.ProjectsPackage{Version: 1, Targets: targets})
			if err != nil {
				t.Fatal(err)
			}
			return writeConstraintsFixtureFile(t, f.dir, "package-older-metadata.tar", raw)
		}},
	}
	for _, kind := range olderStoreKinds {
		for i, tc := range attempts {
			if kind == "min-client" && tc.skew != "" {
				continue // the floor skew is a hand-built state
			}
			if !raceCase(t, kind, i) {
				continue
			}
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				f := buildOlderStore(t, kind, tc.skew)
				kept := requireUnreadable(t, f)
				storeBefore := treeDigest(t, f.store)
				receipt, err := f.importPackage(tc.pkg(f, t, tc.targets(t)))
				if err == nil || receipt.SelectionChanged || receipt.Status == "IMPORTED" {
					t.Fatalf("rollback accepted: receipt=%+v err=%v", receipt, err)
				}
				if tc.name == "older timestamp, snapshot and targets metadata" {
					if !errors.Is(err, ErrFeedBehind) && !errors.Is(err, ErrRollback) {
						t.Fatalf("older metadata: %v", err)
					}
				} else if !errors.Is(err, ErrRollback) {
					t.Fatalf("not a rollback refusal: %v", err)
				}
				assertSelectionKept(t, f.store, kept, receipt)
				// The admission the old program reads, and the floors of the
				// trust state it names, are untouched.
				rel := admissionRelative(kept.BundleDigest, kept.TrustReceiptDigest)
				stateName := "trust/states/" + strings.TrimPrefix(kept.TrustStateDigest, "sha256:")
				after := treeDigest(t, f.store)
				for name, sum := range storeBefore {
					slash := filepath.ToSlash(name)
					if strings.HasPrefix(slash, rel) || strings.HasPrefix(slash, stateName) || slash == "selection.json" {
						if after[name] != sum {
							t.Fatalf("readable state changed: %s", name)
						}
					}
				}
				// The floors are the ones of the kept state: a second, good
				// update above them still imports.
				good, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "7", nil)}))
				if err != nil || good.Status != "IMPORTED" || good.TrustReceipt.KnowledgeRevision != "7" {
					t.Fatalf("second good update refused: %+v err=%v", good, err)
				}
			})
		}
	}
}

// An import cut at each stage and started again completes; a failure after
// the cut reports the selection truthfully instead of an unreadable store.
func TestOlderStoreInterruptedImportResumes(t *testing.T) {
	stages := []string{"pending-published", "refresh-returned", "trust-pointer-published", "revision-floor-pointer-published", "admission-published", "selection-published", "before-pending-clear"}
	cut := errors.New("cut")
	for _, kind := range olderStoreKinds {
		for i, stage := range stages {
			if !raceCase(t, kind, i) {
				continue
			}
			t.Run(kind+"/"+stage, func(t *testing.T) {
				f := buildOlderStore(t, kind, "")
				kept := requireUnreadable(t, f)
				next := f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "6", nil)})
				p := constraintsProjectsProfile()
				hook := func(got string, _ *storeFS) error {
					if got == stage {
						return cut
					}
					return nil
				}
				req := ImportRequest{PackagePath: next, StoreRoot: f.store}
				receipt, err := importWithProfile(req, p, p.admit, time.Time{}, nil, hook)
				if !errors.Is(err, cut) {
					t.Fatalf("cut error=%v receipt=%+v", err, receipt)
				}
				if errors.Is(err, ErrIntegrity) {
					t.Fatalf("a cut import reports the store as damaged: %v", err)
				}
				selectionStages := stage == "selection-published" || stage == "before-pending-clear"
				if !selectionStages && receipt.Status != "" && receipt.SelectionChanged {
					t.Fatalf("selection reported changed before it was written: %+v", receipt)
				}
				if !selectionStages {
					assertSelectionKept(t, f.store, kept, ImportReceipt{})
				}
				done, err := importWithProfile(req, p, p.admit, time.Time{}, nil, nil)
				if err != nil || done.Status != "IMPORTED" || done.TrustReceipt.KnowledgeRevision != "6" {
					t.Fatalf("resume: %+v err=%v", done, err)
				}
				status, err := InspectConstraintsProjects(f.store)
				if err != nil || status.State != "READY" || status.SelectedRevision != "6" {
					t.Fatalf("status=%+v err=%v", status, err)
				}
			})
		}
	}
}
