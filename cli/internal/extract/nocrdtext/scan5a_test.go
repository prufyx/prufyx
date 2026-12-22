// SPDX-License-Identifier: AGPL-3.0-only

package nocrdtext

import (
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Red tests of phase 5a (trust read conditions B2-B10, C1-C3, C6). Every
// fixture is built in memory; nothing here is a committed tree entry.

const crdText = "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\n"

const pngMagic = "\x89PNG\r\n\x1a\n"

// oldTokens are the eight tokens of phase 1; newTokens are the C6a additions.
var (
	oldTokens = []string{
		"customresourcedefinition", "apiextensions", "customresource", "kubebuilder:",
		"controller-gen", "crd-generator", "kubernetesentity", "groupname=",
	}
	newTokens = []string{
		"crd", "openapiv3schema", "x-kubernetes-", "+groupname", "+genclient",
		"deepcopy-gen", "schemegroupversion", "constrainttemplate", "resourcegraphdefinition",
	}
)

func allTokens() []string { return append(append([]string{}, oldTokens...), newTokens...) }

func objID(tag, path string) string { return hex40(commitOf(tag) + ":" + path) }

// stopNames asserts a stop of the reason names the path.
func stopNames(t *testing.T, r Result, reason StopReason, path string) {
	t.Helper()
	for _, st := range r.Stops {
		if st.Reason == reason && slices.Contains(st.Paths, path) {
			return
		}
	}
	t.Fatalf("no stop %q naming %q in %+v", reason, path, r.Stops)
}

// --- B2: every blob of every class is byte-searched --------------------------

// Reuses phase 1: TestDefinitionTextAnywhereIsNoPositive (token anywhere).
func TestScanHitsDefinitionInFileNamedPNG(t *testing.T) {
	r := scanAll(withClean(f("assets/logo.png", crdText)))
	wantNoRecord(t, r, StopTokenHit)
	stopNames(t, r, StopTokenHit, "assets/logo.png")
}

func TestScanHitsTokenInsideHarmlessBinary(t *testing.T) {
	body := pngMagic + "\x00\x00\x00\rIHDR\x00\x00" + "kind: CustomResourceDefinition" + "\x00\xff"
	r := scanAll(withClean(f("assets/logo.png", body)))
	wantNoRecord(t, r, StopTokenHit)
	stopNames(t, r, StopTokenHit, "assets/logo.png")
}

// Harmless is magic bytes AND extension; it lifts only the binary stop.
func TestScanHarmlessBinaryLiftsOnlyTheBinaryStop(t *testing.T) {
	if !slices.Contains(HarmlessBinaryExts, ".png") {
		t.Errorf(".png must be on the harmless list: %v", HarmlessBinaryExts)
	}
	img := pngMagic + "\x00\x00\x00\rIHDR\x00\x00\x01\x02"
	t.Run("magic and extension agree", func(t *testing.T) {
		fl := append(cleanTree(), f("assets/logo.png", img))
		s := newFake().tag("v1.0.0", fl...)
		checkPositive(t, s, []string{"v1.0.0"}, map[string][]file{"v1.0.0": fl})
	})
	t.Run("png name, no png magic", func(t *testing.T) {
		wantNoRecord(t, scanAll(withClean(f("assets/logo.png", "ab\x00\xff\xfe cd"))), StopBinary)
	})
	t.Run("png magic, other extension", func(t *testing.T) {
		wantNoRecord(t, scanAll(withClean(f("assets/logo.dat", img))), StopBinary)
	})
	t.Run("utf-16 text holding the token", func(t *testing.T) {
		u16 := "\xff\xfe"
		for _, c := range "kind: CustomResourceDefinition" {
			u16 += string(rune(c)) + "\x00"
		}
		wantNoRecord(t, scanAll(withClean(f("deploy/def.yaml", u16))), StopBinary)
	})
}

// --- B3: the scanner classifies bytes itself ---------------------------------

func TestScanIgnoresGitattributesBinaryMark(t *testing.T) {
	attrs := f(".gitattributes", "* binary\n*.yaml -text -diff\n*.txt binary\n")
	t.Run("marked file still hits", func(t *testing.T) {
		r := scanAll(withClean(attrs, f("deploy/definition.yaml", crdText), f("notes/a.txt", crdText)))
		wantNoRecord(t, r, StopTokenHit)
		stopNames(t, r, StopTokenHit, "deploy/definition.yaml")
		stopNames(t, r, StopTokenHit, "notes/a.txt")
	})
	t.Run("the mark does not make a text file binary or harmless", func(t *testing.T) {
		fl := append(cleanTree(), attrs)
		s := newFake().tag("v1.0.0", fl...)
		checkPositive(t, s, []string{"v1.0.0"}, map[string][]file{"v1.0.0": fl})
	})
}

// --- B4: entry modes ---------------------------------------------------------

func TestScanStopsOnSymlinkToFile(t *testing.T) {
	for name, target := range map[string]string{
		"target in the tree":      "config.yaml",
		"target outside the tree": "../../outside/definition.yaml",
	} {
		t.Run(name, func(t *testing.T) {
			r := scanAll(withClean(file{path: "deploy/link.yaml", mode: ModeSymlink, content: target}))
			wantNoRecord(t, r, StopSymlink)
			stopNames(t, r, StopSymlink, "deploy/link.yaml")
		})
	}
}

func TestScanStopsOnSymlinkToDirectory(t *testing.T) {
	r := scanAll(withClean(file{path: "docs", mode: ModeSymlink, content: "deploy"}))
	wantNoRecord(t, r, StopSymlink)
	stopNames(t, r, StopSymlink, "docs")
}

func TestScanStopsOnUnknownMode(t *testing.T) {
	for _, m := range []Mode{"100664", "100000", "000000", "040755"} {
		t.Run(string(m), func(t *testing.T) {
			r := scanAll(withClean(file{path: "deploy/odd.yaml", mode: m, content: "a: b\n"}))
			wantNoRecord(t, r, StopUnknownMode)
			stopNames(t, r, StopUnknownMode, "deploy/odd.yaml")
		})
	}
}

// Reuses phase 1: TestGitlinkStops. A .gitmodules file is itself a stop.
func TestScanStopsOnDeclaredSubmodule(t *testing.T) {
	m := "[submodule \"lib\"]\n\tpath = lib\n\turl = https://example.com/org/lib.git\n"
	r := scanAll(withClean(f(".gitmodules", m)))
	wantNoRecord(t, r, StopSubmoduleDeclared)
	stopNames(t, r, StopSubmoduleDeclared, ".gitmodules")
}

// --- B5: path names ----------------------------------------------------------

func TestScanHitsTokenInPathName(t *testing.T) {
	t.Run("old token in a path", func(t *testing.T) {
		r := scanAll(withClean(f("docs/CustomResourceDefinition-notes.txt", "plain words\n")))
		wantNoRecord(t, r, StopTokenHit)
		stopNames(t, r, StopTokenHit, "docs/CustomResourceDefinition-notes.txt")
	})
	t.Run("every listed token in a path, case folded", func(t *testing.T) {
		for _, tok := range allTokens() {
			p := "misc/" + strings.ToUpper(tok) + ".txt"
			r := scanAll(withClean(f(p, "plain words\n")))
			wantNoRecord(t, r, StopTokenHit)
			stopNames(t, r, StopTokenHit, p)
		}
	})
}

// --- B6: accounting and bounds -----------------------------------------------

func TestScanStopsOnMissingObject(t *testing.T) {
	t.Run("blob missing from the store", func(t *testing.T) {
		s := withClean()
		h := hooked{fakeSource: s, read: func(id string, b []byte, err error) ([]byte, error) {
			if id == objID("v1.0.0", "README.md") {
				return nil, fmt.Errorf("read %s: %w", id, ErrMissingObject)
			}
			return b, err
		}}
		wantNoRecord(t, Scan(h, testRepo, []string{"v1.0.0"}, scanTime), StopMissingObject)
	})
	t.Run("tree missing from the store", func(t *testing.T) {
		wantNoRecord(t, Scan(missingTree{withClean()}, testRepo, []string{"v1.0.0"}, scanTime), StopMissingObject)
	})
}

type missingTree struct{ *fakeSource }

func (missingTree) ListTree(string) (Listing, error) { return Listing{}, ErrMissingObject }

// Reuses phase 1: TestReadErrorStops and TestMissingBlobStops (other errors).
func TestScanStopsOnUnreadEntry(t *testing.T) {
	t.Run("short read", func(t *testing.T) {
		h := hooked{fakeSource: withClean(), read: func(id string, b []byte, err error) ([]byte, error) {
			if id == objID("v1.0.0", "main.go") && len(b) > 0 {
				return b[:len(b)-1], nil
			}
			return b, err
		}}
		wantNoRecord(t, Scan(h, testRepo, []string{"v1.0.0"}, scanTime), StopUnreadEntry)
	})
	t.Run("entry without an object id", func(t *testing.T) {
		h := hooked{fakeSource: withClean(), list: func(l Listing) Listing {
			l.Entries[0].ObjectID = ""
			return l
		}}
		wantNoRecord(t, Scan(h, testRepo, []string{"v1.0.0"}, scanTime), StopUnreadEntry)
	})
}

func TestScanStopsOverTreeBound(t *testing.T) {
	t.Run("entry count", func(t *testing.T) {
		h := hooked{fakeSource: withClean(), list: func(l Listing) Listing {
			for i := 0; i <= MaxListedEntries; i++ {
				l.Entries = append(l.Entries, Entry{Path: fmt.Sprintf("pad/%d.txt", i), Mode: ModeFile, ObjectID: hex40("pad"), Size: 1})
			}
			return l
		}}
		wantNoRecord(t, Scan(h, testRepo, []string{"v1.0.0"}, scanTime), StopOverTreeBound)
	})
	t.Run("total bytes", func(t *testing.T) {
		h := hooked{fakeSource: withClean(), list: func(l Listing) Listing {
			for i := 0; i <= MaxTotalBytes/MaxBlobBytes; i++ {
				l.Entries = append(l.Entries, Entry{Path: fmt.Sprintf("pad/%d.txt", i), Mode: ModeFile, ObjectID: hex40("pad"), Size: MaxBlobBytes})
			}
			return l
		}}
		wantNoRecord(t, Scan(h, testRepo, []string{"v1.0.0"}, scanTime), StopOverTreeBound)
	})
}

// --- B7: tag identity --------------------------------------------------------

func TestScanStopsOnTagPeelingToTree(t *testing.T) {
	for _, k := range []ObjectKind{KindTree, KindBlob} {
		t.Run(string(k), func(t *testing.T) {
			s := withClean()
			s.tagKind["v1.0.0"] = k
			wantNoRecord(t, scanAll(s), StopTagNotCommit)
		})
	}
}

func TestScanStopsOnTagMovedDuringScan(t *testing.T) {
	s := newFake().tag("v1.0.0", cleanTree()...).tag("v1.1.0", cleanTree()...)
	s.movedTag, s.moveAfter = "v1.0.0", 6 // moves after the last blob read
	r := scanAll(s)
	wantNoRecord(t, r, StopTagMoved)
	for _, st := range r.Stops {
		if st.Reason == StopTagMoved && st.Tag != "v1.0.0" {
			t.Fatalf("the moved tag is v1.0.0, got %q", st.Tag)
		}
	}
}

func TestScanIgnoresBranchNamedLikeTag(t *testing.T) {
	t.Run("only a branch carries the name", func(t *testing.T) {
		s := newFake()
		c := hex40("branch commit")
		s.branches["v1.0.0"] = c
		s.trees[c] = cleanTree()
		wantNoRecord(t, Scan(s, testRepo, []string{"v1.0.0"}, scanTime), StopTagUnresolved)
	})
	t.Run("tag and branch differ, the tag decides", func(t *testing.T) {
		s := withClean()
		c := hex40("branch commit")
		s.branches["v1.0.0"] = c
		s.trees[c] = append(cleanTree(), f("deploy/def.yaml", crdText))
		r := scanAll(s)
		if !r.Positive || len(r.Record.Tags) != 1 || r.Record.Tags[0].Commit != commitOf("v1.0.0") {
			t.Fatalf("the record must name the tag's commit and ignore the branch: %+v", r)
		}
	})
}

// --- B9: Go API types without a marker --------------------------------------

const goAPITypes = `package v1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var SchemeGroupVersion = schema.GroupVersion{Group: "example.io", Version: "v1"}

type Realm struct {
	metav1.TypeMeta   ` + "`json:\",inline\"`" + `
	metav1.ObjectMeta ` + "`json:\"metadata,omitempty\"`" + `
	Spec              RealmSpec ` + "`json:\"spec\"`" + `
}

type RealmSpec struct{ Name string }

func AddToScheme(s *runtime.Scheme) error {
	s.AddKnownTypes(SchemeGroupVersion, &Realm{})
	return nil
}
`

// The keycloak-shaped fixture of phase 1 stays (TestJavaAnnotatedType...).
func TestScanGoAPITypesWithoutMarkersIsNotPositive(t *testing.T) {
	low := strings.ToLower(goAPITypes)
	for _, tok := range oldTokens {
		if strings.Contains(low, tok) {
			t.Fatalf("fixture must hold none of the phase 1 tokens, has %q", tok)
		}
	}
	r := scanAll(withClean(f("api/v1/types.go", goAPITypes)))
	wantNoRecord(t, r, StopTokenHit)
	stopNames(t, r, StopTokenHit, "api/v1/types.go")
	for _, st := range r.Stops {
		if st.Reason == StopTokenHit && strings.ToLower(st.Token) != "schemegroupversion" {
			t.Fatalf("the hit is the scheme registration token, got %q", st.Token)
		}
	}
}

// --- B10: one negative fixture per chart or kustomize form ------------------

func TestScanChartAndKustomizeRemoteForms(t *testing.T) {
	dep := func(repo string) string {
		return "dependencies:\n- name: sub\n  version: 1.0.0\n  repository: " + repo + "\n"
	}
	forms := []struct {
		name, path, body string
		want             StopReason
	}{
		{"requirements.yaml", "charts/x/requirements.yaml", dep("https://charts.example.com"), StopChartDependency},
		{"chart oci", "charts/x/Chart.yaml", "apiVersion: v2\nname: x\n" + dep("oci://registry.example.com/charts"), StopChartDependency},
		{"chart file", "charts/x/Chart.yaml", "apiVersion: v2\nname: x\n" + dep("file://../sub"), StopChartDependency},
		{"chart alias", "charts/x/Chart.yaml", "apiVersion: v2\nname: x\n" + dep("\"@stable\""), StopChartDependency},
		{"requirements alias", "charts/x/requirements.yaml", dep("@stable"), StopChartDependency},
		{"helmCharts", "config/kustomization.yaml",
			"helmCharts:\n- name: x\n  repo: https://charts.example.com\n  version: 1.0.0\n", StopKustomizeRemote},
		{"components", "config/kustomization.yaml",
			"components:\n- https://example.com/org/comp//dir?ref=v1\n", StopKustomizeRemote},
		{"bases", "config/kustomization.yaml",
			"bases:\n- git@example.com:org/repo.git//base\n", StopKustomizeRemote},
		{"?ref=", "config/kustomization.yaml",
			"resources:\n- example.com/org/repo//path?ref=main\n", StopKustomizeRemote},
		{"ssh scheme", "config/kustomization.yaml",
			"resources:\n- ssh://git@example.com/org/repo.git//path\n", StopKustomizeRemote},
	}
	for _, c := range forms {
		t.Run(c.name, func(t *testing.T) {
			r := scanAll(withClean(f(c.path, c.body)))
			wantNoRecord(t, r, c.want)
			stopNames(t, r, c.want, c.path)
		})
	}
}

// --- C1/C2: archives and over-bound blobs are a stop, never read inside ----

// Reuses phase 1: TestArchivesStop and TestBlobOverBoundStops for the stop.
func TestScanStopsOnArchiveAndOverBoundWithoutReadingInside(t *testing.T) {
	t.Run("archive holding plain token text still stops as archive", func(t *testing.T) {
		r := scanAll(withClean(f("dist/src.tgz", crdText)))
		wantNoRecord(t, r, StopArchive)
		stopNames(t, r, StopArchive, "dist/src.tgz")
	})
	t.Run("over-bound blob is named and never requested", func(t *testing.T) {
		s := withClean(file{path: "data/big.txt", mode: ModeFile, content: crdText, size: MaxBlobBytes + 1})
		r := scanAll(s)
		wantNoRecord(t, r, StopOverBound)
		stopNames(t, r, StopOverBound, "data/big.txt")
		if slices.Contains(s.readLog, objID("v1.0.0", "data/big.txt")) {
			t.Fatal("an over-bound blob was read")
		}
	})
	t.Run("archive extension list is closed", func(t *testing.T) {
		for _, e := range []string{".tgz", ".tar", ".tar.gz", ".zip", ".jar", ".gz", ".xz", ".zst", ".whl"} {
			if !slices.Contains(ArchiveExts, e) {
				t.Fatalf("%s missing from ArchiveExts %v", e, ArchiveExts)
			}
		}
	})
}

// --- C3: no path skip --------------------------------------------------------

func TestScanHasNoPathSkip(t *testing.T) {
	for _, p := range []string{
		"vendor/mod/x.txt", "third_party/lib/x.txt", "test/data/x.txt", "tests/x.txt",
		"testdata/x.txt", "example/x.txt", "examples/foo/x.txt", "docs/x.txt",
		"CHANGELOG.md", "changelog/x.md", "node_modules/m/x.txt", ".github/x.txt", "hack/x.txt",
	} {
		t.Run(p, func(t *testing.T) {
			r := scanAll(withClean(f(p, "see "+crdText)))
			wantNoRecord(t, r, StopTokenHit)
			stopNames(t, r, StopTokenHit, p)
		})
	}
}

// --- C6a: each added token has a negative fixture ---------------------------

func TestEachAddedTokenAloneStops(t *testing.T) {
	for _, tok := range newTokens {
		t.Run(tok, func(t *testing.T) {
			r := scanAll(withClean(f("misc/file.txt", "x "+tok+" y\n")))
			wantNoRecord(t, r, StopTokenHit)
			stopNames(t, r, StopTokenHit, "misc/file.txt")
		})
	}
	t.Run("bare crd, mixed case, bytes", func(t *testing.T) {
		for _, w := range []string{"CRD", "Crd", "cRd", "crd"} {
			wantNoRecord(t, scanAll(withClean(f("misc/file.txt", "a "+w+" b\n"))), StopTokenHit)
		}
	})
	t.Run("bare crd, mixed case, paths", func(t *testing.T) {
		for _, p := range []string{"deploy/CRD/x.yaml", "crds/foo.yaml", "config/Crd.yaml", "a/b/crd"} {
			r := scanAll(withClean(f(p, "plain words\n")))
			wantNoRecord(t, r, StopTokenHit)
			stopNames(t, r, StopTokenHit, p)
		}
	})
}

// --- C6b: the version pins code, lists and bounds ---------------------------

// pinnedScannerDigests maps a scanner version to the digest of its code, token
// list, harmless list, archive list and bounds. A byte change without a new
// version fails the test. 5a phase 2 fills the entry.
var pinnedScannerDigests = map[string]string{ScannerVersion: "13501a302e3466907c9c6e6cec65714661097b8a8a57cdd176bd79810d25fbf7"}

func TestScannerVersionPinsCodeAndLists(t *testing.T) {
	p := CurrentParams()
	base := p.Digest()
	if base == "" || p.CodeDigest == "" || len(p.Tokens) == 0 || len(p.HarmlessExts) == 0 || len(p.ArchiveExts) == 0 {
		t.Fatalf("parameters or digest empty: %+v digest %q", p, base)
	}
	if ScannerDigest() != base {
		t.Fatalf("ScannerDigest %q is not the parameter digest %q", ScannerDigest(), base)
	}
	want := pinnedScannerDigests[ScannerVersion]
	if want == "" {
		t.Fatalf("no digest pinned for scanner version %q (5a phase 2 sets it)", ScannerVersion)
	}
	if base != want {
		t.Fatalf("scanner bytes changed without a version bump: digest %s, pinned %s", base, want)
	}
	mut := map[string]func(*Params){
		"code":          func(q *Params) { q.CodeDigest += "x" },
		"token added":   func(q *Params) { q.Tokens = append(slices.Clone(q.Tokens), "extra-token") },
		"token removed": func(q *Params) { q.Tokens = slices.Clone(q.Tokens)[1:] },
		"harmless":      func(q *Params) { q.HarmlessExts = append(slices.Clone(q.HarmlessExts), ".extra") },
		"archive":       func(q *Params) { q.ArchiveExts = append(slices.Clone(q.ArchiveExts), ".extra") },
		"blob bound":    func(q *Params) { q.MaxBlobBytes++ },
		"entry bound":   func(q *Params) { q.MaxListedEntries++ },
		"total bound":   func(q *Params) { q.MaxTotalBytes++ },
	}
	for name, m := range mut {
		q := p
		m(&q)
		if q.Digest() == base {
			t.Fatalf("changing %s does not change the digest", name)
		}
	}
	if p.MaxBlobBytes != MaxBlobBytes || p.MaxListedEntries != MaxListedEntries || p.MaxTotalBytes != MaxTotalBytes {
		t.Fatalf("parameters do not carry the package bounds: %+v", p)
	}
}

// --- C5: the record's tag set is exactly the report window ------------------

func TestRecordTagSetMustEqualReportWindow(t *testing.T) {
	// The window check does not depend on the digest, so the record is built
	// by hand (no Digest stub involved).
	mk := func(tags ...string) Record {
		r := Record{RepoID: testRepo.ID, Repo: testRepo.Name}
		for _, tg := range tags {
			r.Tags = append(r.Tags, TagEntry{Tag: tg, Commit: commitOf(tg)})
		}
		return r
	}
	r := mk("v1.0.0", "v1.1.0", "v1.2.0")
	same := []string{"v1.0.0", "v1.1.0", "v1.2.0"}
	if err := CheckWindow(r, same); err != nil {
		t.Fatalf("an equal window was refused: %v", err)
	}
	if err := CheckWindow(r, []string{"v1.2.0", "v1.0.0", "v1.1.0"}); err != nil {
		t.Fatalf("the order of the window must not matter: %v", err)
	}
	for name, w := range map[string][]string{
		"record has one tag more":      {"v1.0.0", "v1.1.0"},
		"record has one tag fewer":     {"v1.0.0", "v1.1.0", "v1.2.0", "v1.3.0"},
		"one tag differs":              {"v1.0.0", "v1.1.0", "v1.2.1"},
		"empty window":                 nil,
		"duplicate in the window":      {"v1.0.0", "v1.1.0", "v1.1.0"},
		"window of another length too": {"v1.0.0"},
	} {
		if err := CheckWindow(r, w); err == nil {
			t.Fatalf("%s: a record that is not the window was accepted", name)
		}
	}
	dup := mk("v1.0.0", "v1.1.0", "v1.1.0") // same length as the window
	if err := CheckWindow(dup, same); err == nil {
		t.Fatal("a record with a duplicated tag was accepted")
	}
}

// --- E1: import graph --------------------------------------------------------

// The package imports the standard library only (so none of the engine, rule,
// attestation, extractor-verdict or report packages), and no other non-test
// file of the module imports it (the one report reader file is 5b).
func TestRecordPackageImportGraph(t *testing.T) {
	const self = "github.com/prufyx/prufyx/cli/internal/extract/nocrdtext"
	for _, p := range importsOf(t, ".", false) {
		for _, imp := range p.imports {
			if first, _, _ := strings.Cut(imp, "/"); strings.Contains(first, ".") {
				t.Fatalf("%s imports %q: the package may import the standard library only", p.file, imp)
			}
		}
	}
	root := filepath.Join("..", "..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("module root not found: %v", err)
	}
	here, _ := filepath.Abs(".")
	for _, p := range importsOf(t, root, true) {
		if abs, _ := filepath.Abs(filepath.Dir(p.file)); abs == here {
			continue
		}
		if slices.Contains(p.imports, self) {
			t.Fatalf("%s imports the record package", p.file)
		}
	}
}

// --- F3: fixtures are synthetic ---------------------------------------------

// The package directory holds Go files only: no testdata, no committed symlink,
// gitlink, archive or binary. Every such fixture exists in memory.
func TestFixturesAreSynthetic(t *testing.T) {
	err := filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			t.Errorf("%s is a symlink", p)
		}
		if d.IsDir() {
			if p != "." {
				t.Errorf("%s: no sub-directory (no testdata) is allowed", p)
			}
			return nil
		}
		if filepath.Ext(p) != ".go" {
			t.Errorf("%s: only Go files may live here", p)
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if slices.Contains(b, 0) {
			t.Errorf("%s holds a NUL byte", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// The in-memory reader can build each class the scan must stop on.
	for _, m := range []Mode{ModeSymlink, ModeGitlink} {
		s := withClean(file{path: "x/y", mode: m})
		l, err := s.ListTree(s.tags["v1.0.0"])
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, e := range l.Entries {
			found = found || e.Mode == m
		}
		if !found {
			t.Fatalf("the in-memory reader cannot build mode %s", m)
		}
	}
	if errors.Is(errors.New("object missing from the store"), ErrMissingObject) {
		t.Fatal("ErrMissingObject must be a distinct sentinel")
	}
}

type fileImports struct {
	file    string
	imports []string
}

// importsOf lists the imports of the non-test Go files of root; recursive
// walks the whole tree below it (vendor and .git skipped).
func importsOf(t *testing.T, root string, recursive bool) []fileImports {
	t.Helper()
	var out []fileImports
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && (!recursive || d.Name() == "vendor" || d.Name() == ".git") {
				return fs.SkipDir
			}
			return nil
		}
		if filepath.Ext(p) != ".go" || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		af, err := parser.ParseFile(fset, p, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		fi := fileImports{file: p}
		for _, im := range af.Imports {
			fi.imports = append(fi.imports, strings.Trim(im.Path.Value, `"`))
		}
		out = append(out, fi)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatalf("no Go files found below %s", root)
	}
	return out
}
