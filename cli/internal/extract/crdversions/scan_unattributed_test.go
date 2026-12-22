// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract"
)

// A definition outside the listed paths that no file of the inventory holds
// is of no group of the release, is related to none of them and to none the
// reviewed table lists under the target, and no row of the table lists under
// the target or under two projects, does not keep a line attestation away:
// its file is recorded with the class unattributed and carried exactly as an
// extra definition is, so a definition that vanishes, or a served version it
// drops, still refuses the pair.
//
// These tests are written before the change that gives the class. They
// compile against the package as it is: a positive fails by assertion until
// the change lands; every other test passes today and must stay green.
//
// The fixture files are upstream bytes; testdata/unattributed/PROVENANCE.txt
// names the repository, tag, commit, path and digest of each.

const (
	// unattributedClass is the class of such a file until the package names
	// it by a constant.
	unattributedClass = "unattributed"
	// noTableRowText is what the detail of such a finding says of the
	// reviewed table.
	noTableRowText = "no row of the reviewed table"
	// uaListed is the listed path of the pairs these tests run.
	uaListed = "artifacts/crds.yaml"
	// otherGroup is a group related to no listed group of these tests (its
	// last two labels are toybox.dev), that is no documentation name, lies in
	// no reserved namespace and has no row in the reviewed table.
	otherGroup = "gizmos.toybox.dev"
	// uaKite is a definition of otherGroup: kites.<group>.
	uaKite = "kites." + otherGroup
)

// uaListedDoc is the listed definition of a quiet pair: Alpha, version v1.
var uaListedDoc = crd("Alpha", "v1")

// legacyIn renders legacyCRD under another group.
func legacyIn(group, kind string, versions ...string) string {
	return strings.ReplaceAll(legacyCRD(kind, versions...), synthGroup, group)
}

// specIn is the spec body of a definition of group (kind, plural) with its
// versions, as the spec-include shape holds it in its included file.
func specIn(group, kind, plural string, versions ...string) string {
	return strings.NewReplacer(synthGroup, group, "Widget", kind, "widgets", plural).Replace(kindDefault(specBody(versions...)))
}

// uaGroups are the groups the table lists for the target.
func uaGroups(names ...string) []customresources.Group {
	var out []customresources.Group
	for _, n := range names {
		out = append(out, customresources.Group{Name: n})
	}
	return out
}

// uaTree is one release's tree: the listed document, beside files.
func uaTree(listed string, files map[string]string) map[string]string {
	out := map[string]string{uaListed: listed}
	for p, c := range files {
		out[p] = c
	}
	return out
}

// uaRun runs the releases with the attesting synthetic target: uaListed is
// its one listed path, and the reviewed table holds the row of the target
// alone, with groups. Every release holds uaListed.
func uaRun(t *testing.T, groups []customresources.Group, exclude []Exclusion, releases ...release) *extract.Output {
	t.Helper()
	out, _ := uaRunX(t, groups, exclude, releases...)
	return out
}

// uaRunX is uaRun and the extractor, whose cached scan records are what a
// test reads of the scan's unexported maps (carried, copied, nested): the
// written proof holds none of them.
func uaRunX(t *testing.T, groups []customresources.Group, exclude []Exclusion, releases ...release) (*extract.Output, *Extractor) {
	t.Helper()
	tg := attestingTarget(exclude...)
	tg.Paths, tg.MinFrom = []PathSpec{{Path: uaListed}}, [2]int{0, 0}
	for _, r := range releases {
		if _, ok := r.files[uaListed]; !ok {
			t.Fatalf("release %s does not hold the listed path %s", r.tag, uaListed)
		}
	}
	s := newSynth(releases...)
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	x := New(tg).WithIndex(customresources.NewIndex([]customresources.Project{{Slug: tg.Project, Groups: groups}}))
	out, err := extract.Run(context.Background(), x, ReleaseTags(x, s), s, extract.Options{Repo: repo, DerivedAt: derivedAt})
	must(t, err)
	return out, x
}

// uaScan is the scan record the extractor cached for the release's tag, as
// the scan holds it in memory.
func uaScan(t *testing.T, x *Extractor, tag string) *ScanRecord {
	t.Helper()
	x.mu.Lock()
	defer x.mu.Unlock()
	sc := x.scans[commitOf(tag)]
	if sc == nil {
		t.Fatalf("the extractor cached no scan for %s", tag)
	}
	return sc
}

// uaPair runs the pair 1.0.0 -> 1.1.0: the listed paths hold listed at both
// releases, from and to lie beside them. It returns the pair, its proof and
// the run.
func uaPair(t *testing.T, listed string, groups []customresources.Group, from, to map[string]string, exclude ...Exclusion) (extract.PairRecord, PairProof, *extract.Output) {
	t.Helper()
	p, proof, out, _ := uaPairX(t, listed, groups, from, to, exclude...)
	return p, proof, out
}

// uaPairX is uaPair and the extractor (uaRunX).
func uaPairX(t *testing.T, listed string, groups []customresources.Group, from, to map[string]string, exclude ...Exclusion) (extract.PairRecord, PairProof, *extract.Output, *Extractor) {
	t.Helper()
	out, x := uaRunX(t, groups, exclude, release{"v1.0.0", uaTree(listed, from)}, release{"v1.1.0", uaTree(listed, to)})
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	return p, proof, out, x
}

// uaFinding is the finding of path in the scan (the test fails when the scan
// or the finding is missing).
func uaFinding(t *testing.T, s *ScanRecord, path string) *Finding {
	t.Helper()
	if s == nil {
		t.Fatalf("no scan: the finding of %s cannot be read", path)
	}
	f := findingOf(s, path)
	if f == nil {
		t.Fatalf("no finding for %s in %+v", path, s.Findings)
	}
	return f
}

// uaFixture reads a fixture file under testdata/unattributed/<dir>.
func uaFixture(t *testing.T, dir, rel string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "unattributed", dir, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// uaAdmitted checks the finding of one definition file the rule admits: its
// class and its reason (the form the file was read in); the names and the
// served members exactly as the file states them; where it lies; a detail
// that names each definition's group, says that no row of the reviewed table
// lists it and names the listed groups it was compared with; and no word
// that says whose definition it is or whether it is installed.
func uaAdmitted(t *testing.T, f *Finding, reason, location string, crds, served, compared []string) {
	t.Helper()
	if f.Class != unattributedClass {
		t.Fatalf("%s: class %q (reason %q), want %q", f.Path, f.Class, f.Reason, unattributedClass)
	}
	if f.Reason != reason || f.Location != location {
		t.Fatalf("%s: reason %q at %q, want %q at %q", f.Path, f.Reason, f.Location, reason, location)
	}
	if !slices.Equal(f.CRDs, crds) || !slices.Equal(f.Served, served) {
		t.Fatalf("%s: defines %v and serves %v, want %v and %v", f.Path, f.CRDs, f.Served, crds, served)
	}
	if len(f.Foreign) != 0 || len(f.Reserved) != 0 || f.blocks() || f.opaque() || f.unreadable() {
		t.Fatalf("%s: foreign %v, reserved %v, blocking %v, opaque %v, unreadable %v", f.Path, f.Foreign, f.Reserved, f.blocks(), f.opaque(), f.unreadable())
	}
	wants := append([]string{noTableRowText}, compared...)
	for _, c := range crds {
		_, group, _ := strings.Cut(c, ".")
		wants = append(wants, group)
	}
	for _, want := range wants {
		if !strings.Contains(f.Detail, want) {
			t.Fatalf("%s: detail %q does not name %q", f.Path, f.Detail, want)
		}
	}
	for _, word := range []string{"foreign", "third-party", "third party", "external", "not installed"} {
		if strings.Contains(strings.ToLower(f.Detail), word) {
			t.Fatalf("%s: detail %q says %q of the definition", f.Path, f.Detail, word)
		}
	}
}

// uaCarried checks a pair the rule admits: it is attested over two clean
// scans; the file is carried at both releases and never copied (read from
// the scans the extractor holds in memory, since the written proof carries
// neither map); and the record of each line lists the finding, with its
// class, at every release of the line (so the record carries, per release,
// what was admitted).
func uaCarried(t *testing.T, x *Extractor, p extract.PairRecord, proof PairProof, a *extract.PairAttestation, attestations int, path string) {
	t.Helper()
	if !attestedOf(p, proof, a, attestations) {
		t.Fatalf("pair %s %q, attestation %+v (%d), completeness %+v", p.Status, p.Reason, a, attestations, proof.Completeness)
	}
	if proof.Lines == nil {
		t.Fatal("the proof holds no lines record")
	}
	for _, inv := range []*Inventory{proof.From, proof.To} {
		sc := uaScan(t, x, inv.Tag)
		if len(sc.carried[path]) == 0 {
			t.Fatalf("%s: %s is not carried: %v", inv.Tag, path, sc.carried)
		}
		if len(sc.copied[path]) != 0 || slices.Contains(sc.Copies, path) {
			t.Fatalf("%s: %s is taken for a copy: %v %v", inv.Tag, path, sc.Copies, sc.copied)
		}
		for _, c := range sc.CopyRecords {
			if c.Path == path {
				t.Fatalf("%s: %s has a copy record: %+v", inv.Tag, path, c)
			}
		}
	}
	for _, line := range []LineRecord{proof.Lines.From, proof.Lines.To} {
		if len(line.Tags) == 0 {
			t.Fatalf("line %q holds no release", line.Line)
		}
		for _, lt := range line.Tags {
			if !lt.ScanClean {
				t.Fatalf("%s: the record says the scan is not clean", lt.Tag)
			}
			n := 0
			for _, sf := range lt.ScanFindings {
				if sf.Path != path {
					continue
				}
				n++
				if sf.Class != unattributedClass {
					t.Fatalf("%s: the record holds %s as %s", lt.Tag, path, sf.Class)
				}
			}
			if n != 1 {
				t.Fatalf("%s: the record lists %s %d times, want once", lt.Tag, path, n)
			}
		}
	}
}

// uaReasons checks that the completeness reasons hold every text in wants.
func uaReasons(t *testing.T, proof PairProof, wants ...string) {
	t.Helper()
	if proof.Completeness == nil {
		t.Fatal("no completeness record")
	}
	joined := strings.Join(proof.Completeness.Reasons, "\n")
	for _, want := range wants {
		if !strings.Contains(joined, want) {
			t.Fatalf("reasons lack %q: %v", want, proof.Completeness.Reasons)
		}
	}
}

// uaRefused checks that a pair is not attested and holds no attestation.
func uaRefused(t *testing.T, p extract.PairRecord, proof PairProof, out *extract.Output) {
	t.Helper()
	if proof.Completeness == nil || proof.Completeness.Attestable || len(out.Attestations) != 0 {
		t.Fatalf("pair %s %q is attested: %+v (%d)", p.Status, p.Reason, proof.Completeness, len(out.Attestations))
	}
}

// uaStaysExtra checks that the finding of path is an extra definition that
// keeps the pair from being attested, never the admitted class, and with
// reason when one is given. It returns the finding.
func uaStaysExtra(t *testing.T, p extract.PairRecord, proof PairProof, out *extract.Output, path, reason string) *Finding {
	t.Helper()
	f := uaFinding(t, proof.To.Scan, path)
	if f.Class != ClassExtra || f.Class == unattributedClass || !f.blocks() {
		t.Fatalf("%s: class %q (reason %q), want %q: %+v", path, f.Class, f.Reason, ClassExtra, f)
	}
	if reason != "" && f.Reason != reason {
		t.Fatalf("%s: reason %q, want %q", path, f.Reason, reason)
	}
	uaRefused(t, p, proof, out)
	return f
}

// A definition file in the open tree, read in the v1beta1 form, that a
// standalone chart installs verbatim and that is of a group related to none
// of the project's: unattributed, carried, and the pair is attested.
func TestUnattributedFoundationDB(t *testing.T) {
	const path = "helm/fdb-operator/templates/crds/foundationdbcluster.yaml"
	crds := []string{"foundationdbclusters.apps.foundationdb.org"}
	served := []string{"apps.foundationdb.org/v1beta1/FoundationDBCluster"}
	files := map[string]string{path: uaFixture(t, "kanister-0.121.0", path)}
	p, proof, out, x := uaPairX(t, uaListedDoc, uaGroups(synthGroup), files, files)
	uaAdmitted(t, uaFinding(t, proof.From.Scan, path), "v1beta1-unattributed", "", crds, served, []string{synthGroup})
	uaAdmitted(t, uaFinding(t, proof.To.Scan, path), "v1beta1-unattributed", "", crds, served, []string{synthGroup})
	uaCarried(t, x, p, proof, pairAttestation(t, out, "1.0.0", "1.1.0"), len(out.Attestations), path)
}

// The same under a directory named tests, read in the v1 form.
func TestUnattributedOpenShiftRoute(t *testing.T) {
	const path = "tests/fixtures/route_crd.yaml"
	crds := []string{"routes.route.openshift.io"}
	served := []string{"route.openshift.io/v1/Route"}
	files := map[string]string{path: uaFixture(t, "grafana-operator-v5.21.0", path)}
	p, proof, out, x := uaPairX(t, uaListedDoc, uaGroups(synthGroup), files, files)
	uaAdmitted(t, uaFinding(t, proof.From.Scan, path), "v1-unattributed", "default: tests", crds, served, []string{synthGroup})
	uaAdmitted(t, uaFinding(t, proof.To.Scan, path), "v1-unattributed", "default: tests", crds, served, []string{synthGroup})
	uaCarried(t, x, p, proof, pairAttestation(t, out, "1.0.0", "1.1.0"), len(out.Attestations), path)
}

// A definition of two served versions: both are the file's served members.
func TestUnattributedDataVolume(t *testing.T) {
	const path = "operators/tests/crds/datavolume.yaml"
	crds := []string{"datavolumes.cdi.kubevirt.io"}
	served := []string{"cdi.kubevirt.io/v1alpha1/DataVolume", "cdi.kubevirt.io/v1beta1/DataVolume"}
	files := map[string]string{path: uaFixture(t, "crownlabs-v0.16.0", path)}
	p, proof, out, x := uaPairX(t, uaListedDoc, uaGroups(synthGroup), files, files)
	uaAdmitted(t, uaFinding(t, proof.From.Scan, path), "v1-unattributed", "default: tests", crds, served, []string{synthGroup})
	uaAdmitted(t, uaFinding(t, proof.To.Scan, path), "v1-unattributed", "default: tests", crds, served, []string{synthGroup})
	uaCarried(t, x, p, proof, pairAttestation(t, out, "1.0.0", "1.1.0"), len(out.Attestations), path)
}

// Two definition files of one release under a directory named examples, of
// two unrelated groups: both are admitted, and the pair is attested.
func TestUnattributedToyDefinitions(t *testing.T) {
	const (
		foo = "deploy/examples/crd-foo.yaml"
		mdb = "deploy/examples/crd-mangodb.yaml"
	)
	files := map[string]string{
		foo: uaFixture(t, "kbind-v0.5.0", foo),
		mdb: uaFixture(t, "kbind-v0.5.0", mdb),
	}
	p, proof, out, x := uaPairX(t, uaListedDoc, uaGroups(synthGroup), files, files)
	for _, sc := range []*ScanRecord{proof.From.Scan, proof.To.Scan} {
		uaAdmitted(t, uaFinding(t, sc, foo), "v1-unattributed", "default: examples",
			[]string{"foos.bar.io"}, []string{"bar.io/v1alpha1/Foo"}, []string{synthGroup})
		uaAdmitted(t, uaFinding(t, sc, mdb), "v1-unattributed", "default: examples",
			[]string{"mangodbs.mangodb.com"}, []string{"mangodb.com/v1alpha1/MangoDB"}, []string{synthGroup})
	}
	uaCarried(t, x, p, proof, pairAttestation(t, out, "1.0.0", "1.1.0"), len(out.Attestations), foo)
	uaCarried(t, x, p, proof, pairAttestation(t, out, "1.0.0", "1.1.0"), len(out.Attestations), mdb)
}

// A vendored definition file under the vendor directory at two consecutive
// releases of its project (the file is byte-identical at both): unattributed
// at both, carried, and the pair of the two releases is attested. The
// release after them holds no such file; that pair is a loss row of
// TestUnattributedLossRefuses.
func TestUnattributedVendoredOpenShift(t *testing.T) {
	const rel = "vendor/github.com/openshift/api/config/v1/0000_00_cluster-version-operator_01_clusteroperator.crd.yaml"
	file := uaFixture(t, "kubernetes-nmstate-v0.82.0", rel)
	if later := uaFixture(t, "kubernetes-nmstate-v0.83.0", rel); later != file {
		t.Fatal("the vendored file differs between the two releases")
	}
	crds := []string{"clusteroperators.config.openshift.io"}
	served := []string{"config.openshift.io/v1/ClusterOperator"}
	out, x := uaRunX(t, uaGroups(synthGroup), nil,
		release{"v0.82.0", uaTree(uaListedDoc, map[string]string{rel: file})},
		release{"v0.83.0", uaTree(uaListedDoc, map[string]string{rel: file})})
	p, proof := pairOf(t, out, "0.82.0", "0.83.0")
	uaAdmitted(t, uaFinding(t, proof.From.Scan, rel), "v1-unattributed", "default: vendor", crds, served, []string{synthGroup})
	uaAdmitted(t, uaFinding(t, proof.To.Scan, rel), "v1-unattributed", "default: vendor", crds, served, []string{synthGroup})
	uaCarried(t, x, p, proof, pairAttestation(t, out, "0.82.0", "0.83.0"), len(out.Attestations), rel)
}

// The rule itself, on definitions written for it. A group is unrelated when
// its last two labels differ from every listed group's and neither group is a
// dotted suffix of the other. Both forms are admitted, in the open tree and
// under a default-excluded directory; so are a file of two definitions and
// two files of one name with the same serving. Every row fails on main, where
// the file is extra and blocks.
func TestUnattributedUnrelatedGroups(t *testing.T) {
	kite := crdIn(otherGroup, "Kite", "v1")
	const open, dflt = "kustomize/base/crds.yaml", "examples/x/crds.yaml"
	type row struct {
		name     string
		path     string
		file     string
		reason   string
		location string
		crds     []string
		served   []string
	}
	for _, tc := range []row{
		{"a group unrelated to the listed one, in the open tree", open, kite, "v1-unattributed", "",
			[]string{uaKite}, []string{otherGroup + "/v1/Kite"}},
		{"the same under a default-excluded directory", dflt, kite, "v1-unattributed", "default: examples",
			[]string{uaKite}, []string{otherGroup + "/v1/Kite"}},
		{"a group of two labels", open, crdIn("toybox.dev", "Kite", "v1"), "v1-unattributed", "",
			[]string{"kites.toybox.dev"}, []string{"toybox.dev/v1/Kite"}},
		{"three labels sharing only the last one with a listed group", open, crdIn("one.two.io", "Dart", "v1"), "v1-unattributed", "",
			[]string{"darts.one.two.io"}, []string{"one.two.io/v1/Dart"}},
		{"the v1beta1 form", open, legacyIn(otherGroup, "Kite", "v1beta1", "v1"), "v1beta1-unattributed", "",
			[]string{uaKite}, []string{otherGroup + "/v1/Kite", otherGroup + "/v1beta1/Kite"}},
		{"an unserved version is no served member", open, crdIn(otherGroup, "Kite", "v1alpha1:off", "v1"), "v1-unattributed", "",
			[]string{uaKite}, []string{otherGroup + "/v1/Kite"}},
		{"a file of two definitions of unrelated groups", open, kite + "---\n" + crdIn("one.two.io", "Dart", "v1"), "v1-unattributed", "",
			[]string{"darts.one.two.io", uaKite}, []string{otherGroup + "/v1/Kite", "one.two.io/v1/Dart"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{tc.path: tc.file}
			p, proof, out, x := uaPairX(t, uaListedDoc, uaGroups(synthGroup), files, files)
			uaAdmitted(t, uaFinding(t, proof.To.Scan, tc.path), tc.reason, tc.location, tc.crds, tc.served, []string{synthGroup})
			uaCarried(t, x, p, proof, pairAttestation(t, out, "1.0.0", "1.1.0"), len(out.Attestations), tc.path)
		})
	}
	t.Run("two files of one name with the same serving", func(t *testing.T) {
		const a, b = "examples/a/crds.yaml", "test/b/crds.yaml"
		files := map[string]string{a: kite, b: kite}
		p, proof, out, x := uaPairX(t, uaListedDoc, uaGroups(synthGroup), files, files)
		uaAdmitted(t, uaFinding(t, proof.To.Scan, a), "v1-unattributed", "default: examples",
			[]string{uaKite}, []string{otherGroup + "/v1/Kite"}, []string{synthGroup})
		uaAdmitted(t, uaFinding(t, proof.To.Scan, b), "v1-unattributed", "default: test",
			[]string{uaKite}, []string{otherGroup + "/v1/Kite"}, []string{synthGroup})
		uaCarried(t, x, p, proof, pairAttestation(t, out, "1.0.0", "1.1.0"), len(out.Attestations), a)
		uaCarried(t, x, p, proof, pairAttestation(t, out, "1.0.0", "1.1.0"), len(out.Attestations), b)
	})
}

// A definition of a group related to a listed one stays extra. The file was
// taken from a project whose listed groups include one that shares its last
// two labels with the file's group and is a dotted suffix of it.
func TestExtraStaysForRelatedGroup(t *testing.T) {
	const path = "cluster/meta/meta.pkg.crossplane.io_providers.yaml"
	files := map[string]string{path: uaFixture(t, "crossplane-v2.0.0", path)}
	listed := crdDoc("pkg.crossplane.io", "Composition", "compositions", "v1beta1 true false", "v1 true true")
	p, proof, out := uaPair(t, listed, uaGroups("pkg.crossplane.io"), files, files)
	f := uaStaysExtra(t, p, proof, out, path, "v1-extra")
	crds := []string{"providers.meta.pkg.crossplane.io"}
	served := []string{"meta.pkg.crossplane.io/v1/Provider", "meta.pkg.crossplane.io/v1alpha1/Provider"}
	if !slices.Equal(f.CRDs, crds) || !slices.Equal(f.Served, served) {
		t.Fatalf("the file is not read in full: %+v", f)
	}
}

// The terms of the group, each keeping the file extra: the last two labels
// equal a listed group's; the file's group is a dotted suffix of a listed
// one; a listed one is a dotted suffix of the file's; two groups against a
// third; the same against a group only the table lists for the target, in
// any letter case. A group the readers refuse (one label, upper case, a
// trailing dot, an empty label) makes the file unread.
func TestUnattributedDomainTerms(t *testing.T) {
	const path = "kustomize/base/crds.yaml"
	core := crdDoc("core.toybox.dev", "Hub", "hubs", "v1 true true")
	axio := crdDoc("a.x.io", "Hub", "hubs", "v1 true true")
	type row struct {
		name    string
		listed  string
		file    string
		table   []customresources.Group
		refused bool
	}
	rows := []row{
		{"the last two labels equal a listed group's", core, crdIn("tools.toybox.dev", "Kite", "v1"), uaGroups("core.toybox.dev"), false},
		{"the file's group is a dotted suffix of a listed one", core, crdIn("toybox.dev", "Kite", "v1"), uaGroups("core.toybox.dev"), false},
		{"a listed group is a dotted suffix of the file's", core, crdIn("deep.core.toybox.dev", "Kite", "v1"), uaGroups("core.toybox.dev"), false},
		{"a.x.io against b.x.io", axio, crdIn("b.x.io", "Kite", "v1"), uaGroups("a.x.io"), false},
		{"the last two labels equal those of a group only the table lists for the target", core, crdIn("more.table.org", "Kite", "v1"), uaGroups("core.toybox.dev", "side.table.org"), false},
		{"a dotted suffix of a group only the table lists for the target", core, crdIn("deep.table.org", "Kite", "v1"), uaGroups("core.toybox.dev", "table.org"), false},
		{"a group only the table lists for the target, in upper case", core, crdIn("more.table.org", "Kite", "v1"), uaGroups("core.toybox.dev", "MORE.TABLE.ORG"), false},
		{"one label", uaListedDoc, crdIn("toybox", "Kite", "v1"), uaGroups(synthGroup), true},
		{"upper case", uaListedDoc, crdIn("Toys.Toybox.Dev", "Kite", "v1"), uaGroups(synthGroup), true},
		{"a trailing dot", uaListedDoc, crdIn("toybox.dev.", "Kite", "v1"), uaGroups(synthGroup), true},
		{"an empty label", uaListedDoc, crdIn("toybox..dev", "Kite", "v1"), uaGroups(synthGroup), true},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{path: tc.file}
			p, proof, out := uaPair(t, tc.listed, tc.table, files, files)
			if !tc.refused {
				uaStaysExtra(t, p, proof, out, path, "v1-extra")
				return
			}
			// The readers refuse the definition: the file is not a copy and
			// not admitted, and it keeps the pair from being attested.
			f := uaFinding(t, proof.To.Scan, path)
			if f.Class == unattributedClass || f.Class == ClassCopy || !f.blocks() {
				t.Fatalf("%s: class %q, want a class the readers refuse with: %+v", path, f.Class, f)
			}
			uaRefused(t, p, proof, out)
		})
	}
}

// The group is a listed group's, under a name the inventory does not hold.
func TestExtraStaysWhenTableAssigns(t *testing.T) {
	const path = "kustomize/base/crds.yaml"
	files := map[string]string{path: crd("Gamma", "v1")}
	p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), files, files)
	f := uaStaysExtra(t, p, proof, out, path, "v1-extra")
	if !slices.Equal(f.CRDs, []string{"gammas." + synthGroup}) {
		t.Fatalf("defines %v", f.CRDs)
	}
}

// A table row added later that lists the group under ANOTHER project turns the
// definition foreign: it is left out before any class is asked, the file is
// a copy that holds nothing of the project's, it is not carried, no finding
// of it is recorded, and the pair is attested. From then on the comparison
// across releases does not see the file. A row for the target instead keeps
// the file extra, which blocks (TestExtraStaysWhenTableAssigns). This is the
// table test's own behaviour; the row pins it.
func TestForeignWhenTableAssignsAnotherProject(t *testing.T) {
	const path = "kustomize/base/crds.yaml"
	files := map[string]string{path: crdIn(otherGroup, "Kite", "v1")}
	tg := attestingTarget()
	tg.Paths = []PathSpec{{Path: uaListed}}
	ix := customresources.NewIndex([]customresources.Project{
		{Slug: tg.Project, Groups: uaGroups(synthGroup)},
		{Slug: "other", Groups: uaGroups(otherGroup)},
	})
	s := newSynth(release{"v1.0.0", uaTree(uaListedDoc, files)}, release{"v1.1.0", uaTree(uaListedDoc, files)})
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	x := New(tg).WithIndex(ix)
	out, err := extract.Run(context.Background(), x, ReleaseTags(x, s), s, extract.Options{Repo: repo, DerivedAt: derivedAt})
	must(t, err)
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	for _, tag := range []string{"v1.0.0", "v1.1.0"} {
		sc := uaScan(t, x, tag)
		if f := findingOf(sc, path); f != nil || len(sc.carried[path]) != 0 || !slices.Contains(sc.Copies, path) {
			t.Fatalf("%s: the file is a finding %+v, carried %v, copies %v", tag, f, sc.carried[path], sc.Copies)
		}
		if fc := sc.ForeignCopies; len(fc) != 1 || fc[0].Path != path || !slices.Equal(fc[0].Definitions, []string{uaKite}) {
			t.Fatalf("%s: foreign copies %+v", tag, fc)
		}
	}
	if !attestedOf(p, proof, pairAttestation(t, out, "1.0.0", "1.1.0"), len(out.Attestations)) {
		t.Fatalf("pair %s %q, attestation %+v (%d), completeness %+v", p.Status, p.Reason, p.Attestation, len(out.Attestations), proof.Completeness)
	}
}

// A row lists the group under ANOTHER project, for a kind other than the
// file's: the definition is not foreign (the owner of the group and kind is
// unknown), so the file is unattributed and carried, as without the row.
func TestUnattributedWhenAnotherProjectListsGroupForAnotherKind(t *testing.T) {
	const path = "kustomize/base/crds.yaml"
	files := map[string]string{path: crdIn(otherGroup, "Kite", "v1")}
	tg := attestingTarget()
	tg.Paths = []PathSpec{{Path: uaListed}}
	ix := customresources.NewIndex([]customresources.Project{
		{Slug: tg.Project, Groups: uaGroups(synthGroup)},
		{Slug: "other", Groups: []customresources.Group{{Name: otherGroup, Kinds: []string{"Dart"}}}},
	})
	s := newSynth(release{"v1.0.0", uaTree(uaListedDoc, files)}, release{"v1.1.0", uaTree(uaListedDoc, files)})
	x := New(tg).WithIndex(ix)
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	out, err := extract.Run(context.Background(), x, ReleaseTags(x, s), s, extract.Options{Repo: repo, DerivedAt: derivedAt})
	must(t, err)
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	for _, sc := range []*ScanRecord{proof.From.Scan, proof.To.Scan} {
		uaAdmitted(t, uaFinding(t, sc, path), "v1-unattributed", "", []string{uaKite}, []string{otherGroup + "/v1/Kite"}, []string{synthGroup})
	}
	uaCarried(t, x, p, proof, pairAttestation(t, out, "1.0.0", "1.1.0"), len(out.Attestations), path)
}

// Two projects list the group: it is ambiguous, it is left to no project,
// and the file stays extra.
func TestExtraStaysAmbiguous(t *testing.T) {
	const path = "kustomize/base/crds.yaml"
	files := map[string]string{path: crdIn("shared.table.org", "Relay", "v1")}
	tg := attestingTarget()
	tg.Paths = []PathSpec{{Path: uaListed}}
	ix := customresources.NewIndex([]customresources.Project{
		{Slug: tg.Project, Groups: uaGroups(synthGroup)},
		{Slug: "other", Groups: uaGroups("shared.table.org")},
		{Slug: "third", Groups: uaGroups("shared.table.org")},
	})
	s := newSynth(release{"v1.0.0", uaTree(uaListedDoc, files)}, release{"v1.1.0", uaTree(uaListedDoc, files)})
	out := ownershipRun(t, tg, s, ix)
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	f := uaStaysExtra(t, p, proof, out, path, "v1-extra")
	if len(f.Foreign) != 0 || !slices.Equal(f.CRDs, []string{"relays.shared.table.org"}) {
		t.Fatalf("an ambiguous group is left to a project: %+v", f)
	}
}

// A row of the table lists the group under the target for another kind only:
// by group, not by group and kind, the file stays extra.
func TestExtraStaysWhenTableListsGroupForAnotherKind(t *testing.T) {
	const path = "kustomize/base/crds.yaml"
	files := map[string]string{path: crdIn("side.table.org", "Beta", "v1")}
	table := []customresources.Group{{Name: synthGroup}, {Name: "side.table.org", Kinds: []string{"Alpha"}}}
	p, proof, out := uaPair(t, uaListedDoc, table, files, files)
	f := uaStaysExtra(t, p, proof, out, path, "v1-extra")
	if len(f.Foreign) != 0 {
		t.Fatalf("a kind no row names is left to a project: %+v", f)
	}
}

// Without a row for the target in the table (an empty table, or a project
// that lists no group) the rule does not run: the file stays extra.
func TestExtraStaysWithoutTable(t *testing.T) {
	const path = "kustomize/base/crds.yaml"
	file := crdIn(otherGroup, "Kite", "v1")
	tg := attestingTarget()
	tg.Paths = []PathSpec{{Path: uaListed}}
	for _, tc := range []struct {
		name string
		ix   customresources.Index
	}{
		{"an empty table", customresources.NewIndex(nil)},
		{"a project that lists no group", customresources.NewIndex([]customresources.Project{{Slug: tg.Project}})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{path: file}
			s := newSynth(release{"v1.0.0", uaTree(uaListedDoc, files)}, release{"v1.1.0", uaTree(uaListedDoc, files)})
			out := ownershipRun(t, tg, s, tc.ix)
			p, proof := pairOf(t, out, "1.0.0", "1.1.0")
			uaStaysExtra(t, p, proof, out, path, "v1-extra")
		})
	}
}

// No listed group can be read (the listed paths hold no definition, or are
// not complete): the rule does not run, and nothing of the tree is admitted.
func TestExtraStaysWithNoListedGroup(t *testing.T) {
	const path = "kustomize/base/crds.yaml"
	file := crdIn(otherGroup, "Kite", "v1")
	for _, tc := range []struct {
		name string
		tree map[string]string
	}{
		{"the listed paths define nothing", map[string]string{"deploy/crds/notes.txt": "nothing of the kind\n"}},
		{"the listed paths are not complete", map[string]string{"deploy/crds/crd-not-read.json": `{"a":1}`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree := map[string]string{path: file}
			for p, c := range tc.tree {
				tree[p] = c
			}
			out := runSynth(t, attestingTarget(), newSynth(release{"v1.0.0", tree}, release{"v1.1.0", tree}))
			p, proof := pairOf(t, out, "1.0.0", "1.1.0")
			// The listed paths are not complete: the pair is withheld, with
			// no completeness record, and no attestation is written.
			if p.Status != extract.PairWithheld || proof.From == nil || proof.From.Complete || len(out.Attestations) != 0 {
				t.Fatalf("pair %s %q: %+v, earlier inventory %+v (%d)", p.Status, p.Reason, proof.Completeness, proof.From, len(out.Attestations))
			}
			if proof.Completeness != nil && proof.Completeness.Attestable {
				t.Fatalf("attested over incomplete listed paths: %+v", proof.Completeness)
			}
			for _, inv := range []*Inventory{proof.From, proof.To} {
				if inv == nil || inv.Scan == nil {
					continue
				}
				for _, f := range inv.Scan.Findings {
					if f.Class == unattributedClass {
						t.Fatalf("%s is admitted without a listed group: %+v", f.Path, f)
					}
				}
			}
		})
	}
}

// The kind of the definition is the kind of a listed definition (a group
// moved to another domain): the file stays extra.
func TestExtraStaysForListedKindUnderAnotherGroup(t *testing.T) {
	const path = "kustomize/base/crds.yaml"
	files := map[string]string{path: crdIn(otherGroup, "Alpha", "v1")}
	p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), files, files)
	uaStaysExtra(t, p, proof, out, path, "v1-extra")
}

// Under a reviewed exclusion that does not hold at the release (void), one
// that declares copies, one that declares pre-patch copies, and one that
// declares its files define nothing, the file keeps the class extra.
func TestExtraStaysUnderVoidCopiesPrePatchDefinesNone(t *testing.T) {
	file := crdIn(otherGroup, "Kite", "v1")

	t.Run("void", func(t *testing.T) {
		const path = "reviewed/other.yaml"
		reviewed := Exclusion{Path: "reviewed/", Reason: "fixtures", Evidence: "read"}
		tree := map[string]string{path: file, "deploy/kustomization.yaml": "resources:\n- ../reviewed/other.yaml\n"}
		p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), tree, tree, reviewed)
		if len(voidFindings(proof)) != 1 {
			t.Fatalf("the entry is not void at the later release: %+v", proof.To.Scan.Findings)
		}
		f := uaStaysExtra(t, p, proof, out, path, "v1-extra")
		if f.Location != voidPrefix+reviewed.Path {
			t.Fatalf("location %q, want the void entry", f.Location)
		}
	})

	t.Run("copies", func(t *testing.T) {
		const path = "charts/x/templates/crd.yaml"
		copies := Exclusion{Path: "charts/x/templates/", Reason: "Helm templates of the listed definitions", Copies: true}
		files := map[string]string{path: file}
		p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), files, files, copies)
		f := uaStaysExtra(t, p, proof, out, path, "v1-extra")
		if f.Location != copies.Path || f.Detail != "a declared copy that defines a CustomResourceDefinition the listed paths do not hold" {
			t.Fatalf("a declared copy that is no copy: %+v", f)
		}
	})

	t.Run("pre-patch", func(t *testing.T) {
		const path = "config/resources/other.yaml"
		from, to := prePatchFiles("v1beta1", "v1"), prePatchFiles("v1beta1:off", "v1")
		from[path], to[path] = file, file
		s := newSynth(release{"v1.0.0", from}, release{"v1.1.0", to})
		ix := customresources.NewIndex([]customresources.Project{{Slug: "argo-cd", Groups: uaGroups(synthGroup)}})
		out := ownershipRun(t, synthTarget(prePatchExclusion()), s, ix)
		_, proof := pairOf(t, out, "1.0.0", "1.1.0")
		f := uaFinding(t, proof.To.Scan, path)
		if f.Class != ClassExtra || f.Reason != "v1-extra" || !f.blocks() || f.Location != prePatchDir {
			t.Fatalf("a file the rendering does not name keeps another class: %+v", f)
		}
	})

	t.Run("defines none", func(t *testing.T) {
		const path = "reviewed/other.yaml"
		files := map[string]string{path: file}
		p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), files, files, definesNone(path))
		f := uaFinding(t, proof.To.Scan, path)
		if f.Class != ClassExtra || !f.blocks() || f.Location != definesNonePrefix+path {
			t.Fatalf("a definition under an entry that declares none: %+v", f)
		}
		uaRefused(t, p, proof, out)
	})
}

// The class is given to a plain decoded file only: never to a definition
// held in a string, a template, a spec include or an embedded manifest, nor
// to a file that holds a definition beside the ones read from it. Such a
// file keeps the class it has today and keeps the pair from being attested.
func TestUnattributedNeverFromStringsOrTemplates(t *testing.T) {
	const hidden = " holds a CustomResourceDefinition in a string or a nested mapping beside the definitions read from it: its loss could not be seen"

	t.Run("held in a string", func(t *testing.T) {
		const path = "kustomize/base/install.yaml"
		files := map[string]string{path: configMapWith(crdIn(otherGroup, "Kite", "v1"))}
		p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), files, files)
		f := uaFinding(t, proof.To.Scan, path)
		if f.Class != ClassReference || f.Reason != ReasonEmbedded || !f.blocks() {
			t.Fatalf("a definition held in a string: %+v", f)
		}
		uaRefused(t, p, proof, out)
	})

	t.Run("with a directive", func(t *testing.T) {
		const path = "charts/x/templates/crd.yaml"
		files := map[string]string{path: metallbTemplate(crdIn(otherGroup, "Kite", "v1"))}
		p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), files, files)
		f := uaFinding(t, proof.To.Scan, path)
		if f.Class != ClassUnread || f.Reason != ReasonTemplateNotCopy || !strings.Contains(f.Detail, "the listed paths do not hold") {
			t.Fatalf("a templated definition: %+v", f)
		}
		uaRefused(t, p, proof, out)
	})

	t.Run("a spec include", func(t *testing.T) {
		const twin = "charts/twin"
		files := specFiles(specChart, kindDefault(specBody("v1beta1", "v1")))
		files[twin+"/templates/widgets.yaml"] = specTemplate("gadgets."+otherGroup, "hack/widgets_spec.yaml")
		files[twin+"/hack/widgets_spec.yaml"] = specIn(otherGroup, "Gadget", "gadgets", "v1")
		out := runSynth(t, specTarget(), newSynth(release{"v1.0.0", files}, release{"v1.1.0", files}))
		_, proof := pairOf(t, out, "1.0.0", "1.1.0")
		f := uaFinding(t, proof.To.Scan, twin+"/templates/widgets.yaml")
		// As today: the template's include is not followed, so the template
		// is read as unread; it blocks and is never unattributed.
		if f.Class != ClassUnread || f.Reason != ReasonTemplateUnread || !f.blocks() || proof.Completeness.Attestable {
			t.Fatalf("a definition read through a spec include: %+v", f)
		}
		if g := findingOf(proof.To.Scan, twin+"/hack/widgets_spec.yaml"); g == nil || g.Class == unattributedClass {
			t.Fatalf("the included spec file: %+v", g)
		}
	})

	t.Run("an embedded manifest", func(t *testing.T) {
		const path = "kustomize/base/bundle.yaml"
		files := map[string]string{path: "apiVersion: example.com/v1\nkind: Bundle\nmetadata:\n  name: x\nmanifest:\n" + indented(crdIn(otherGroup, "Kite", "v1"), "  ")}
		p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), files, files)
		f := uaFinding(t, proof.To.Scan, path)
		if f.Class != ClassReference || f.Reason != ReasonNoTopLevel || !f.blocks() {
			t.Fatalf("an embedded manifest: %+v", f)
		}
		uaRefused(t, p, proof, out)
	})

	t.Run("one definition read and one in a string", func(t *testing.T) {
		const path = "kustomize/base/crds.yaml"
		files := map[string]string{path: crdIn(otherGroup, "Kite", "v1") + "---\n" + configMapWith(crdIn(otherGroup, "Dart", "v1"))}
		p, proof, out, x := uaPairX(t, uaListedDoc, uaGroups(synthGroup), files, files)
		f := uaStaysExtra(t, p, proof, out, path, "v1-extra")
		// The scan sees the file as holding a definition beside the one read
		// (its record of the release lists it as such), so the pair is
		// refused for the loss that could not be seen.
		if len(f.CRDs) != 1 || !slices.Contains(uaScan(t, x, "v1.1.0").nested, path) {
			t.Fatalf("a definition beside the one read is not seen as hidden: %+v", f)
		}
		// The hidden loss is named once, at the first release read that
		// holds the file.
		uaReasons(t, proof, "v1.0.0: "+path+hidden)
	})

	t.Run("a v1beta1 definition read in part", func(t *testing.T) {
		const path = "kustomize/base/crds.yaml"
		files := map[string]string{path: legacyIn(otherGroup, "Kite", "v1beta1", "v1") + "---\n" + configMapWith(crdIn(otherGroup, "Dart", "v1"))}
		p, proof, out, x := uaPairX(t, uaListedDoc, uaGroups(synthGroup), files, files)
		f := uaStaysExtra(t, p, proof, out, path, "v1beta1-extra")
		if len(f.CRDs) != 1 || !slices.Contains(uaScan(t, x, "v1.1.0").nested, path) {
			t.Fatalf("a definition beside the one read is not seen as hidden: %+v", f)
		}
		uaReasons(t, proof, "v1.0.0: "+path+hidden)
	})
}

// A definition compressed into a Go source is never admitted: a program
// embeds it, an install surface by construction.
func TestUnattributedNeverFromGzipSource(t *testing.T) {
	const path = "pkg/crds/crds.go"
	files := map[string]string{path: goCRDs(gzipLiteral(t, crdIn(otherGroup, "Kite", "v1")))}
	p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), files, files)
	uaStaysExtra(t, p, proof, out, path, ReasonGzip+"-extra")
}

// The v1beta1 form is admitted only when the file states every version with
// its served flag and its storage version: a spec.versions list whose every
// entry carries both. The spec.version-only form, which the reader takes as
// served and stored, stays extra as today; a spec.version that names a
// version other than the first entry of spec.versions, and an entry without
// its served and storage lines, are unread today, with the reason of a
// v1beta1 definition the reader refuses, and stay so. None of the three
// becomes unattributed.
func TestUnattributedLegacyShapesStayExtra(t *testing.T) {
	const path = "kustomize/base/crds.yaml"
	body := func(versions string) string {
		return "apiVersion: apiextensions.k8s.io/v1beta1\nkind: CustomResourceDefinition\nmetadata:\n  name: " + uaKite + "\nspec:\n  group: " + otherGroup + "\n  names:\n    kind: Kite\n    plural: kites\n  scope: Namespaced\n" + versions
	}
	const (
		single = "  version: v1beta1\n"
		list   = "  versions:\n  - name: v1beta1\n    served: true\n    storage: true\n"
	)

	t.Run("spec.version alone", func(t *testing.T) {
		files := map[string]string{path: body(single)}
		p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), files, files)
		f := uaStaysExtra(t, p, proof, out, path, ReasonLegacy+"-extra")
		if !strings.Contains(f.Detail, "states spec.version alone") {
			t.Fatalf("the detail does not name the term: %+v", f)
		}
	})
	t.Run("spec.version and spec.versions, both stated", func(t *testing.T) {
		files := map[string]string{path: body(single + list)}
		p, proof, out, x := uaPairX(t, uaListedDoc, uaGroups(synthGroup), files, files)
		uaAdmitted(t, uaFinding(t, proof.To.Scan, path), ReasonLegacy+"-unattributed", "",
			[]string{uaKite}, []string{otherGroup + "/v1beta1/Kite"}, []string{synthGroup})
		uaCarried(t, x, p, proof, pairAttestation(t, out, "1.0.0", "1.1.0"), len(out.Attestations), path)
	})
	for name, versions := range map[string]string{
		"spec.version names a version outside spec.versions": "  version: v2\n" + list,
		"an entry without served and storage lines":          single + "  versions:\n  - name: v1beta1\n",
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{path: body(versions)}
			p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), files, files)
			// The reader refuses the definition: the file is unread with the
			// legacy reason (so not a copy, not admitted and not extra), and
			// it keeps the pair from being attested.
			f := uaFinding(t, proof.To.Scan, path)
			if f.Class != ClassUnread || f.Reason != ReasonLegacyUnread || !f.blocks() {
				t.Fatalf("an incomplete v1beta1 definition: class %q, reason %q: %+v", f.Class, f.Reason, f)
			}
			uaRefused(t, p, proof, out)
		})
	}
}

// A file is admitted only when every definition left in it passes the terms.
// Beside a copy of a listed definition, a definition of a listed group, one
// the table gives to another project, or one of a reserved namespace, the
// file stays extra; and two files of one release that define one name with
// different serving both stay extra.
func TestUnattributedMixedFileStaysExtra(t *testing.T) {
	kite := crdIn(otherGroup, "Kite", "v1")
	const path = "kustomize/base/crds.yaml"

	t.Run("beside a copy of a listed definition", func(t *testing.T) {
		files := map[string]string{path: kite + "---\n" + crd("Alpha", "v1")}
		p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), files, files)
		uaStaysExtra(t, p, proof, out, path, "v1-extra")
	})
	t.Run("beside a definition of a listed group", func(t *testing.T) {
		files := map[string]string{path: kite + "---\n" + crd("Gamma", "v1")}
		p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), files, files)
		uaStaysExtra(t, p, proof, out, path, "v1-extra")
	})
	t.Run("beside a definition the table gives to another project", func(t *testing.T) {
		files := map[string]string{path: kite + "---\n" + crdIn("alien.table.org", "Beast", "v1")}
		tg := attestingTarget()
		tg.Paths = []PathSpec{{Path: uaListed}}
		ix := customresources.NewIndex([]customresources.Project{
			{Slug: tg.Project, Groups: uaGroups(synthGroup)},
			{Slug: "other", Groups: uaGroups("alien.table.org")},
		})
		s := newSynth(release{"v1.0.0", uaTree(uaListedDoc, files)}, release{"v1.1.0", uaTree(uaListedDoc, files)})
		out := ownershipRun(t, tg, s, ix)
		p, proof := pairOf(t, out, "1.0.0", "1.1.0")
		f := uaStaysExtra(t, p, proof, out, path, "v1-extra")
		if !slices.Equal(f.Foreign, []string{"beasts.alien.table.org"}) || !slices.Equal(f.CRDs, []string{uaKite}) {
			t.Fatalf("foreign %v, defines %v", f.Foreign, f.CRDs)
		}
	})
	t.Run("beside a definition of a reserved namespace", func(t *testing.T) {
		const inDefault = "examples/x/crds.yaml"
		files := map[string]string{inDefault: kite + "---\n" + crdIn("gizmos.k8s.io", "Node", "v1")}
		p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), files, files)
		f := uaStaysExtra(t, p, proof, out, inDefault, "v1-extra")
		if !slices.Equal(f.Reserved, []string{"nodes.gizmos.k8s.io"}) || !slices.Equal(f.CRDs, []string{uaKite}) {
			t.Fatalf("reserved %v, defines %v", f.Reserved, f.CRDs)
		}
	})
	t.Run("two files of one name with different serving", func(t *testing.T) {
		const a, b = "examples/a/crds.yaml", "test/b/crds.yaml"
		files := map[string]string{a: crdIn(otherGroup, "Kite", "v1", "v2"), b: kite}
		p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), files, files)
		uaStaysExtra(t, p, proof, out, a, "v1-extra")
		uaStaysExtra(t, p, proof, out, b, "v1-extra")
	})
}

// The terms of the rule, asked directly (unattributedTerm): a complete
// inventory that defines no group refuses, as an incomplete one, a target
// without a project and a table without a group for the target do; a
// definition of an unrelated group Unknown to the table, with an unlisted
// kind and the name <plural>.<group> of its own spec, is admitted; one whose
// name is not that, or whose kind a listed definition has, is refused and
// the term names why.
func TestUnattributedTermRows(t *testing.T) {
	inv := &Inventory{Complete: true, CRDs: []CRD{{Name: "alphas." + synthGroup, Group: synthGroup, Kind: "Alpha"}}}
	at := attribution{project: "argo-cd", index: customresources.NewIndex([]customresources.Project{{Slug: "argo-cd", Groups: uaGroups(synthGroup)}})}
	open := place{kind: locTree}
	kite := CRD{Name: uaKite, Group: otherGroup, Kind: "Kite", Plural: "kites"}
	one := func(c CRD) Finding { return Finding{Class: ClassExtra, defined: []CRD{c}} }
	if term := unattributedTerm(one(kite), inv, at, open, true); term != "" {
		t.Fatalf("an unrelated definition is refused: %q", term)
	}
	for _, tc := range []struct {
		name string
		inv  *Inventory
		at   attribution
		want string
	}{
		{"a complete inventory that defines no group", &Inventory{Complete: true}, at, "the inventory of the release defines no group"},
		{"an incomplete inventory", &Inventory{}, at, "the inventory of the release is not complete"},
		{"a target without a project", inv, attribution{index: at.index}, "the target names no project"},
		{"a table without a group for the target", inv, attribution{project: "argo-cd", index: customresources.NewIndex(nil)}, "the reviewed table lists no group for the target"},
	} {
		if term := unattributedTerm(one(kite), tc.inv, tc.at, open, true); term != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, term, tc.want)
		}
	}
	renamed := kite
	renamed.Name = "kites.other." + otherGroup
	if term := unattributedTerm(one(renamed), inv, at, open, true); !strings.Contains(term, "is not named <plural>.<group>") {
		t.Errorf("a name that is not <plural>.<group>: %q", term)
	}
	listedKind := kite
	listedKind.Kind, listedKind.Plural, listedKind.Name = "Alpha", "alphas", "alphas."+otherGroup
	if term := unattributedTerm(one(listedKind), inv, at, open, true); !strings.Contains(term, "definition of kind Alpha") {
		t.Errorf("a listed kind under another group: %q", term)
	}
}

// Under a default-excluded directory of a tree the proof clears, the
// definition is recorded exactly as today: class excluded at the derived
// location, with the tree's verdict present, and the pair is attested.
func TestUnattributedInClearedTreeAsToday(t *testing.T) {
	const (
		root = "pkg/x/testdata"
		kept = root + "/keep.yaml"
	)
	from, to := both(map[string]string{kept: crdIn(otherGroup, "Kite", "v1")})
	p, proof, _ := treeRun{tg: treeTarget(true), derive: true}.run(t, from, to)
	if p.Status != extract.PairDerived || !attestable(proof) || !proof.From.Scan.Clean() || !proof.To.Scan.Clean() {
		t.Fatalf("pair %s %q: %+v", p.Status, p.Reason, proof.Completeness)
	}
	for _, sc := range []*ScanRecord{proof.From.Scan, proof.To.Scan} {
		f := uaFinding(t, sc, kept)
		// Today's record of a cleared tree: class excluded at the derived
		// location (which names the tree's class), the reason and the empty
		// detail of the extra definition it was, not blocking.
		if f.Class != ClassExcluded || f.Location != derivedPrefix+TreeClassTest+" "+root+"/" || f.Reason != "v1-extra" || f.Detail != "" || f.blocks() {
			t.Fatalf("a cleared tree records the definition otherwise than today: %+v", f)
		}
		if v := verdictOf(PairProof{To: &Inventory{Scan: sc}}, root); v == nil || v.Verdict != TreeCleared || v.Reason != TreeReasonProven {
			t.Fatalf("no verdict of the cleared tree: %+v", sc.TreeVerdicts)
		}
	}
}

// The gap is written: the completeness reasons of a pair whose proof holds
// findings of the class carry one line per release read, in the order the
// proof lists the releases, counting the definitions the class recorded there
// (a file of two definitions counts two; a definition two files carry counts
// once). The lines refuse nothing: the pair is attested over them. A pair
// that holds no such finding has no such line and no reason at all.
func TestUnattributedCompletenessCountPerRelease(t *testing.T) {
	const (
		a = "kustomize/base/crds.yaml"
		b = "helm/x/crds.yaml"
		c = "helm/y/crds.yaml"
	)
	kite := crdIn(otherGroup, "Kite", "v1")
	two := crdIn(otherGroup, "Dart", "v1") + "---\n" + crdIn("one.two.io", "Dart", "v1")
	out, x := uaRunX(t, uaGroups(synthGroup), nil,
		release{"v1.0.0", uaTree(uaListedDoc, map[string]string{a: kite})},
		release{"v1.0.1", uaTree(uaListedDoc, map[string]string{a: kite, b: two})},
		release{"v1.1.0", uaTree(uaListedDoc, map[string]string{a: kite, b: two, c: kite})},
	)
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	uaCarried(t, x, p, proof, pairAttestation(t, out, "1.0.0", "1.1.0"), len(out.Attestations), a)
	want := []string{
		"v1.0.0: 1 definition outside the listed paths is recorded, not attributed, and covered by no rule",
		"v1.0.1: 3 definitions outside the listed paths are recorded, not attributed, and covered by no rule",
		"v1.1.0: 3 definitions outside the listed paths are recorded, not attributed, and covered by no rule",
	}
	if !attestedOf(p, proof, pairAttestation(t, out, "1.0.0", "1.1.0"), len(out.Attestations)) || !slices.Equal(proof.Completeness.Reasons, want) {
		t.Fatalf("pair %s %q, reasons %v, want %v", p.Status, p.Reason, proof.Completeness.Reasons, want)
	}
	_, quiet, _ := uaPair(t, uaListedDoc, uaGroups(synthGroup), nil, nil)
	if quiet.Completeness == nil || !quiet.Completeness.Attestable || len(quiet.Completeness.Reasons) != 0 {
		t.Fatalf("a pair that holds no such finding: %+v", quiet.Completeness)
	}
}
