// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// The guards of the class unattributed (scan_unattributed_test.go names
// it). While such a file is extra and blocks, each guard holds trivially;
// the change that gives the class must keep every one of them green, and
// removing what a guard pins (the carry, the record of a loss, the oracle's
// account, the location term) must turn it red.

// A definition the rule admits is carried exactly as an extra one is, so the
// comparison across releases refuses the pair when no file of the later
// release carries it any more, or when a file that still does serves a
// version it held and no rule of the pair removes. The reasons are those of
// the comparison by definition.
func TestUnattributedLossRefuses(t *testing.T) {
	const path = "kustomize/base/crds.yaml"
	kite := crdIn(otherGroup, "Kite", "v1")

	t.Run("no later file carries the definition", func(t *testing.T) {
		p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), map[string]string{path: kite}, nil)
		uaRefused(t, p, proof, out)
		uaReasons(t, proof, "v1.1.0: "+path+", outside the listed paths, no longer carries "+uaKite+", which it carried at v1.0.0")
	})

	t.Run("a served version dropped in place", func(t *testing.T) {
		earlier := crdIn(otherGroup, "Kite", "v1beta1", "v1")
		p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), map[string]string{path: earlier}, map[string]string{path: kite})
		uaRefused(t, p, proof, out)
		uaReasons(t, proof, "v1.1.0: "+path+", outside the listed paths, no longer serves "+otherGroup+"/v1beta1/Kite of "+uaKite+", which no rule of the pair removes")
	})

	// The vendored definition file of the fixtures at the release that holds
	// it and at the one after, where the vendored directory holds no
	// definition file: the pair whose later line is that release is refused,
	// and the reason names the first path in sorted order that carried it.
	t.Run("the vendored definitions are gone at the later release", func(t *testing.T) {
		const rel = "vendor/github.com/openshift/api/config/v1/0000_00_cluster-version-operator_01_clusteroperator.crd.yaml"
		file := uaFixture(t, "kubernetes-nmstate-v0.83.0", rel)
		out := uaRun(t, uaGroups(synthGroup), nil,
			release{"v0.83.0", uaTree(uaListedDoc, map[string]string{rel: file})},
			release{"v0.84.0", uaTree(uaListedDoc, nil)})
		p, proof := pairOf(t, out, "0.83.0", "0.84.0")
		uaRefused(t, p, proof, out)
		uaReasons(t, proof, "v0.84.0: "+rel+", outside the listed paths, no longer carries clusteroperators.config.openshift.io, which it carried at v0.83.0")
	})
}

// A definition that files of the open tree carried at the earlier release and
// no file carries at the later one is a loss, and the reason names, beside the
// first path in sorted order, how many files of that release carried it;
// carried by one file, the reason reads as before.
func TestUnattributedLossNamesCarrierCount(t *testing.T) {
	const (
		a = "helm/a/crds.yaml"
		b = "helm/b/crds.yaml"
	)
	kite := crdIn(otherGroup, "Kite", "v1")
	for _, tc := range []struct {
		name string
		from map[string]string
		want string
	}{
		{"two files of the open tree", map[string]string{a: kite, b: kite},
			"v1.1.0: " + a + ", outside the listed paths, no longer carries " + uaKite + ", which 2 files carried at v1.0.0, the first of them being " + a},
		{"one file", map[string]string{a: kite},
			"v1.1.0: " + a + ", outside the listed paths, no longer carries " + uaKite + ", which it carried at v1.0.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), tc.from, nil)
			for _, path := range []string{a, b} {
				if f := findingOf(proof.From.Scan, path); f != nil && (f.Class != unattributedClass || f.Location != "") {
					t.Fatalf("%s at %s is not a file of the class in the open tree: %+v", path, proof.From.Tag, f)
				}
			}
			uaRefused(t, p, proof, out)
			uaReasons(t, proof, tc.want)
		})
	}
}

// A version a file of the class serves in the earlier line and no file of
// the later line serves is still named in the proof's unlisted removals
// (member, release and path) and in the completeness reasons.
func TestUnattributedDropIsUnlistedRemoval(t *testing.T) {
	const path = "kustomize/base/crds.yaml"
	earlier := crdIn(otherGroup, "Kite", "v1alpha1", "v1")
	p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), map[string]string{path: earlier}, map[string]string{path: crdIn(otherGroup, "Kite", "v1")})
	lost := otherGroup + "/v1alpha1/Kite"
	want := []UnlistedRemoval{{Member: lost, FromTag: "v1.0.0", Path: path}}
	if !slices.Equal(proof.UnlistedRemovals, want) {
		t.Fatalf("unlisted removals %+v, want %+v", proof.UnlistedRemovals, want)
	}
	uaReasons(t, proof, lost+" is served outside the listed paths ("+path+" at v1.0.0) and by no file of the later line")
	uaRefused(t, p, proof, out)
}

// uaNoRemovalAttested fails when a pair of the run that holds an unlisted
// removal is attestable, or when any attestation is written.
func uaNoRemovalAttested(t *testing.T, out *extract.Output) {
	t.Helper()
	for _, p := range out.Manifest.Pairs {
		proof := pairProof(t, p)
		if len(proof.UnlistedRemovals) == 0 {
			continue
		}
		if p.Status == extract.PairDerived && (proof.Completeness == nil || proof.Completeness.Attestable) {
			t.Fatalf("pair %s -> %s holds unlisted removals %+v and is attestable: %s %+v", p.From, p.To, proof.UnlistedRemovals, p.Status, proof.Completeness)
		}
	}
	if len(out.Attestations) != 0 {
		t.Fatalf("%d attestations written", len(out.Attestations))
	}
}

// A pair whose proof holds an unlisted removal is never attestable. Over
// the rows that produce one, and over a definition the listed paths adopt
// (then no file of the later line carries it, which refuses the pair too).
func TestUnlistedRemovalNeverAttests(t *testing.T) {
	const path = "kustomize/base/crds.yaml"
	kite := crdIn(otherGroup, "Kite", "v1")
	type row struct {
		name string
		from release
		to   release
	}
	for _, tc := range []row{
		{"a version dropped in place",
			release{"v1.0.0", uaTree(uaListedDoc, map[string]string{path: crdIn(otherGroup, "Kite", "v1alpha1", "v1")})},
			release{"v1.1.0", uaTree(uaListedDoc, map[string]string{path: kite})}},
		{"no later file carries the definition",
			release{"v1.0.0", uaTree(uaListedDoc, map[string]string{path: kite})},
			release{"v1.1.0", uaTree(uaListedDoc, nil)}},
		{"the listed paths adopt the definition",
			release{"v1.0.0", uaTree(uaListedDoc, map[string]string{path: kite})},
			release{"v1.1.0", uaTree(uaListedDoc+"---\n"+kite, nil)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := uaRun(t, uaGroups(synthGroup), nil, tc.from, tc.to)
			uaNoRemovalAttested(t, out)
		})
	}
}

// A definition the rule admitted at the earlier release that the listed
// paths adopt at the later one is no carrier: the pair is not attested, with
// the reason of a definition no later file carries.
func TestUnattributedAdoptedIntoListedPathsRefuses(t *testing.T) {
	const path = "kustomize/base/crds.yaml"
	kite := crdIn(otherGroup, "Kite", "v1")
	out := uaRun(t, uaGroups(synthGroup), nil,
		release{"v1.0.0", uaTree(uaListedDoc, map[string]string{path: kite})},
		release{"v1.1.0", uaTree(uaListedDoc+"---\n"+kite, nil)})
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	uaRefused(t, p, proof, out)
	uaReasons(t, proof, "v1.1.0: "+path+", outside the listed paths, no longer carries "+uaKite+", which it carried at v1.0.0")
}

// A file of the class is never a copy: at every release that holds it its
// path is carried with the definition, and it is in neither the copies of
// the scan nor the copied, and has no copy record.
func TestUnattributedNeverCopied(t *testing.T) {
	const path = "kustomize/base/crds.yaml"
	files := map[string]string{path: crdIn(otherGroup, "Kite", "v1")}
	p, proof, _, x := uaPairX(t, uaListedDoc, uaGroups(synthGroup), files, files)
	if p.Status != extract.PairDerived {
		t.Fatalf("pair %s %q", p.Status, p.Reason)
	}
	for _, inv := range []*Inventory{proof.From, proof.To} {
		sc := uaScan(t, x, inv.Tag)
		crds := sc.carried[path]
		if len(crds) != 1 || crds[0].Name != uaKite || crds[0].Group != otherGroup || crds[0].Kind != "Kite" {
			t.Fatalf("%s carries %v at %s, want the definition", path, crds, inv.Tag)
		}
		if _, copied := sc.copied[path]; copied || slices.Contains(sc.Copies, path) {
			t.Fatalf("%s is taken for a copy at %s: %v %v", path, inv.Tag, sc.Copies, sc.copied)
		}
		for _, c := range sc.CopyRecords {
			if c.Path == path {
				t.Fatalf("%s has a copy record at %s: %+v", path, inv.Tag, c)
			}
		}
	}
}

// Under a default-excluded directory of a tree the proof refuses (a
// kustomization lists the tree), the definition is carried and its loss
// refuses the pair, exactly as outside every tree.
func TestUnattributedInRefusedTreeIsCarried(t *testing.T) {
	const (
		root = "pkg/x/testdata"
		kept = root + "/keep.yaml"
		lost = root + "/gone.yaml"
	)
	kust := "resources:\n- ../" + kept + "\n"
	from, to := both(map[string]string{kept: crdIn(otherGroup, "Dart", "v1"), "deploy/kustomization.yaml": kust})
	from[lost] = crdIn(otherGroup, "Kite", "v1")
	p, proof, out, x := treeRun{tg: treeTarget(true), derive: true}.runExtractor(t, from, to)
	if crds := uaScan(t, x, proof.From.Tag).carried[lost]; len(crds) != 1 || crds[0].Name != uaKite {
		t.Fatalf("%s is not carried at %s: %v", lost, proof.From.Tag, uaScan(t, x, proof.From.Tag).carried)
	}
	uaRefused(t, p, proof, out)
	uaReasons(t, proof, "v1.1.0: "+lost+", outside the listed paths, no longer carries "+uaKite+", which it carried at v1.0.0")
}

// uaExpected is the oracle's expectation of a run as the run states it: the
// status, the number of removals, whether the rules are line-wide and
// whether the pair is attestable, of every pair.
func uaExpected(t *testing.T, out *extract.Output) []byte {
	t.Helper()
	var exp Expected
	for _, p := range out.Manifest.Pairs {
		proof := pairProof(t, p)
		e := ExpectedPair{From: p.From, To: p.To, Status: p.Status}
		n, wide, attestable := len(proof.Removals), proof.Lines != nil && proof.Lines.LineWide, proof.Completeness != nil && proof.Completeness.Attestable
		e.Removals, e.LineWide, e.Attestable = &n, &wide, &attestable
		exp.Pairs = append(exp.Pairs, e)
	}
	raw, err := json.Marshal(exp)
	must(t, err)
	return raw
}

// uaRecorded is the finding of path in the releases of a line of the proof.
func uaRecorded(t *testing.T, line *LineRecord, path string) *Finding {
	t.Helper()
	for i := range line.Tags {
		for j := range line.Tags[i].ScanFindings {
			if line.Tags[i].ScanFindings[j].Path == path {
				return &line.Tags[i].ScanFindings[j]
			}
		}
	}
	t.Fatalf("the record of the line holds no finding for %s", path)
	return nil
}

// uaOracle writes the run and runs the oracle over it; then it changes the
// proof of the pair 1.0.0 -> 1.1.0 by edit, makes that pair claim to be
// attestable with no reason, changes the candidates by candidates (when it
// is given), and runs the oracle again. It returns the oracle's lines before
// and after the change.
func uaOracle(t *testing.T, out *extract.Output, edit func(t *testing.T, p *PairProof), candidates func(raw []byte) []byte) (before, after []string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "out")
	must(t, out.Write(dir))
	exp := uaExpected(t, out)
	before, err := Oracle(dir, exp)
	must(t, err)
	m, err := extract.ReadManifest(dir)
	must(t, err)
	found := false
	for i := range m.Pairs {
		if m.Pairs[i].From != "1.0.0" || m.Pairs[i].To != "1.1.0" {
			continue
		}
		found = true
		proof := pairProof(t, m.Pairs[i])
		if edit != nil {
			edit(t, &proof)
		}
		if proof.Completeness == nil {
			t.Fatal("the proof of the pair holds no completeness record")
		}
		proof.Completeness.Attestable, proof.Completeness.Reasons = true, nil
		raw, err := json.Marshal(proof)
		must(t, err)
		m.Pairs[i].Proof = json.RawMessage(raw)
	}
	if !found {
		t.Fatal("the run holds no pair 1.0.0 -> 1.1.0")
	}
	raw, err := json.Marshal(m)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(dir, extract.FileManifest), raw, 0o644))
	if candidates != nil {
		p := filepath.Join(dir, extract.FileCandidates)
		raw, err := os.ReadFile(p)
		must(t, err)
		must(t, os.WriteFile(p, candidates(raw), 0o644))
	}
	after, err = Oracle(dir, exp)
	must(t, err)
	return before, after
}

// The oracle recomputes, from the findings the proof itself records, what
// the scan decided: an attestable pair holds no admitted finding of a listed
// or a related group; every member an admitted finding serves at a release
// is served by an admitted finding at every later release read; and no rule
// of the pair forbids a member of an admitted definition. A proof changed by
// hand to claim otherwise is reported. Until the class exists, a changed
// proof is reported for the attestation it claims alone; with the class, the
// run is attested and only the oracle's own account can report it.
func TestOracleUnattributedLoss(t *testing.T) {
	const path = "kustomize/base/crds.yaml"
	kite := crdIn(otherGroup, "Kite", "v1", "v2")
	files := map[string]string{path: kite}
	quiet := uaTree(uaListedDoc, files)
	// Each change is made by hand to the written proof of the pair.
	dropMember := func(t *testing.T, p *PairProof) {
		uaRecorded(t, &p.Lines.To, path).Served = []string{otherGroup + "/v1/Kite"}
	}
	vanish := func(t *testing.T, p *PairProof) {
		uaRecorded(t, &p.Lines.To, path)
		for i := range p.Lines.To.Tags {
			lt := &p.Lines.To.Tags[i]
			kept := lt.ScanFindings[:0]
			for _, sf := range lt.ScanFindings {
				if sf.Path != path {
					kept = append(kept, sf)
				}
			}
			lt.ScanFindings = kept
		}
	}
	listedGroup := func(t *testing.T, p *PairProof) {
		f := uaRecorded(t, &p.Lines.From, path)
		f.CRDs, f.Served = []string{"alphas." + synthGroup}, []string{synthGroup + "/v1/Alpha"}
	}
	relatedGroup := func(t *testing.T, p *PairProof) {
		f := uaRecorded(t, &p.Lines.From, path)
		f.CRDs, f.Served = []string{"deltas.else.example.io"}, []string{"else.example.io/v1/Delta"}
	}
	// The rule of the pair (a listed version removal) is made to forbid a
	// member of the admitted definition instead.
	ruledMember := func(raw []byte) []byte {
		return bytes.Replace(raw, []byte(synthGroup+"/v1beta1/Alpha"), []byte(otherGroup+"/v2/Kite"), 1)
	}
	type row struct {
		name       string
		releases   []release
		edit       func(t *testing.T, p *PairProof)
		candidates func(raw []byte) []byte
		// disputed is false for a run that is attested and that the oracle
		// must not dispute, whatever the hand makes of it.
		disputed bool
		// dispute is the one line the oracle must give among its lines of a
		// disputed run (any line when empty).
		dispute string
	}
	// patch is a later patch release of the earlier line (a line lists its
	// releases lowest patch first, the anchor being the first).
	patch := func(kite string) release {
		return release{"v1.0.1", uaTree(uaListedDoc, map[string]string{path: kite})}
	}
	single := crdIn(otherGroup, "Kite", "v1")
	ruled := release{"v1.0.0", uaTree(crd("Alpha", "v1beta1", "v1"), files)}
	later := release{"v1.1.0", uaTree(crd("Alpha", "v1"), files)}
	for _, tc := range []row{
		{"a served member no later finding serves", []release{{"v1.0.0", quiet}, {"v1.1.0", quiet}}, dropMember, nil, true, ""},
		{"a definition no later release carries", []release{{"v1.0.0", quiet}, {"v1.1.0", quiet}}, vanish, nil, true, ""},
		{"a definition of a listed group", []release{{"v1.0.0", quiet}, {"v1.1.0", quiet}}, listedGroup, nil, true, ""},
		{"a definition of a group related to a listed one", []release{{"v1.0.0", quiet}, {"v1.1.0", quiet}}, relatedGroup, nil, true, ""},
		{"a rule forbids a member of the definition", []release{ruled, later}, nil, ruledMember, true, ""},
		{"a member added at a patch of the earlier line", []release{{"v1.0.0", uaTree(uaListedDoc, map[string]string{path: single})}, patch(kite), {"v1.1.0", quiet}}, nil, nil, false, ""},
		// The releases run in time from the anchor of the earlier line: the
		// dispute names the release the member was served at and the patch
		// release that serves it no more, not the anchor of the later line
		// (the walk from the highest patch down would name that one).
		{"a member dropped at a patch of the earlier line", []release{{"v1.0.0", quiet}, patch(single), {"v1.1.0", uaTree(uaListedDoc, map[string]string{path: single})}}, nil, nil, true,
			"UNATTRIBUTED 1.0.0 -> 1.1.0: attestable over " + otherGroup + "/v2/Kite, served by an unattributed finding at v1.0.0 and by none at v1.0.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := uaRun(t, uaGroups(synthGroup), nil, tc.releases...)
			before, after := uaOracle(t, out, tc.edit, tc.candidates)
			if len(before) != 0 {
				t.Fatalf("the oracle disputes the run as written: %v", before)
			}
			if !tc.disputed {
				if len(after) != 0 {
					t.Fatalf("the oracle disputes an attested run over a member a later release added: %v", after)
				}
				return
			}
			if !strings.Contains(strings.Join(after, "\n"), "UNATTRIBUTED") {
				t.Fatalf("the oracle does not report the unattributed definition of a proof that claims an attestation it cannot rest on: %v", after)
			}
			if tc.dispute != "" && !slices.Contains(after, tc.dispute) {
				t.Fatalf("the oracle's dispute does not name the releases the member was served at and is served no more: want %q, got %v", tc.dispute, after)
			}
		})
	}
}

// Two files of one release that define one name give one line of the oracle,
// not one per file.
func TestOracleUnattributedLineOnceForTwoFiles(t *testing.T) {
	const a, b = "examples/a/crds.yaml", "test/b/crds.yaml"
	kite := crdIn(otherGroup, "Kite", "v1")
	out := uaRun(t, uaGroups(synthGroup), nil,
		release{"v1.0.0", uaTree(uaListedDoc, map[string]string{a: kite, b: kite})},
		release{"v1.1.0", uaTree(uaListedDoc, map[string]string{a: kite, b: kite})})
	related := func(t *testing.T, p *PairProof) {
		for _, path := range []string{a, b} {
			f := uaRecorded(t, &p.Lines.From, path)
			f.CRDs, f.Served = []string{"deltas.else.example.io"}, []string{"else.example.io/v1/Delta"}
		}
	}
	_, after := uaOracle(t, out, related, nil)
	seen := map[string]int{}
	for _, d := range after {
		if strings.Contains(d, "UNATTRIBUTED") && strings.Contains(d, "of group else.example.io at v1.0.0") {
			seen[d]++
		}
	}
	if len(seen) == 0 {
		t.Fatalf("the oracle reports no line for the group: %v", after)
	}
	for d, n := range seen {
		if n != 1 {
			t.Fatalf("the line %q is given %d times, want once", d, n)
		}
	}
}

// The record of an admitted finding holds the members a finding holds today
// and no other; and the source spells no reason of the class besides the two
// forms (v1 and v1beta1).
func TestUnattributedRecordMembers(t *testing.T) {
	var f Finding
	f.Path, f.SHA256, f.Class, f.Reason = "examples/x/crds.yaml", "sha256:x", unattributedClass, "v1-unattributed"
	f.Location, f.CRDs, f.Served, f.Detail = "default: examples", []string{uaKite}, []string{otherGroup + "/v1/Kite"}, "d"
	raw, err := json.Marshal(f)
	must(t, err)
	var keys map[string]json.RawMessage
	must(t, json.Unmarshal(raw, &keys))
	got := make([]string, 0, len(keys))
	for k := range keys {
		got = append(got, k)
	}
	slices.Sort(got)
	want := []string{"class", "crds", "detail", "location", "path", "reason", "served", "sha256"}
	if !slices.Equal(got, want) {
		t.Fatalf("members %v, want %v", got, want)
	}
	var record struct {
		Path     string   `json:"path"`
		SHA256   string   `json:"sha256"`
		Class    string   `json:"class"`
		Location string   `json:"location"`
		CRDs     []string `json:"crds"`
		Served   []string `json:"served"`
		Foreign  []string `json:"foreign"`
		Reserved []string `json:"reserved"`
		Detail   string   `json:"detail"`
		Reason   string   `json:"reason"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&record); err != nil {
		t.Fatalf("the record of the class holds a member a finding does not hold today: %v", err)
	}
	spelled := regexp.MustCompile(`"([a-z0-9]+-unattributed)"`)
	for name, src := range uaSourceFiles(t) {
		for _, m := range spelled.FindAllStringSubmatch(src, -1) {
			if m[1] != "v1-unattributed" && m[1] != "v1beta1-unattributed" {
				t.Fatalf("%s spells the reason %q of the class", name, m[1])
			}
		}
	}
}

// A carrier under a default-excluded directory or a reviewed exclusion never
// stands in for a carrier in the open tree: when the open-tree file that
// served two versions moves and the new one serves one, the pair is not
// attested although a stale file still holds the old document, and the
// reason names the open-tree path and the dropped member. While the
// open-tree files are extra, the refusal rests on them alone. With the
// class, the first row is refused twice: the moved file and the stale
// fixture define one name with other serving at the later release, so both
// are extra there (two files of one name), and the comparison by location
// names the drop besides.
func TestUnattributedOpenTreeDropNotMaskedByFixture(t *testing.T) {
	const (
		before = "helm/x/templates/crds/kite.yaml"
		after  = "helm/y/templates/crds/kite.yaml"
	)
	old := crdIn(otherGroup, "Kite", "v1", "v2")
	lost := otherGroup + "/v2/Kite"
	type row struct {
		name    string
		stale   string
		exclude []Exclusion
	}
	for _, tc := range []row{
		{"a fixture under a directory named tests", "tests/fixtures/kite.yaml", nil},
		{"a stale file under a reviewed exclusion", "reviewed/kite.yaml", []Exclusion{{Path: "reviewed/", Reason: "fixtures", Evidence: "read"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			from := map[string]string{before: old, tc.stale: old}
			to := map[string]string{after: crdIn(otherGroup, "Kite", "v1"), tc.stale: old}
			p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), from, to, tc.exclude...)
			uaRefused(t, p, proof, out)
			clean := proof.From.Scan.Clean() && proof.To.Scan.Clean()
			reasons := strings.Join(proof.Completeness.Reasons, "\n")
			named := strings.Contains(reasons, lost) && (strings.Contains(reasons, before) || strings.Contains(reasons, after))
			// The reasons always name the open-tree drop. Whether the scans
			// are clean besides depends on the classes of the later release:
			// under a reviewed exclusion the stale file is excluded, so there
			// the by-location term alone refuses the pair over clean scans.
			if !named || (tc.exclude != nil && !clean) {
				t.Fatalf("scans clean %v, the reasons name the open-tree drop %v: %v", clean, named, proof.Completeness.Reasons)
			}
		})
	}
}

// The neighbouring outcomes do not change: under a reviewed exclusion that
// holds, such a definition is excluded (recorded, carried, not blocking); a
// v1beta1 file whose name the inventory holds is a legacy copy, superseded
// when it differs from the listed definition; a v1 file that serves other
// versions is a conflict; and a same-serving copy is a copy.
func TestUnattributedLeavesNeighbouringOutcomesUnchanged(t *testing.T) {
	kite := crdIn(otherGroup, "Kite", "v1")

	t.Run("a reviewed exclusion still excludes", func(t *testing.T) {
		const path = "reviewed/other.yaml"
		files := map[string]string{path: kite}
		p, proof, out, x := uaPairX(t, uaListedDoc, uaGroups(synthGroup), files, files, Exclusion{Path: "reviewed/", Reason: "fixtures", Evidence: "read"})
		f := uaFinding(t, proof.To.Scan, path)
		if f.Class != ClassExcluded || f.Location != "reviewed/" || f.blocks() || len(uaScan(t, x, proof.To.Tag).carried[path]) == 0 {
			t.Fatalf("a definition under a reviewed exclusion: %+v", f)
		}
		if !attestedOf(p, proof, pairAttestation(t, out, "1.0.0", "1.1.0"), len(out.Attestations)) {
			t.Fatalf("pair %s %q: %+v", p.Status, p.Reason, proof.Completeness)
		}
	})

	t.Run("a v1beta1 copy stays a legacy copy", func(t *testing.T) {
		const path = "config/manifests/crd.yaml"
		files := map[string]string{path: legacyCRD("Alpha", "v1beta1", "v1")}
		p, proof, out := uaPair(t, crd("Alpha", "v1beta1", "v1"), uaGroups(synthGroup), files, files)
		f := uaFinding(t, proof.To.Scan, path)
		if f.Class != ClassLegacyCopy || f.Reason != "v1beta1-same-serving" {
			t.Fatalf("an agreeing v1beta1 copy: %+v", f)
		}
		if !attestedOf(p, proof, pairAttestation(t, out, "1.0.0", "1.1.0"), len(out.Attestations)) {
			t.Fatalf("pair %s %q: %+v", p.Status, p.Reason, proof.Completeness)
		}
	})

	t.Run("a v1beta1 copy that differs stays a superseded legacy copy", func(t *testing.T) {
		const path = "config/manifests/crd.yaml"
		files := map[string]string{path: legacyCRD("Alpha", "v1beta1", "v1", "v2")}
		p, proof, out := uaPair(t, crd("Alpha", "v1beta1", "v1"), uaGroups(synthGroup), files, files)
		f := uaFinding(t, proof.To.Scan, path)
		if f.Class != ClassLegacyCopy || f.Reason != ReasonLegacySuperseded {
			t.Fatalf("a differing v1beta1 copy: %+v", f)
		}
		if p.Status != extract.PairDerived {
			t.Fatalf("pair %s %q", p.Status, p.Reason)
		}
		uaRefused(t, p, proof, out)
	})

	t.Run("a v1 file with other versions stays a conflict", func(t *testing.T) {
		const path = "kustomize/base/crds.yaml"
		files := map[string]string{path: crd("Alpha", "v1", "v2")}
		p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), files, files)
		f := uaFinding(t, proof.To.Scan, path)
		if f.Class != ClassConflict || f.Reason != "v1-conflict" {
			t.Fatalf("a conflicting v1 file: %+v", f)
		}
		if p.Status != extract.PairWithheld && (proof.Completeness == nil || proof.Completeness.Attestable) || len(out.Attestations) != 0 {
			t.Fatalf("pair %s %q: %+v (%d)", p.Status, p.Reason, proof.Completeness, len(out.Attestations))
		}
	})

	t.Run("a same-serving copy stays a copy", func(t *testing.T) {
		const path = "kustomize/base/crds.yaml"
		files := map[string]string{path: crd("Alpha", "v1")}
		p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), files, files)
		if !slices.Contains(proof.To.Scan.Copies, path) || findingOf(proof.To.Scan, path) != nil {
			t.Fatalf("copies %v, findings %+v", proof.To.Scan.Copies, proof.To.Scan.Findings)
		}
		if !attestedOf(p, proof, pairAttestation(t, out, "1.0.0", "1.1.0"), len(out.Attestations)) {
			t.Fatalf("pair %s %q: %+v", p.Status, p.Reason, proof.Completeness)
		}
	})
}

// The class is a function of the tree, the target, the inventory and the
// table: the same documents in two orders give the same finding, and two
// runs of one repository give the same bytes.
func TestUnattributedOrderAndDeterminism(t *testing.T) {
	const ab, ba = "examples/ab/crds.yaml", "examples/ba/crds.yaml"
	kite := crdIn(otherGroup, "Kite", "v1")
	dart := crdIn("one.two.io", "Dart", "v1")

	t.Run("the same documents in two orders", func(t *testing.T) {
		files := map[string]string{ab: kite + "---\n" + dart, ba: dart + "---\n" + kite}
		_, proof, _ := uaPair(t, uaListedDoc, uaGroups(synthGroup), files, files)
		x, y := uaFinding(t, proof.To.Scan, ab), uaFinding(t, proof.To.Scan, ba)
		if x.Class != y.Class || x.Reason != y.Reason || x.Location != y.Location || x.Detail != y.Detail ||
			!slices.Equal(x.CRDs, y.CRDs) || !slices.Equal(x.Served, y.Served) || !slices.Equal(x.Foreign, y.Foreign) || !slices.Equal(x.Reserved, y.Reserved) {
			t.Fatalf("the order of the documents changes the finding: %+v and %+v", x, y)
		}
	})

	t.Run("two runs of one repository", func(t *testing.T) {
		files := map[string]string{ab: kite, ba: dart}
		_, _, first := uaPair(t, uaListedDoc, uaGroups(synthGroup), files, files)
		_, _, second := uaPair(t, uaListedDoc, uaGroups(synthGroup), files, files)
		a, err := first.Files()
		must(t, err)
		b, err := second.Files()
		must(t, err)
		if len(a) == 0 || len(a) != len(b) {
			t.Fatalf("%d and %d files", len(a), len(b))
		}
		for name, raw := range a {
			if !bytes.Equal(raw, b[name]) {
				t.Fatalf("%s differs between two runs of one repository", name)
			}
		}
	})
}

// uaSourceFiles are the non-test Go files of the package, by name.
func uaSourceFiles(t *testing.T) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(".")
	must(t, err)
	out := map[string]string{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(name)
		must(t, err)
		out[name] = string(raw)
	}
	if len(out) == 0 {
		t.Fatal("no source files read")
	}
	return out
}

// The rule is code over the tree, the inventory and the table: the Go
// source of the package (every non-test file) names no project, repository,
// group or path of the targets whose trees motivated it. The tests and the
// fixtures may, and so may the licence attribution of the fixture sources
// (THIRD-PARTY.md and the LICENSES files), which names them by obligation.
func TestUnattributedSourceNamesNoTargetLiteral(t *testing.T) {
	plain := []string{
		"kanister", "kanisterio", "fdb-operator", "foundationdbcluster", "apps.foundationdb.org",
		"grafana-operator", "route.openshift.io", "route_crd",
		"crownlabs", "netgroup-polito", "cdi.kubevirt.io", "datavolume.yaml",
		"kubernetes-nmstate", "nmstate/", "config.openshift.io", "console.openshift.io", "operator.openshift.io", "security.openshift.io", "openshift/api",
		"kbind", "kbind-dev", "mangodb", "crd-foo",
	}
	bare := regexp.MustCompile(`(^|[^a-z0-9.-])bar\.io($|[^a-z0-9-])`)
	for name, src := range uaSourceFiles(t) {
		for _, lit := range plain {
			if strings.Contains(src, lit) {
				t.Errorf("%s names %q", name, lit)
			}
		}
		if bare.MatchString(src) {
			t.Errorf("%s names the group bar.io", name)
		}
	}
}

// Every fixture file is the bytes its provenance names: the digest listed
// for each path in PROVENANCE.txt is the digest of the file.
func TestUnattributedFixtureDigests(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "unattributed", "PROVENANCE.txt"))
	must(t, err)
	line := regexp.MustCompile(`(?m)^[ \t]*(\S+) sha256 ([0-9a-f]{64})$`)
	matches := line.FindAllStringSubmatch(string(raw), -1)
	if len(matches) != 8 {
		t.Fatalf("%d digests listed, want 8", len(matches))
	}
	for _, m := range matches {
		data, err := os.ReadFile(filepath.Join("testdata", "unattributed", filepath.FromSlash(m[1])))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		if got := hex.EncodeToString(sum[:]); got != m[2] {
			t.Errorf("%s: sha256 %s, provenance %s", m[1], got, m[2])
		}
	}
}
