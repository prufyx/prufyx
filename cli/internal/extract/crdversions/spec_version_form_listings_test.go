// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract"
)

// Conditions 1 and 2 of the trust review. The form is read in the three
// listings that read a listed file through readDefinitions: the release's
// own listed paths, the install channels and a remote repository source. It
// is read by none of the readers of the scan. And a form whose group and
// kind belong to another project keeps refusing its file, with the record
// and the line it had before. Each positive fails until the listing's reader
// reads the form; each negative holds before and after.

// formSource reports why c is not the definition of the form read as one
// served and stored version whose every cited line is the line of its
// spec.version key ("" when it is).
func formSource(c CRD, name, path string, line int) string {
	switch {
	case c.Name != name || c.Path != path || c.Document != 1:
		return fmt.Sprintf("read as %s of %s document %d", c.Name, c.Path, c.Document)
	case c.SourceAPIVersion != crdAPIVersionV1beta1 || c.StorageVersion != "v1":
		return fmt.Sprintf("source %q, storage %q", c.SourceAPIVersion, c.StorageVersion)
	case c.StartLine != 1 || c.VersionsLine != line || len(c.Versions) != 1:
		return fmt.Sprintf("start line %d, versions line %d, %d versions (want 1, %d and 1)", c.StartLine, c.VersionsLine, len(c.Versions), line)
	}
	v := c.Versions[0]
	if v.Name != "v1" || !v.Served || !v.Storage || v.StartLine != line || v.EndLine != line || v.ServedLine != line || v.StorageLine != line {
		return fmt.Sprintf("version %s served %v storage %v, lines %d-%d, served %d, storage %d (want %d everywhere)", v.Name, v.Served, v.Storage, v.StartLine, v.EndLine, v.ServedLine, v.StorageLine, line)
	}
	if err := checkCitedLines(c); err != nil {
		return err.Error()
	}
	return ""
}

// Condition 1, L1: the release's own listed paths read the form as a source,
// a listed directory and a listed single file alike, and a pair holds it at
// both anchors.
func TestSpecVersionFormListedPaths(t *testing.T) {
	const a, b = "deploy/crds/a.yaml", "deploy/crds/b.yaml"
	form := legacyVersionOnly("Alpha", "v1")
	line := lineNumberOf(t, form, "  version: v1", 0)
	tg := synthTarget()
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	files := map[string]string{a: form, b: betaCRD("Beta", "v1beta1", "v1")}
	s := newSynth(release{"v1.0.0", files})
	inv, err := New(tg).WithIndex(syntheticOwnership(tg, synthGroup)).inventory(s, repo, "v1.0.0", commitOf("v1.0.0"), "1.0.0")
	must(t, err)
	if len(inv.CRDs) != 2 || len(inv.Legacy) != 0 || len(inv.Foreign) != 0 {
		t.Fatalf("%d definitions read, %d left out, %d foreign", len(inv.CRDs), len(inv.Legacy), len(inv.Foreign))
	}
	if why := formSource(inv.CRDs[0], "alphas."+synthGroup, a, line); why != "" {
		t.Fatalf("the form of a listed directory: %s", why)
	}
	if d := inv.CRDs[1]; d.Name != "betas."+synthGroup || d.SourceAPIVersion != crdAPIVersionV1beta1 || len(d.Versions) != 2 {
		t.Fatalf("the complete definition beside it: %+v", d)
	}
	if rec := legacyFileRecord(inv, a); rec.CRDs != 1 || rec.Legacy != 0 || rec.Documents != 1 || rec.OtherDocuments != 0 {
		t.Fatalf("the record of the form's file counts %+v", rec)
	}
	// A listed single file.
	single := synthTarget()
	single.Paths = []PathSpec{{Path: a}}
	inv, err = New(single).WithIndex(syntheticOwnership(single, synthGroup)).inventory(s, repo, "v1.0.0", commitOf("v1.0.0"), "1.0.0")
	must(t, err)
	if len(inv.CRDs) != 1 || len(inv.Paths) != 1 || inv.Paths[0].Kind != "file" {
		t.Fatalf("a listed single file: %d definitions read, paths %+v", len(inv.CRDs), inv.Paths)
	}
	if why := formSource(inv.CRDs[0], "alphas."+synthGroup, a, line); why != "" {
		t.Fatalf("the form of a listed single file: %s", why)
	}
	// Through a pair: both anchors hold it as a source, and no rule follows.
	out := runSynth(t, synthTarget(), newSynth(release{"v1.0.0", files}, release{"v1.1.0", files}))
	p, proof := derivedPair(t, out, "1.0.0", "1.1.0")
	if len(p.Rules) != 0 || len(proof.Removals) != 0 {
		t.Fatalf("%d rules, %d removals", len(p.Rules), len(proof.Removals))
	}
	for _, side := range []*Inventory{proof.From, proof.To} {
		if len(side.CRDs) != 2 {
			t.Fatalf("%s: %d definitions", side.Tag, len(side.CRDs))
		}
		if why := formSource(side.CRDs[0], "alphas."+synthGroup, a, line); why != "" {
			t.Fatalf("%s: the form as written to the proof: %s", side.Tag, why)
		}
	}
}

// Condition 1, L1: a listed file that mixes the form with a document, or a
// key, that is refused keeps its refusal, with the line it had before.
func TestSpecVersionFormListedPathsStillRefusesMixed(t *testing.T) {
	const a = "deploy/crds/a.yaml"
	form := legacyVersionOnly("Alpha", "v1")
	other := strings.Replace(crd("Beta", "v1"), crdAPIVersion, "apiextensions.k8s.io/v1beta2", 1)
	for _, tc := range []struct{ name, file, want string }{
		{"a form beside a document of another apiVersion in one listed file", form + "---\n" + other,
			`at v1.0.0: deploy/crds/a.yaml document 2 is a CustomResourceDefinition of apiVersion "apiextensions.k8s.io/v1beta2"; only apiextensions.k8s.io/v1 is read`},
		{"a document that states the form and another list", form + "  versions:\n  - name: v2\n    served: true\n    storage: true\n",
			"at v1.0.0: " + legacyNarrowLine(a, 1, "spec.version is not the name of the first spec.versions entry")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := pairOf(t, runSynth(t, synthTarget(), newSynth(release{"v1.0.0", map[string]string{a: tc.file}}, release{"v1.1.0", map[string]string{a: tc.file}})), "1.0.0", "1.1.0")
			if p.Status != extract.PairWithheld || p.Reason != tc.want || len(p.Rules) != 0 {
				t.Fatalf("pair %s %q, want %q", p.Status, p.Reason, tc.want)
			}
		})
	}
}

// formChannelWorld is two releases of the channel target whose declared
// listing holds v1 definitions and whose experimental channel holds exp
// beside a v1 definition of Alpha.
func formChannelWorld(exp map[string]string) []release {
	std := map[string]string{"a.yaml": crd("Alpha", "v1"), "b.yaml": crd("Beta", "v1")}
	channel := map[string]string{"a.yaml": crd("Alpha", "v1")}
	for p, body := range exp {
		channel[p] = body
	}
	rs := []release{channelWorld(std, channel), channelWorld(std, channel)}
	rs[0].tag, rs[1].tag = "v1.0.0", "v1.1.0"
	return rs
}

// Condition 1, L2: an install channel reads the form as a source, and its
// file counts one definition.
func TestSpecVersionFormInstallChannel(t *testing.T) {
	const expFile = "deploy/experimental/b.yaml"
	form := legacyVersionOnly("Beta", "v1")
	line := lineNumberOf(t, form, "  version: v1", 0)
	p, proof := derivedPair(t, runSynth(t, channelTarget(), newSynth(formChannelWorld(map[string]string{"b.yaml": form})...)), "1.0.0", "1.1.0")
	if len(p.Rules) != 0 || len(proof.Removals) != 0 {
		t.Fatalf("%d rules, %d removals", len(p.Rules), len(proof.Removals))
	}
	for _, inv := range []*Inventory{proof.From, proof.To} {
		if len(inv.Channels) != 1 || len(inv.Legacy) != 0 {
			t.Fatalf("%s: %d channels, %d notes", inv.Tag, len(inv.Channels), len(inv.Legacy))
		}
		ch := inv.Channels[0]
		if len(ch.CRDs) != 2 || len(ch.Legacy) != 0 || ch.CRDs[0].Name != "alphas."+synthGroup || ch.CRDs[0].SourceAPIVersion != "" {
			t.Fatalf("%s: the channel holds %d definitions and %d left out", inv.Tag, len(ch.CRDs), len(ch.Legacy))
		}
		if why := formSource(ch.CRDs[1], "betas."+synthGroup, expFile, line); why != "" {
			t.Fatalf("%s: the form of the channel: %s", inv.Tag, why)
		}
		counted := false
		for _, f := range ch.Files {
			if f.Path == expFile {
				counted = f.CRDs == 1 && f.Legacy == 0 && f.Documents == 1 && f.OtherDocuments == 0
			}
		}
		if !counted {
			t.Fatalf("%s: the channel's file records %+v", inv.Tag, ch.Files)
		}
	}
}

// Condition 1, L2: a channel file that only looks like the form refuses the
// channel with the narrow reader's line, as before.
func TestSpecVersionFormChannelRefusesNoVersionKey(t *testing.T) {
	const expFile = "deploy/experimental/b.yaml"
	for _, tc := range []struct{ name, file string }{
		{"neither spec.version nor spec.versions", legacyCRD("Beta")},
		{"spec.version beside an empty spec.versions list", legacyVersionOnly("Beta", "v1") + "  versions: []\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := pairOf(t, runSynth(t, channelTarget(), newSynth(formChannelWorld(map[string]string{"b.yaml": tc.file})...)), "1.0.0", "1.1.0")
			if want := "at v1.0.0: channel experimental: " + narrowHead(expFile, 1); p.Status != extract.PairWithheld || !strings.HasPrefix(p.Reason, want) || len(p.Rules) != 0 {
				t.Fatalf("pair %s %q, want a withheld pair that begins with %q", p.Status, p.Reason, want)
			}
		})
	}
}

// formRemoteWorld is the remote world with the form as the remote
// definition, at every pinned commit.
func formRemoteWorld(file string) synthRepo {
	return remoteWorld(func(s synthRepo) {
		for _, pin := range []string{pinA, pinB, pinC} {
			s.files[pin+":"+remoteDirectory+"/a.yaml"] = []byte(file)
		}
	})
}

// Condition 1, L3: a remote repository source reads the form as a source,
// with the repository and the pinned commit on every record.
func TestSpecVersionFormRemoteListing(t *testing.T) {
	const remoteFile = remoteDirectory + "/a.yaml"
	form := legacyVersionOnly("Alpha", "v1")
	line := lineNumberOf(t, form, "  version: v1", 0)
	own := crd("Alpha", "v1beta1", "v1")
	out := runSynth(t, remoteTargetOf(remoteSwitch()), formRemoteWorld(form))
	// The earlier line is the release's own complete definition and the later
	// one the remote form: v1beta1 is removed, cited in the own file.
	p, proof := derivedPair(t, out, "1.0.0", "1.1.0")
	if len(p.Rules) != 1 || len(proof.Removals) != 1 || len(proof.To.CRDs) != 1 {
		t.Fatalf("%d rules, %d removals, %d definitions at the later release", len(p.Rules), len(proof.Removals), len(proof.To.CRDs))
	}
	if rm := proof.Removals[0]; rm.Member != synthGroup+"/v1beta1/Alpha" || rm.FromPath != "deploy/crds/a.yaml" || rm.FromStartLine != lineNumberOf(t, own, "- name: v1beta1", 0) || rm.ToPath != remoteFile {
		t.Fatalf("removal %+v", rm)
	}
	if proof.To.Remote == nil || proof.To.Remote.Commit != pinA || proof.From.Remote != nil {
		t.Fatalf("remote records: from %+v, to %+v", proof.From.Remote, proof.To.Remote)
	}
	c := proof.To.CRDs[0]
	if why := formSource(c, "alphas."+synthGroup, remoteFile, line); why != "" {
		t.Fatalf("the remote form: %s", why)
	}
	if c.Repo != remoteRepo || c.Commit != pinA {
		t.Fatalf("the remote form names %s at %s", c.Repo, c.Commit)
	}
	if rec := legacyFileRecord(proof.To, remoteFile); rec.CRDs != 1 || rec.Legacy != 0 || rec.Documents != 1 || rec.Repo != remoteRepo || rec.Commit != pinA {
		t.Fatalf("the record of the remote file %+v", rec)
	}
	// Both ends remote: a quiet pair over the form.
	_, quiet := pairOf(t, out, "1.1.0", "1.2.0")
	if quiet.To.Remote == nil || quiet.To.Remote.Commit != pinC || len(quiet.Removals) != 0 || len(quiet.To.CRDs) != 1 || quiet.To.CRDs[0].SourceAPIVersion != crdAPIVersionV1beta1 {
		t.Fatalf("the remote pair: %d removals, %+v", len(quiet.Removals), quiet.To.CRDs)
	}
}

// Condition 1, L3: a remote form that states no valid version, or whose
// identity is not valid, refuses the release that installs it.
func TestSpecVersionFormRemoteRefusesInvalidName(t *testing.T) {
	const remoteFile = remoteDirectory + "/a.yaml"
	for _, tc := range []struct{ name, file, want string }{
		{"a spec.version that is not a version name", legacyVersionOnly("Alpha", "V1"), narrowHead(remoteFile, 1)},
		{"a metadata.name that is not <plural>.<group>", strings.Replace(legacyVersionOnly("Alpha", "v1"), "name: alphas.", "name: others.", 1),
			remoteFile + ` document 1 is a CustomResourceDefinition of apiVersion "apiextensions.k8s.io/v1beta1"; only apiextensions.k8s.io/v1 is read`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := runSynth(t, remoteTargetOf(remoteSwitch()), formRemoteWorld(tc.file))
			for _, pair := range [][2]string{{"1.0.0", "1.1.0"}, {"1.1.0", "1.2.0"}} {
				p, _ := pairOf(t, out, pair[0], pair[1])
				if p.Status != extract.PairWithheld || !strings.Contains(p.Reason, tc.want) || len(p.Rules) != 0 {
					t.Fatalf("pair %s -> %s: %s %q, want a withheld pair that mentions %q", pair[0], pair[1], p.Status, p.Reason, tc.want)
				}
			}
		})
	}
}

// Condition 1, N12: the readers of the scan do not read the form. The two
// readers refuse it with the line of the v1-only reader, without the narrow
// reader's detail, and so does every caller: the summary a file is
// classified by, the reader of a Helm template, the reader of a mode
// source, the reader of an included spec fragment and the reader of the
// resources of a rendered directory. A copy of the form outside the listed
// paths is carried by the copy reader, as before, never read by the scan.
func TestSpecVersionFormScanReadersRefuse(t *testing.T) {
	v1Only := func(path string) string {
		return fmt.Sprintf("%s document %d is a CustomResourceDefinition of apiVersion %q; only %s is read", path, 1, crdAPIVersionV1beta1, crdAPIVersion)
	}
	form := legacyVersionOnly("Alpha", "v1")
	data := []byte(form)
	if _, _, err := parseFile("x.yaml", data); err == nil || err.Error() != v1Only("x.yaml") {
		t.Fatalf("parseFile: %v", err)
	}
	if _, _, _, err := parseValues("x.yaml", data); err == nil || err.Error() != v1Only("x.yaml") {
		t.Fatalf("parseValues: %v", err)
	}
	if info := summarize(kindData, data); info.crds != nil || info.unread != v1Only(fileWord) {
		t.Fatalf("the summary of the file: definitions %+v, unread %q", info.crds, info.unread)
	}
	if crds, err := antreaDefinitions("x.yaml", map[string][]byte{"x.yaml": data}); crds != nil || err == nil || err.Error() != v1Only("x.yaml") {
		t.Fatalf("the reader of a mode source: %+v %v", crds, err)
	}
	// A Helm template around the definition: the template reader removes the
	// expressions and reads what is left with the v1-only reader.
	labelled := func(doc string) string {
		return strings.Replace(doc, "metadata:\n", "metadata:\n  labels:\n    a: {{ .Release.Name }}\n", 1)
	}
	if tr := readTemplate([]byte(labelled(form))); tr.crds != nil || !strings.Contains(tr.unread, v1Only(fileWord)) {
		t.Fatalf("the template of the form: %+v", tr)
	}
	if tr := readTemplate([]byte(labelled(crd("Alpha", "v1")))); tr.unread != "" || len(tr.crds) != 1 {
		t.Fatalf("the template of a v1 definition: %+v", tr)
	}
	// An included spec fragment: the bare spec of a complete definition is
	// joined into one, the bare spec of the form into none.
	bareSpec := func(doc string) string {
		_, rest, _ := strings.Cut(doc, "\nspec:\n")
		var b strings.Builder
		for _, l := range strings.Split(strings.TrimRight(rest, "\n"), "\n") {
			b.WriteString(strings.TrimPrefix(l, "  "))
			b.WriteByte('\n')
		}
		return b.String()
	}
	shape := &specIncludeShape{CRD: specCRDName, Path: "hack/widgets_spec.yaml", Indent: 2}
	if crds := joinSpecInclude(shape, specFragPath, []byte(bareSpec(crd("Widget", "v1")))); len(crds) != 1 || crds[0].Name != specCRDName {
		t.Fatalf("the spec of a complete definition is not joined: %+v", crds)
	}
	if crds := joinSpecInclude(shape, specFragPath, []byte(bareSpec(legacyVersionOnly("Widget", "v1")))); crds != nil {
		t.Fatalf("the spec of the form is joined into a definition: %+v", crds)
	}
	// The resources of a rendered directory under a reviewed exclusion: a
	// resource in the form is not read as a v1 definition, and the entry is
	// refused as a whole.
	p, proof := prePatchPair(t, func(f map[string]string) { f["config/resources/betas.yaml"] = legacyVersionOnly("Beta", "v1") })
	if k := findingOf(proof.To.Scan, prePatchKust); p.Status != extract.PairWithheld || k == nil || k.Class != ClassReference || !strings.Contains(k.Detail, "resource config/resources/betas.yaml is not strictly read as apiextensions.k8s.io/v1 definitions only") {
		t.Fatalf("a rendered resource in the form: pair %s %q, kustomization %+v", p.Status, p.Reason, k)
	}
	// End to end: a form copy outside the listed paths is carried by the copy
	// reader with its v1beta1 mark and is an agreeing legacy copy; the scan's
	// own reader holds no definition of it.
	const a, copyPath = "deploy/crds/a.yaml", "config/manifests/crd.yaml"
	tg := attestingTarget()
	repo, err := extract.ParseRepo(tg.Repo)
	must(t, err)
	s := newSynth(release{"v1.0.0", map[string]string{a: crd("Alpha", "v1"), copyPath: form}}, release{"v1.1.0", map[string]string{a: crd("Alpha", "v1"), copyPath: form}})
	x := New(tg).WithIndex(syntheticOwnership(tg, synthGroup))
	inv, err := x.inventory(s, repo, "v1.0.0", commitOf("v1.0.0"), "1.0.0")
	must(t, err)
	sc, err := x.scan(context.Background(), s, repo, commitOf("v1.0.0"), inv)
	must(t, err)
	if carried := sc.carried[copyPath]; len(carried) != 1 || carried[0].Name != "alphas."+synthGroup || carried[0].SourceAPIVersion != crdAPIVersionV1beta1 {
		t.Fatalf("carried %+v", carried)
	}
	if f := findingOf(sc, copyPath); f == nil || f.Class != ClassLegacyCopy || len(f.CRDs) != 0 || !sc.Clean() {
		t.Fatalf("finding %+v, clean %v", f, sc.Clean())
	}
}

// formForeignIndex gives the synthetic group's kind Beta to the target's
// project and its kind Alpha to another project.
func formForeignIndex() customresources.Index {
	return ownershipIndex([]string{"Beta"}, customresources.Project{Slug: "other", Groups: []customresources.Group{{Name: synthGroup, Kinds: []string{"Alpha"}}}})
}

// formForeignListing is readDefinitions over files under formForeignIndex.
func formForeignListing(files map[string]string) (*Inventory, error) {
	const commit = "c1"
	src := memReader{}
	names := make([]string, 0, len(files))
	for p, body := range files {
		src[commit+":"+p] = []byte(body)
		names = append(names, p)
	}
	inv := &Inventory{Commit: commit, Paths: []PathRecord{}, Files: []FileRecord{}, CRDs: []CRD{}}
	_, err := readDefinitions(src, extract.RepoRef{}, commit, names, inv, nil, attribution{"argo-cd", formForeignIndex()})
	return inv, err
}

// refusedRecord is the record a refusal leaves for a listed file, as the
// listing built it before the form was read: the reader's digest, size,
// line count and document count, no definition counted, and the documents
// of other kinds counted only before the refusing one.
func refusedRecord(path, body string, documents, others int) FileRecord {
	sum := sha256.Sum256([]byte(body))
	return FileRecord{Path: path, SHA256: "sha256:" + hex.EncodeToString(sum[:]), Size: len(body), Lines: extract.CountLines([]byte(body)), Documents: documents, OtherDocuments: others}
}

// Condition 2: a form whose group and kind belong to another project keeps
// refusing its file. The refusal is the line the listing wrote before the
// form was read, and the whole record of the file is the one that refusal
// left (R1 of the re-read): no definition counted, the documents of other
// kinds counted only before the form.
func TestSpecVersionFormForeignStillRefuses(t *testing.T) {
	const b = "deploy/crds/b.yaml"
	const configMap = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n"
	for _, tc := range []struct {
		name      string
		body      string
		documents int
		others    int
	}{
		{"a file whose only document is a foreign form", legacyVersionOnly("Alpha", "v1"), 1, 0},
		{"a foreign form after a document of another kind", configMap + "---\n" + legacyVersionOnly("Alpha", "v1"), 2, 1},
		// The demotion counts the documents of other kinds before the form
		// as its document number less one, less the definitions read before
		// it and the documents the reader left out before it: a v1
		// definition of the form's name before it, and an incomplete v1beta1
		// document of the project's kind before it, leave the count at 0.
		{"a foreign form after a v1 definition of the same name", crd("Alpha", "v1") + "---\n" + legacyVersionOnly("Alpha", "v1"), 2, 0},
		{"a foreign form after a left-out document of the project's kind", legacyEmptyList("Beta", "v1beta1") + "---\n" + legacyVersionOnly("Alpha", "v1"), 2, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"deploy/crds/a.yaml": crd("Beta", "v1"), b: tc.body}
			want := legacyNarrowLine(b, tc.documents, legacyVersionOnlyReason)
			inv, err := formForeignListing(files)
			if err == nil || err.Error() != want {
				t.Fatalf("stop %v, want the refusal %q", err, want)
			}
			if rec := legacyFileRecord(inv, b); rec != refusedRecord(b, tc.body, tc.documents, tc.others) {
				t.Fatalf("the record of the refused file is %+v", rec)
			}
			if len(inv.Files) != 2 || len(inv.CRDs) != 1 || inv.CRDs[0].Name != "betas."+synthGroup || len(inv.Legacy) != 0 || len(inv.Foreign) != 0 {
				t.Fatalf("partial inventory: files %+v, definitions %+v", inv.Files, inv.CRDs)
			}
			// The same listing end to end.
			p, _ := pairOf(t, ownershipRun(t, synthTarget(), newSynth(release{"v1.0.0", files}, release{"v1.1.0", files}), formForeignIndex()), "1.0.0", "1.1.0")
			if p.Status != extract.PairWithheld || p.Reason != "at v1.0.0: "+want || len(p.Rules) != 0 {
				t.Fatalf("pair %s %q, want %q", p.Status, p.Reason, "at v1.0.0: "+want)
			}
		})
	}
}

// Condition 2, R2 of the re-read: a foreign form beside a listed v1
// definition of the same name, group and kind is not left out. That v1
// definition is foreign too, so it is not one a v1beta1 document can be
// left out beside: the file is refused, as before, with its record.
func TestSpecVersionFormForeignBesideV1StillRefuses(t *testing.T) {
	const a, b, c = "deploy/crds/a.yaml", "deploy/crds/b.yaml", "deploy/crds/c.yaml"
	body := legacyVersionOnly("Alpha", "v1")
	files := map[string]string{a: crd("Alpha", "v1"), b: body, c: crd("Beta", "v1")}
	want := legacyNarrowLine(b, 1, legacyVersionOnlyReason)
	inv, err := formForeignListing(files)
	if err == nil || err.Error() != want {
		t.Fatalf("stop %v, want the refusal %q", err, want)
	}
	if rec := legacyFileRecord(inv, b); rec != refusedRecord(b, body, 1, 0) {
		t.Fatalf("the record of the refused file is %+v", rec)
	}
	// The v1 definition of the same name is left out as foreign, and the
	// files after the refused one are not read: the inventory holds no
	// definition.
	if len(inv.Files) != 2 || len(inv.CRDs) != 0 || len(inv.Legacy) != 0 || len(inv.Foreign) != 1 || inv.Foreign[0] != "alphas."+synthGroup {
		t.Fatalf("partial inventory: files %+v, definitions %+v, left out %+v, foreign %v", inv.Files, inv.CRDs, inv.Legacy, inv.Foreign)
	}
	p, _ := pairOf(t, ownershipRun(t, synthTarget(), newSynth(release{"v1.0.0", files}, release{"v1.1.0", files}), formForeignIndex()), "1.0.0", "1.1.0")
	if p.Status != extract.PairWithheld || p.Reason != "at v1.0.0: "+want || len(p.Rules) != 0 {
		t.Fatalf("pair %s %q, want %q", p.Status, p.Reason, "at v1.0.0: "+want)
	}
}

// Condition 2: one listed file with a form of the project's own and a form
// of a foreign kind. The file is refused as a whole, as it is for any
// document the listing does not read, whatever the order of the two
// documents, and its record counts no definition. The refusal names one
// document of the file: before the form is read the first one, own or
// foreign by the order; with the form read, the foreign one. Both lines are
// accepted here; the record is the same.
func TestSpecVersionFormForeignBeforeAndAfterOwn(t *testing.T) {
	const a = "deploy/crds/a.yaml"
	own, foreign := legacyVersionOnly("Beta", "v1"), legacyVersionOnly("Alpha", "v1")
	for _, tc := range []struct{ name, body string }{
		{"the own form, then the foreign form", own + "---\n" + foreign},
		{"the foreign form, then the own form", foreign + "---\n" + own},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{a: tc.body}
			inv, err := formForeignListing(files)
			if err == nil || (err.Error() != legacyNarrowLine(a, 1, legacyVersionOnlyReason) && err.Error() != legacyNarrowLine(a, 2, legacyVersionOnlyReason)) {
				t.Fatalf("stop %v, want the refusal over document 1 or 2", err)
			}
			if rec := legacyFileRecord(inv, a); rec != refusedRecord(a, tc.body, 2, 0) || len(inv.Files) != 1 {
				t.Fatalf("the record of the refused file is %+v (%d files)", rec, len(inv.Files))
			}
			if len(inv.CRDs) != 0 || len(inv.Legacy) != 0 || len(inv.Foreign) != 0 {
				t.Fatalf("the refused file left definitions %+v, notes %+v, foreign %v", inv.CRDs, inv.Legacy, inv.Foreign)
			}
			p, _ := pairOf(t, ownershipRun(t, synthTarget(), newSynth(release{"v1.0.0", files}, release{"v1.1.0", files}), formForeignIndex()), "1.0.0", "1.1.0")
			if p.Status != extract.PairWithheld || (p.Reason != "at v1.0.0: "+legacyNarrowLine(a, 1, legacyVersionOnlyReason) && p.Reason != "at v1.0.0: "+legacyNarrowLine(a, 2, legacyVersionOnlyReason)) || len(p.Rules) != 0 {
				t.Fatalf("pair %s %q, want the refusal over document 1 or 2", p.Status, p.Reason)
			}
		})
	}
}
