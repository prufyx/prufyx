// SPDX-License-Identifier: AGPL-3.0-only

package nocrdtext

import (
	"sort"
	"strings"
	"testing"
)

// withClean returns a one-tag source: the clean tree plus the extra files.
func withClean(extra ...file) *fakeSource {
	return newFake().tag("v1.0.0", append(cleanTree(), extra...)...)
}

// Every definition shape below must give no positive result, wherever it sits.
func TestDefinitionTextAnywhereIsNoPositive(t *testing.T) {
	crd := "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata:\n  name: foos.example.io\n"
	cases := map[string]file{
		"list item": f("deploy/all.yaml", "apiVersion: v1\nkind: List\nitems:\n- "+
			strings.ReplaceAll(crd, "\n", "\n  ")+"\n"),
		"json":     f("deploy/all.json", `{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition"}`),
		"vendor":   f("vendor/x/y/definition.yaml", crd),
		"examples": f("examples/foo/definition.yaml", crd),
		"test":     f("test/data/definition.yaml", crd),
		"tpl":      f("charts/x/templates/_helpers.tpl", "{{- define \"x.def\" -}}\n"+crd+"{{- end -}}\n"),
		"heredoc": f("hack/install.sh", "#!/bin/sh\nkubectl apply -f - <<EOF\n"+crd+"EOF\n"),
		"configmap": f("deploy/cm.yaml", "apiVersion: v1\nkind: ConfigMap\ndata:\n  def.yaml: |\n    "+
			strings.ReplaceAll(crd, "\n", "\n    ")+"\n"),
		"go literal": f("pkg/types/thing.go",
			"package types\n\nvar T = &apiextensionsv1.CustomResourceDefinition{}\n"),
		"rust derive": f("src/lib.rs",
			"#[derive(CustomResource, Clone)]\n#[kube(group = \"example.io\", version = \"v1\")]\npub struct Foo {}\n"),
		"upper case": f("docs/NOTE.txt", "see CUSTOMRESOURCEDEFINITION here\n"),
	}
	for name, fl := range cases {
		t.Run(name, func(t *testing.T) {
			r := scanAll(withClean(fl))
			wantNoRecord(t, r, StopTokenHit)
			for _, st := range r.Stops {
				if st.Reason == StopTokenHit && (st.Token == "" || len(st.Paths) == 0 || len(st.Paths) > MaxHitPaths) {
					t.Fatalf("token stop must name the token and up to %d paths: %+v", MaxHitPaths, st)
				}
			}
		})
	}
}

func TestJavaAnnotatedTypeWithGeneratorInBuildFile(t *testing.T) {
	s := withClean(
		f("src/main/java/io/acme/Foo.java", "@Group(\"example.io\")\n@Version(\"v1\")\npublic class Foo {}\n"),
		f("pom.xml", "<artifactId>crd-generator-apt</artifactId>\n"),
	)
	r := scanAll(s)
	wantNoRecord(t, r, StopTokenHit)
	found := false
	for _, st := range r.Stops {
		for _, p := range st.Paths {
			if p == "pom.xml" {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("the build file must be named: %+v", r.Stops)
	}
}

func TestEachTokenAloneStops(t *testing.T) {
	for _, tok := range []string{
		"customresourcedefinition", "apiextensions", "customresource",
		"kubebuilder:", "controller-gen", "crd-generator", "KubernetesEntity", "groupName=",
	} {
		t.Run(tok, func(t *testing.T) {
			r := scanAll(withClean(f("misc/file.txt", "x "+strings.ToUpper(tok)+" y\n")))
			wantNoRecord(t, r, StopTokenHit)
		})
	}
}

func TestTokenListIsClosedAndVersioned(t *testing.T) {
	want := []string{
		"controller-gen", "crd-generator", "customresource", "customresourcedefinition",
		"apiextensions", "groupname=", "kubebuilder:", "kubernetesentity",
	}
	got := make([]string, 0, len(Tokens))
	for _, tok := range Tokens {
		got = append(got, strings.ToLower(tok))
	}
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("token list %v, want %v", got, want)
	}
	if TokenListDigest() == "" || ScannerDigest() == "" {
		t.Fatal("token list digest and scanner digest must be set")
	}
}

func TestArchivesStop(t *testing.T) {
	for _, p := range []string{"charts/x-1.0.0.tgz", "dist/src.zip", "lib/a.jar", "a.tar.gz", "a.tar", "a.gz", "a.xz", "a.zst", "a.whl"} {
		t.Run(p, func(t *testing.T) {
			wantNoRecord(t, scanAll(withClean(f(p, "PK\x03\x04plain"))), StopArchive)
		})
	}
}

func TestGitlinkStops(t *testing.T) {
	wantNoRecord(t, scanAll(withClean(file{path: "third_party/sub", mode: ModeGitlink})), StopGitlink)
}

func TestChartDependencyWithRepositoryStops(t *testing.T) {
	chart := "apiVersion: v2\nname: x\ndependencies:\n- name: sub\n  version: 1.0.0\n  repository: https://charts.example.com\n"
	wantNoRecord(t, scanAll(withClean(f("charts/x/Chart.yaml", chart))), StopChartDependency)
}

func TestKustomizeRemoteBaseStops(t *testing.T) {
	k := "resources:\n- https://github.com/example/repo//config/default?ref=v1.0.0\n"
	wantNoRecord(t, scanAll(withClean(f("config/kustomization.yaml", k))), StopKustomizeRemote)
}

func TestBlobOverBoundStops(t *testing.T) {
	big := file{path: "data/big.txt", mode: ModeFile, content: "tiny", size: MaxBlobBytes + 1}
	wantNoRecord(t, scanAll(withClean(big)), StopOverBound)
}

func TestLFSPointerStops(t *testing.T) {
	p := "version https://git-lfs.github.com/spec/v1\noid sha256:" + hex40("x") + hex40("y")[:24] + "\nsize 12345\n"
	wantNoRecord(t, scanAll(withClean(f("assets/big.dat", p))), StopLFS)
}

func TestBinaryNotOnListStops(t *testing.T) {
	wantNoRecord(t, scanAll(withClean(f("assets/blob.bin", "ab\x00\xff\xfe cd"))), StopBinary)
}

func TestHarmlessBinaryListIsClosed(t *testing.T) {
	if len(HarmlessBinaryExts) == 0 {
		t.Fatal("the harmless binary list must be stated")
	}
	if !sort.StringsAreSorted(HarmlessBinaryExts) {
		t.Fatal("the harmless binary list must be sorted")
	}
	for _, e := range HarmlessBinaryExts {
		switch strings.ToLower(e) {
		case ".tgz", ".zip", ".jar", ".gz", ".xz", ".zst", ".whl", ".tar", ".bin", ".so", ".exe":
			t.Fatalf("%s must not be on the harmless list", e)
		}
	}
}

func TestListingTruncatedStops(t *testing.T) {
	s := withClean()
	s.truncated[s.tags["v1.0.0"]] = true
	wantNoRecord(t, scanAll(s), StopTruncated)
}

func TestReadErrorStops(t *testing.T) {
	s := withClean()
	s.readErr["v1.0.0"] = true
	wantNoRecord(t, scanAll(s), StopReadError)
}

func TestMissingBlobStops(t *testing.T) {
	s := withClean()
	// A source that lists an object it cannot read.
	r := Scan(brokenBlobs{s}, testRepo, []string{"v1.0.0"}, scanTime)
	wantNoRecord(t, r, StopReadError)
}

type brokenBlobs struct{ *fakeSource }

func (brokenBlobs) ReadBlob(string) ([]byte, error) { return nil, errMissing }

var errMissing = &missingErr{}

type missingErr struct{}

func (*missingErr) Error() string { return "missing object" }

func TestUnresolvedTagStops(t *testing.T) {
	s := withClean()
	r := Scan(s, testRepo, []string{"v1.0.0", "v9.9.9"}, scanTime)
	wantNoRecord(t, r, StopTagUnresolved)
}

func TestNoTagsNoRecord(t *testing.T) {
	r := Scan(withClean(), testRepo, nil, scanTime)
	wantNoRecord(t, r, StopNoTags)
}

// A definition present at the oldest window tag but gone at the newest still
// blocks: every tag is read.
func TestDefinitionAtOldestTagGoneAtNewest(t *testing.T) {
	crd := "kind: CustomResourceDefinition\n"
	s := newFake().
		tag("v1.0.0", append(cleanTree(), f("deploy/crd.yaml", crd))...).
		tag("v1.1.0", cleanTree()...)
	r := scanAll(s)
	wantNoRecord(t, r, StopTokenHit)
	for _, st := range r.Stops {
		if st.Reason == StopTokenHit && st.Tag != "v1.0.0" {
			t.Fatalf("the hit belongs to v1.0.0, got %q", st.Tag)
		}
	}
}

func checkPositive(t *testing.T, s *fakeSource, tags []string, files map[string][]file) Record {
	t.Helper()
	r := Scan(s, testRepo, tags, scanTime)
	if !r.Positive || len(r.Stops) != 0 {
		t.Fatalf("expected a positive result, got %+v", r)
	}
	rec := r.Record
	if rec.RepoID != testRepo.ID || rec.Repo != testRepo.Name {
		t.Fatalf("repo identity: %+v", rec)
	}
	if rec.ScannerID != ScannerID || rec.ScannerVersion != ScannerVersion ||
		rec.ScannerDigest == "" || rec.TokenListDigest == "" || rec.Digest == "" {
		t.Fatalf("scanner identity or digests missing: %+v", rec)
	}
	if !rec.ProducedAt.Equal(scanTime) || rec.ValidUntil.After(scanTime.Add(MaxValidity)) || !rec.ValidUntil.After(scanTime) {
		t.Fatalf("validity window wrong: %v..%v", rec.ProducedAt, rec.ValidUntil)
	}
	if len(rec.Tags) != len(tags) {
		t.Fatalf("tag entries %d, want %d", len(rec.Tags), len(tags))
	}
	for i, te := range rec.Tags {
		fl := files[tags[i]]
		var bytes int64
		for _, x := range fl {
			bytes += int64(len(x.content))
		}
		if te.Tag != tags[i] || te.Commit != s.tags[tags[i]] || len(te.Commit) != 40 || te.RootTree == "" {
			t.Fatalf("tag entry identity: %+v", te)
		}
		if te.EntriesListed != len(fl) || te.BlobsRead != len(fl) || te.BytesRead != bytes || te.Unread != 0 {
			t.Fatalf("tag entry counts: %+v, want %d entries, %d bytes", te, len(fl), bytes)
		}
	}
	if rec.Digest != Digest(rec) {
		t.Fatal("record digest does not match its canonical digest")
	}
	return rec
}

func TestCleanTreeAtEveryTagIsPositive(t *testing.T) {
	files := map[string][]file{"v1.0.0": cleanTree(), "v1.1.0": cleanTree(), "v1.2.0": cleanTree()}
	s := newFake()
	for _, tg := range []string{"v1.0.0", "v1.1.0", "v1.2.0"} {
		s.tag(tg, files[tg]...)
	}
	checkPositive(t, s, []string{"v1.0.0", "v1.1.0", "v1.2.0"}, files)
}

func TestUnrelatedYAMLOnlyIsPositive(t *testing.T) {
	yaml := []file{
		f("deploy/deployment.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: x\n"),
		f("deploy/service.yaml", "apiVersion: v1\nkind: Service\nmetadata:\n  name: x\n"),
		f("charts/x/Chart.yaml", "apiVersion: v2\nname: x\nversion: 1.0.0\n"),
	}
	files := map[string][]file{"v1.0.0": yaml, "v1.1.0": yaml}
	s := newFake().tag("v1.0.0", yaml...).tag("v1.1.0", yaml...)
	checkPositive(t, s, []string{"v1.0.0", "v1.1.0"}, files)
}

func TestScanIsDeterministic(t *testing.T) {
	files := map[string][]file{"v1.0.0": cleanTree()}
	s := newFake().tag("v1.0.0", files["v1.0.0"]...)
	a := checkPositive(t, s, []string{"v1.0.0"}, files)
	b := checkPositive(t, s, []string{"v1.0.0"}, files)
	if a.Digest != b.Digest {
		t.Fatal("same input, different record digest")
	}
}
