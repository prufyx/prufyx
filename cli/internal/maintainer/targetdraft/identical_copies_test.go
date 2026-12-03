// SPDX-License-Identifier: AGPL-3.0-only

package targetdraft

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var idcTags = []string{"v1.0.0", "v1.1.0", "v1.2.0"}

// idcPaths are three install locations of one definition file, in byte order.
var idcPaths = []string{"artifacts/crd.yaml", "charts/x/crds/crd.yaml", "kustomize/base/crd.yaml"}

func idcBytes() []byte {
	return ipDocs(ipCRD("widgets.example.test", "Alpha"), ipCRD("widgets.example.test", "Beta"))
}

// idcDiffering is the same definitions with one more byte.
func idcDiffering() []byte { return append(idcBytes(), '\n') }

// idcSource serves the tags with the same bytes at every path; mutate may
// change one tree.
func idcSource(tags, paths []string, mutate func(tag string, m *memTree)) memSource {
	s := memSource{trees: map[string]*memTree{}}
	for _, tag := range tags {
		m := newMemTree()
		for _, p := range paths {
			m.files[p] = idcBytes()
		}
		if mutate != nil {
			mutate(tag, m)
		}
		s.trees[tag] = m
	}
	return s
}

func idcInput(tags []string, src Source) Input {
	return Input{Slug: "widgets", Name: "Widgets", Repo: "github.com/example/widgets", Catalog: "cncf", Tags: tags, Source: src}
}

func idcTargetPaths(t *testing.T, res *Result) []string {
	t.Helper()
	var out []string
	for _, half := range [][]byte{res.A, res.B} {
		doc, err := decodeDoc(half)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, p := range doc.Target.Paths {
			got = append(got, p.Path)
		}
		if out != nil && !slices.Equal(out, got) {
			t.Fatalf("halves list different paths: %v and %v", out, got)
		}
		out = got
	}
	return out
}

func TestIdenticalCopiesAreOneSource(t *testing.T) {
	src := idcSource(idcTags, idcPaths, nil)
	res := mustGenerate(t, idcInput(idcTags, src))
	if got := idcTargetPaths(t, res); !slices.Equal(got, []string{"artifacts/crd.yaml"}) {
		t.Fatalf("paths %v", got)
	}
	if res.Report.CRDCount != 2 || res.Report.MinFrom != "1.0" || len(res.Report.Dropped) != 0 {
		t.Fatalf("report %+v", res.Report)
	}
	// Every copy that is not read is reported with the file read in its place.
	var copies []Decision
	for _, d := range res.Report.Decisions {
		if d.Rule == "identical-copy" {
			copies = append(copies, d)
		}
		if strings.HasPrefix(d.Rule, "include-") && d.Subject != "artifacts/crd.yaml" {
			t.Fatalf("a copy is reported as included: %+v", d)
		}
	}
	if len(copies) != 2 || copies[0].Subject != idcPaths[1] || copies[1].Subject != idcPaths[2] || !strings.Contains(copies[0].Detail, idcPaths[0]) {
		t.Fatalf("identical-copy decisions %+v", copies)
	}
	again := mustGenerate(t, idcInput(idcTags, src))
	if !bytes.Equal(res.A, again.A) || !bytes.Equal(res.B, again.B) || !bytes.Equal(res.TableRow, again.TableRow) || !bytes.Equal(res.Changelog, again.Changelog) || res.Report.FactsDigest != again.Report.FactsDigest {
		t.Fatal("two runs differ")
	}
	// The unread copies are facts of the run.
	single := mustGenerate(t, idcInput(idcTags, idcSource(idcTags, idcPaths[:1], nil)))
	if !bytes.Equal(res.A, single.A) || res.Report.FactsDigest == single.Report.FactsDigest {
		t.Fatal("copies must leave the target unchanged and change the facts digest")
	}
}

func TestIdenticalCopyWithOneDifferingByteStops(t *testing.T) {
	src := idcSource(idcTags, idcPaths[:2], func(_ string, m *memTree) { m.files[idcPaths[1]] = idcDiffering() })
	infStops(t, idcInput(idcTags, src), StopDuplicateCRD)
}

func TestIdenticalCopiesDifferingAtOneTag(t *testing.T) {
	differAt := func(at string) func(string, *memTree) {
		return func(tag string, m *memTree) {
			if tag == at {
				m.files[idcPaths[1]] = idcDiffering()
			}
		}
	}
	two := idcTags[:2]
	t.Run("newest", func(t *testing.T) {
		infStops(t, idcInput(two, idcSource(two, idcPaths[:2], differAt("v1.1.0"))), StopDuplicateCRD)
	})
	t.Run("older of two", func(t *testing.T) {
		se := infStops(t, idcInput(two, idcSource(two, idcPaths[:2], differAt("v1.0.0"))), StopWindowTooShort)
		if !strings.Contains(se.Stops[0].Detail, StopDuplicateCRD) {
			t.Fatalf("detail %q", se.Stops[0].Detail)
		}
	})
	t.Run("older tag is withheld", func(t *testing.T) {
		src := idcSource(idcTags, idcPaths[:2], differAt("v1.0.0"))
		res := mustGenerate(t, idcInput(idcTags, src))
		d := res.Report.Dropped
		if res.Report.MinFrom != "1.1" || len(d) != 1 || d[0].Tag != "v1.0.0" || !strings.Contains(d[0].Reason, StopDuplicateCRD) {
			t.Fatalf("report %+v", res.Report)
		}
		in := idcInput(idcTags, src)
		in.StrictWindow = true
		infStops(t, in, StopWindowShortened)
	})
}

func TestTwoIdenticalAndOneDifferingCopyStops(t *testing.T) {
	for _, odd := range idcPaths {
		t.Run(odd, func(t *testing.T) {
			src := idcSource(idcTags, idcPaths, func(_ string, m *memTree) { m.files[odd] = idcDiffering() })
			se := infStops(t, idcInput(idcTags, src), StopDuplicateCRD)
			named := false
			for _, s := range se.Stops {
				named = named || strings.Contains(s.Detail, odd)
			}
			if !named {
				t.Fatalf("no stop names %s: %+v", odd, se.Stops)
			}
		})
	}
}

// A definition repeated inside one file stays a stop, copied or not.
func TestIdenticalCopiesOfARepeatedDefinitionStop(t *testing.T) {
	src := idcSource(idcTags, idcPaths[:2], func(_ string, m *memTree) {
		b := ipDocs(ipCRD("widgets.example.test", "Alpha"), ipCRD("widgets.example.test", "Alpha"))
		m.files[idcPaths[0]], m.files[idcPaths[1]] = b, b
	})
	infStops(t, idcInput(idcTags, src), StopDuplicateCRD)
}

// The path is never switched silently: a tag that would read another copy does
// not read the newest tag's file set and is withheld.
func TestIdenticalCopyPathNeverSwitchesInsideTheWindow(t *testing.T) {
	src := idcSource(idcTags, idcPaths[:2], func(tag string, m *memTree) {
		if tag != "v1.0.0" {
			m.files["aaa/crd.yaml"] = idcBytes()
		}
	})
	res := mustGenerate(t, idcInput(idcTags, src))
	if got := idcTargetPaths(t, res); !slices.Equal(got, []string{"aaa/crd.yaml"}) {
		t.Fatalf("paths %v", got)
	}
	if d := res.Report.Dropped; res.Report.MinFrom != "1.1" || len(d) != 1 || d[0].Tag != "v1.0.0" {
		t.Fatalf("report %+v", res.Report)
	}
}

// Hand-written installPaths and installSurface rules keep the stop.
func TestIdenticalCopiesWithHandRulesStillStop(t *testing.T) {
	t.Run("installPaths", func(t *testing.T) {
		in := idcInput(idcTags, idcSource(idcTags, idcPaths[:2], nil))
		in.Rules = ipRules(t, `[{"path":"artifacts/","reason":"r","evidence":"e"},{"path":"charts/x/crds/","reason":"r","evidence":"e"}]`)
		infStops(t, in, StopDuplicateCRD)
	})
	t.Run("installSurface", func(t *testing.T) {
		src := idcSource(idcTags, idcPaths[:2], func(_ string, m *memTree) {
			m.files["docs/extra.yaml"] = ipDocs(ipCRD("widgets.example.test", "Gamma"))
		})
		rules, err := ParseRules([]byte(`{"schema":"prufyx.io/target-draft-rules/v1","installSurface":[{"path":"docs/extra.yaml","reason":"r"}],"exclusions":[]}`))
		if err != nil {
			t.Fatal(err)
		}
		in := idcInput(idcTags, src)
		in.Rules = rules
		infStops(t, in, StopDuplicateCRD)
	})
}

// A copy that is not read keeps the directory from being written as a
// directory entry.
func TestIdenticalCopiesInOneDirectoryAreNotCollapsed(t *testing.T) {
	in := idcInput(idcTags, idcSource(idcTags, []string{"config/crd/a.yaml", "config/crd/b.yaml"}, nil))
	in.CollapseDirectories = true
	infStops(t, in, StopDirMixed)
}

func TestIdenticalCopiesRecordAndReplayFromGit(t *testing.T) {
	dir := t.TempDir()
	env := append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.invalid", "GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.invalid")
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	git("init", "-q")
	for _, tag := range idcTags {
		for _, p := range idcPaths {
			full := filepath.Join(dir, filepath.FromSlash(p))
			if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, append(idcBytes(), []byte("# "+tag+"\n")...), 0644); err != nil {
				t.Fatal(err)
			}
		}
		git("add", "-A")
		git("commit", "-q", "-m", tag)
		git("tag", tag)
	}
	source := GitSource{Dir: dir}
	in := idcInput(idcTags, source)
	want := mustGenerate(t, in)
	rec, err := RecordDraft(in, source, want.A, want.TableRow)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := ParseBundle(rec.FactsBundle)
	if err != nil {
		t.Fatal(err)
	}
	in.Source = FactSource{B: bundle}
	replay := mustGenerate(t, in)
	report, err := marshal(replay.Report)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rec.Target, replay.A) || !bytes.Equal(rec.TableRow, replay.TableRow) || !bytes.Equal(rec.Report, report) || !bytes.Equal(rec.Changelog, replay.Changelog) {
		t.Fatal("the recorded facts do not reproduce the draft")
	}
}
