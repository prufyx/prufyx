// SPDX-License-Identifier: AGPL-3.0-only

package coveragereport

import (
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

var linkerdLegacyRE = regexp.MustCompile(`^(?:stable|version)-(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)

// TestLineOfTagPrefixGrammars covers the projects that read prefixed tags.
func TestLineOfTagPrefixGrammars(t *testing.T) {
	cases := []struct {
		name, project, tag, line string
	}{
		// A monorepo component: only its own prefix, an exact X.Y.Z.
		{"autoscaler final", "cluster-autoscaler", "cluster-autoscaler-1.31.2", "1.31"},
		{"autoscaler ls-remote form", "cluster-autoscaler", "refs/tags/cluster-autoscaler-1.28.0^{}", "1.28"},
		{"autoscaler zero line", "cluster-autoscaler", "cluster-autoscaler-0.6.4", "0.6"},
		{"autoscaler addon-resizer", "cluster-autoscaler", "addon-resizer-1.8.23", ""},
		{"autoscaler vpa", "cluster-autoscaler", "vertical-pod-autoscaler-1.4.1", ""},
		{"autoscaler vpa v", "cluster-autoscaler", "vpa-release-1.0", ""},
		{"autoscaler chart", "cluster-autoscaler", "cluster-autoscaler-chart-9.46.6", ""},
		{"autoscaler bare v", "cluster-autoscaler", "v1.31.0", ""},
		{"autoscaler bare", "cluster-autoscaler", "1.31.0", ""},
		{"autoscaler pre-release", "cluster-autoscaler", "cluster-autoscaler-1.32.0-beta.0", ""},
		{"autoscaler two part", "cluster-autoscaler", "cluster-autoscaler-1.31", ""},
		{"autoscaler leading zero", "cluster-autoscaler", "cluster-autoscaler-1.031.0", ""},
		{"autoscaler four part", "cluster-autoscaler", "cluster-autoscaler-1.31.0.1", ""},
		{"autoscaler empty version", "cluster-autoscaler", "cluster-autoscaler-", ""},
		{"autoscaler v after prefix", "cluster-autoscaler", "cluster-autoscaler-v1.31.0", ""},
		// kubeflow: only v-prefixed X.Y.Z; bare calendar tags are no line.
		{"kubeflow v final", "kubeflow", "v1.9.0", "1.9"},
		{"kubeflow v patch", "kubeflow", "refs/tags/v1.10.1^{}", "1.10"},
		{"kubeflow rc", "kubeflow", "v1.0-rc", ""},
		{"kubeflow rc full", "kubeflow", "v1.9.0-rc.1", ""},
		{"kubeflow sub-path", "kubeflow", "gcp/v1.2.1", ""},
		{"kubeflow calver", "kubeflow", "26.03.1", ""},
		{"kubeflow calver 26.10", "kubeflow", "26.10.0", ""},
		{"kubeflow bare semver", "kubeflow", "1.9.0", ""},
		// The same tags read for another project are not lines (unknown prefix
		// is ignored, the plain reading does not know the prefix).
		{"other project ignores prefix", "argo-cd", "cluster-autoscaler-1.31.2", ""},
		{"unknown prefix", "cluster-autoscaler", "something-1.2.3", ""},
		// linkerd: three-part stable- and version-, and the opted-in two-part.
		{"linkerd stable", "linkerd", "stable-2.14.10", "2.14"},
		{"linkerd version three", "linkerd", "version-2.11.5", "2.11"},
		{"linkerd version two", "linkerd", "version-2.15", "2.15"},
		{"linkerd version two 20", "linkerd", "refs/tags/version-2.20", "2.20"},
		{"linkerd stable two part", "linkerd", "stable-2.15", ""},
		{"linkerd version major only", "linkerd", "version-2", ""},
		{"linkerd version x", "linkerd", "version-2.x", ""},
		{"linkerd version trailing", "linkerd", "version-2.15.", ""},
		{"linkerd version pre-release", "linkerd", "version-2.15-rc1", ""},
		{"linkerd version leading zero", "linkerd", "version-2.015", ""},
		{"linkerd version v", "linkerd", "v2.15", ""},
		{"linkerd bare two part", "linkerd", "2.15", ""},
		{"linkerd edge", "linkerd", "edge-24.5.1", ""},
	}
	for _, c := range cases {
		line, ok := LineOfTag(c.project, c.tag)
		if (c.line != "") != ok || line != c.line {
			t.Errorf("%s: %s %s = %q %v, want %q", c.name, c.project, c.tag, line, ok, c.line)
		}
	}
}

// The two-part reading is a property of the opted-in prefix only: the rule
// itself rejects three-part and malformed spellings.
func TestTwoPartRuleIsOptIn(t *testing.T) {
	s := tagSpec{prefixes: []string{"stable-", "version-"}, twoPart: []string{"version-"}}
	for tag, want := range map[string]string{
		"version-2.15":   "2.15",
		"version-2":      "",
		"version-2.x":    "",
		"version-2.15.x": "",
		"stable-2.15":    "",
		"version-02.15":  "",
	} {
		got, _, ok := specLine(s, tag)
		if got != want || ok != (want != "") {
			t.Errorf("%s = %q %v, want %q", tag, got, ok, want)
		}
	}
	// Three parts are the final-release rule, not the two-part rule.
	if _, v, ok := specLine(s, "version-2.15.1"); !ok || v != "2.15.1" {
		t.Errorf("version-2.15.1 under the final rule = %q %v", v, ok)
	}
	// A spec without the opt-in never reads X.Y.
	plain := tagSpec{prefixes: []string{"version-"}}
	if _, _, ok := specLine(plain, "version-2.15"); ok {
		t.Error("two-part line read without the opt-in")
	}
	// Only the named projects opt in.
	for project, spec := range tagSpecs {
		if len(spec.twoPart) > 0 && project != "linkerd" {
			t.Errorf("%s opts in to two-part lines", project)
		}
		for _, p := range spec.twoPart {
			found := false
			for _, q := range spec.prefixes {
				found = found || p == q
			}
			if !found {
				t.Errorf("%s: two-part prefix %q is not a listed prefix", project, p)
			}
		}
	}
	for _, tag := range []string{"version-2.15", "2.15", "v2.15"} {
		if _, ok := LineOfTag("argo-cd", tag); ok {
			t.Errorf("argo-cd read two-part tag %s", tag)
		}
	}
}

// A target that names a chart or product prefix is read under it, strictly.
func TestTargetPrefixHonoured(t *testing.T) {
	saved := crdversions.Targets
	t.Cleanup(func() { crdversions.Targets = saved })
	crdversions.Targets = append(append([]crdversions.Target(nil), saved...),
		crdversions.Target{Project: "demo-chart", TagPrefixes: []string{"demo-chart-", "v"}})
	for tag, want := range map[string]string{
		"demo-chart-3.4.5":     "3.4",
		"v3.4.5":               "3.4",
		"3.4.5":                "",
		"other-chart-3.4.5":    "",
		"demo-chart-3.4":       "",
		"demo-chart-3.4.5-rc1": "",
	} {
		got, ok := LineOfTag("demo-chart", tag)
		if got != want || ok != (want != "") {
			t.Errorf("%s = %q %v, want %q", tag, got, ok, want)
		}
	}
	listing := map[string][]byte{"demo-chart": []byte("a\trefs/tags/demo-chart-3.4.5\na\trefs/tags/demo-chart-3.4.1\na\trefs/tags/other-9.9.9\nb\trefs/tags/v3.5.0\n")}
	f, err := LinesFromTags(listing, nil, "2026-12-11")
	if err != nil {
		t.Fatal(err)
	}
	p := f.Projects["demo-chart"]
	if strings.Join(p.Lines, ",") != "3.4,3.5" || strings.Join(p.Releases["3.4"], ",") != "3.4.1,3.4.5" {
		t.Fatalf("project = %+v", p)
	}
}

// knative-v is a fixed target prefix: read strictly, v and bare tags are not
// lines of such a target.
func TestTargetKnativePrefixStrict(t *testing.T) {
	saved := crdversions.Targets
	t.Cleanup(func() { crdversions.Targets = saved })
	crdversions.Targets = append(append([]crdversions.Target(nil), saved...),
		crdversions.Target{Project: "demo-knative", TagPrefixes: []string{"knative-v"}})
	for tag, want := range map[string]string{
		"knative-v1.15.0":      "1.15",
		"knative-v1.15.0-rc.1": "",
		"knative-v1.15":        "",
		"v1.15.0":              "",
		"1.15.0":               "",
		"knative-1.15.0":       "",
	} {
		got, ok := LineOfTag("demo-knative", tag)
		if got != want || ok != (want != "") {
			t.Errorf("%s = %q %v, want %q", tag, got, ok, want)
		}
	}
	// Under the plain reading knative-v is not a prefix.
	if _, ok := LineOfTag("argo-cd", "knative-v1.15.0"); ok {
		t.Error("argo-cd read a knative-v tag")
	}
}

// A target with a non-v prefix and a release scheme is malformed: the loader
// refuses it and the line reading reads nothing for it, never a silent
// fallback to either half.
func TestPrefixWithReleaseSchemeRejected(t *testing.T) {
	raw := mustReadFile(t, "../../extract/crdversions/target-kueue.json")
	bad := strings.Replace(raw, `"tagPrefixes": ["v"],`, `"tagPrefixes": ["chart-"], "releaseScheme": "`+crdversions.SchemeCalverEdge+`",`, 1)
	if bad == raw {
		t.Fatal("mutation did not apply")
	}
	if _, err := crdversions.LoadTarget("target-kueue.json", []byte(bad)); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("loader error = %v", err)
	}
	saved := crdversions.Targets
	t.Cleanup(func() { crdversions.Targets = saved })
	crdversions.Targets = append(append([]crdversions.Target(nil), saved...),
		crdversions.Target{Project: "demo-both", TagPrefixes: []string{"chart-"}, ReleaseScheme: crdversions.SchemeCalverEdge})
	for _, tag := range []string{"chart-1.2.3", "1.2.3", "v1.2.3", "26.1.1-edge"} {
		if line, ok := LineOfTag("demo-both", tag); ok {
			t.Errorf("malformed target read %s as %q", tag, line)
		}
	}
}

func mustReadFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// cluster-autoscaler is read from prefixed tags now; the committed pin came
// from bare tags and has gaps (0.5, 0.6, 1.0-1.3, then 1.12 on), so the next
// re-pin from the real prefixed tags will list more lines. Rebuilding a
// listing from the pin's own releases as cluster-autoscaler-<release> gives
// the pin's lines and releases back.
func TestClusterAutoscalerRebuiltFromPin(t *testing.T) {
	canon, err := ParseLines(readCanonicalLines(t))
	if err != nil {
		t.Fatal(err)
	}
	pin, ok := canon.Projects["cluster-autoscaler"]
	if !ok || len(pin.Lines) == 0 || len(pin.Releases) == 0 {
		t.Fatalf("pin = %+v", pin)
	}
	var b strings.Builder
	for _, list := range pin.Releases {
		for _, v := range list {
			fmt.Fprintf(&b, "aaaa\trefs/tags/cluster-autoscaler-%s\n", v)
		}
	}
	fmt.Fprintf(&b, "aaaa\trefs/tags/addon-resizer-1.8.23\naaaa\trefs/tags/cluster-autoscaler-chart-9.46.6\n")
	f, err := LinesFromTags(map[string][]byte{"cluster-autoscaler": []byte(b.String())}, nil, canon.CapturedOn)
	if err != nil {
		t.Fatal(err)
	}
	got := f.Projects["cluster-autoscaler"]
	if !reflect.DeepEqual(got.Lines, pin.Lines) || !reflect.DeepEqual(got.Releases, pin.Releases) {
		t.Errorf("rebuilt lines %v releases %v differ from the pin", got.Lines, got.Releases)
	}
	// The pin's bare spellings are no longer read for this project.
	var bare strings.Builder
	for _, list := range pin.Releases {
		for _, v := range list {
			fmt.Fprintf(&bare, "aaaa\trefs/tags/%s\naaaa\trefs/tags/v%s\n", v, v)
		}
	}
	f, err = LinesFromTags(map[string][]byte{"cluster-autoscaler": []byte(bare.String())}, nil, canon.CapturedOn)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(f.Projects["cluster-autoscaler"].Lines); n != 0 {
		t.Errorf("bare tags gave %d lines", n)
	}
}

// DELIBERATE, one-time change: kubeflow follows kubeflow/manifests (the
// platform release repository, v-prefixed tags). The committed kubeflow pin
// has pipelines-era lines read from bare tags, so it is NOT reproduced from its
// own bare spellings any more; the factory job rebaselines that pin once. This
// test makes the exception explicit instead of exempting it silently.
func TestKubeflowPinDeliberatelyNotReproducedFromBareTags(t *testing.T) {
	canon, err := ParseLines(readCanonicalLines(t))
	if err != nil {
		t.Fatal(err)
	}
	pin, ok := canon.Projects["kubeflow"]
	if !ok || len(pin.Lines) == 0 || len(pin.Releases) == 0 {
		t.Fatalf("pin = %+v", pin)
	}
	var bare, vee strings.Builder
	for _, list := range pin.Releases {
		for _, v := range list {
			fmt.Fprintf(&bare, "aaaa\trefs/tags/%s\n", v)
			fmt.Fprintf(&vee, "aaaa\trefs/tags/v%s\n", v)
		}
	}
	f, err := LinesFromTags(map[string][]byte{"kubeflow": []byte(bare.String())}, nil, canon.CapturedOn)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(f.Projects["kubeflow"].Lines); n != 0 {
		t.Errorf("the committed kubeflow pin is reproduced from bare tags (%d lines): the deliberate rebaseline no longer holds", n)
	}
	f, err = LinesFromTags(map[string][]byte{"kubeflow": []byte(vee.String())}, nil, canon.CapturedOn)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(f.Projects["kubeflow"].Lines, pin.Lines) {
		t.Errorf("v-prefixed spellings of the pin read %v, pin %v", f.Projects["kubeflow"].Lines, pin.Lines)
	}
}

func TestLinesFromTagsMonorepoListing(t *testing.T) {
	var b strings.Builder
	for _, tag := range []string{
		"cluster-autoscaler-1.30.3", "cluster-autoscaler-1.30.0", "cluster-autoscaler-1.31.0",
		"cluster-autoscaler-1.32.0-beta.0", "cluster-autoscaler-chart-9.46.6",
		"addon-resizer-1.8.23", "vertical-pod-autoscaler-1.4.1", "vpa-release-1.0",
	} {
		fmt.Fprintf(&b, "aaaa\trefs/tags/%s\n", tag)
	}
	var l strings.Builder
	for _, tag := range []string{"stable-2.14.1", "version-2.15", "version-2.16", "version-2.16.1", "edge-26.1.1", "version-2", "version-2.x"} {
		fmt.Fprintf(&l, "aaaa\trefs/tags/%s\n", tag)
	}
	f, err := LinesFromTags(map[string][]byte{"cluster-autoscaler": []byte(b.String()), "linkerd": []byte(l.String())}, nil, "2026-12-11")
	if err != nil {
		t.Fatal(err)
	}
	ca := f.Projects["cluster-autoscaler"]
	if strings.Join(ca.Lines, ",") != "1.30,1.31" || strings.Join(ca.Releases["1.30"], ",") != "1.30.0,1.30.3" || strings.Join(ca.Releases["1.31"], ",") != "1.31.0" {
		t.Errorf("cluster-autoscaler = %+v", ca)
	}
	kf, err := LinesFromTags(map[string][]byte{"kubeflow": []byte("a\trefs/tags/v1.9.0\na\trefs/tags/v1.0-rc\na\trefs/tags/gcp/v1.2.1\na\trefs/tags/26.03.1\na\trefs/tags/26.10.0\n")}, nil, "2026-12-11")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(kf.Projects["kubeflow"].Lines, ","); got != "1.9" {
		t.Errorf("kubeflow lines = %q, want 1.9", got)
	}
	lk := f.Projects["linkerd"]
	if strings.Join(lk.Lines, ",") != "2.14,2.15,2.16" || lk.Releases != nil {
		t.Errorf("linkerd = %+v", lk)
	}
}

// legacyLineOfTag is the reading in force before prefixed grammars existed.
func legacyLineOfTag(project, scheme, tag string) (string, bool) {
	tag = strings.TrimSuffix(strings.TrimPrefix(tag, "refs/tags/"), "^{}")
	switch project {
	case "linkerd":
		if m := linkerdLegacyRE.FindStringSubmatch(tag); m != nil {
			return m[1] + "." + m[2], true
		}
		return "", false
	case "cloud-custodian":
		if m := custodianTagRE.FindStringSubmatch(tag); m != nil {
			return "9." + m[1], true
		}
		return "", false
	}
	if scheme == crdversions.SchemeCalverEdge {
		if v, _, ok := crdversions.CalverEdgeRelease(tag); ok {
			return lineattest.LineOf(v)
		}
		return "", false
	}
	if m := finalTagRE.FindStringSubmatch(tag); m != nil {
		return m[1] + "." + m[2], true
	}
	return "", false
}

// No existing project changes: for every project of the committed lines file
// and every reviewed target, every spelling of its committed lines and
// releases reads the same line as before, and a listing rebuilt from those
// spellings gives back the committed lines.
func TestExistingProjectsUnchanged(t *testing.T) {
	canon, err := ParseLines(readCanonicalLines(t))
	if err != nil {
		t.Fatal(err)
	}
	projects := map[string]ProjectLines{}
	for slug, p := range canon.Projects {
		projects[slug] = p
	}
	for _, tg := range crdversions.Targets {
		if _, ok := projects[tg.Project]; !ok {
			projects[tg.Project] = ProjectLines{}
		}
	}
	noise := []string{
		"v1.2", "v1.2.3-rc.1", "release-1.2.3", "edge-24.5.1", "cluster-autoscaler-1.2.3", "knative-v1.15.0",
		"chart-1.2.3", "stable-2.14.1", "version-2.15", "version-2.15.1", "2.15", "v1.02.3", "1.2.3.4", "",
	}
	var checked int
	for slug, p := range projects {
		scheme := schemeOf(slug)
		var tags []string
		tags = append(tags, noise...)
		for _, line := range p.Lines {
			for _, v := range []string{line + ".0", line + ".7"} {
				tags = append(tags, "v"+v, v, "stable-"+v, "version-"+v, "refs/tags/v"+v+"^{}", "v"+v+"-rc1", "0.9."+v)
			}
			tags = append(tags, "version-"+line, "stable-"+line)
		}
		for _, list := range p.Releases {
			for _, v := range list {
				tags = append(tags, "v"+v, v, "stable-"+v, "version-"+v)
			}
		}
		for _, tag := range tags {
			want, wok := legacyLineOfTag(slug, scheme, tag)
			got, gok := lineOfTag(slug, scheme, tag)
			if slug == "linkerd" && strings.HasPrefix(tag, "version-") && dottedLineRE.MatchString(strings.TrimPrefix(tag, "version-")) {
				// The one deliberate change: the opted-in two-part line.
				if !gok || got != strings.TrimPrefix(tag, "version-") {
					t.Errorf("linkerd %q = %q %v", tag, got, gok)
				}
				continue
			}
			if slug == "kubeflow" && wok && !strings.HasPrefix(strings.TrimPrefix(tag, "refs/tags/"), "v") {
				// Deliberate, asserted in
				// TestKubeflowPinDeliberatelyNotReproducedFromBareTags:
				// a bare tag is no longer a line of kubeflow.
				if gok {
					t.Errorf("kubeflow read bare tag %q", tag)
				}
				continue
			}
			if slug == "cluster-autoscaler" {
				continue // reads its own prefix only; covered by TestLineOfTagPrefixGrammars
			}
			if got != want || gok != wok {
				t.Errorf("%s %q = %q %v, was %q %v", slug, tag, got, gok, want, wok)
			}
			checked++
		}
	}
	if checked < 1000 {
		t.Fatalf("only %d readings compared", checked)
	}

	// Rebuild a listing per plain project from its committed releases and
	// lines: the lines come back exactly.
	for slug, p := range canon.Projects {
		if slug == "linkerd" || slug == "cloud-custodian" || slug == "cluster-autoscaler" || schemeOf(slug) != "" || len(p.Lines) == 0 {
			continue
		}
		var b strings.Builder
		for _, line := range p.Lines {
			fmt.Fprintf(&b, "aaaa\trefs/tags/v%s.0\n", line)
			fmt.Fprintf(&b, "aaaa\trefs/tags/v%s.0-rc.1\n", line)
		}
		f, err := LinesFromTags(map[string][]byte{slug: []byte(b.String())}, nil, canon.CapturedOn)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(f.Projects[slug].Lines, p.Lines) {
			t.Errorf("%s: rebuilt lines %v, committed %v", slug, f.Projects[slug].Lines, p.Lines)
		}
	}
}
