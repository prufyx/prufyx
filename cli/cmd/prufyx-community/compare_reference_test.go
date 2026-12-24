// SPDX-License-Identifier: AGPL-3.0-only

package main

// Compare from a chart reference, the side of compare: the objects of the two
// folders are paired, each side is rendered from its own chart and its own
// values, a case that cannot be answered is named with the next step, and no
// value is printed. Every name here is made up. Nothing uses the network: a
// chart is handed in as a local package, and helm and kustomize are fakes.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// valuesHelm records, per call, its arguments, the Chart.yaml of the chart it
// was given and the values it was given, and renders objects that hold the
// image tag and the password of those values.
const valuesHelm = `#!/usr/bin/env bash
dir="$(cd "$(dirname "$0")/.." && pwd)"
if [ "$1" = version ]; then echo v3.99.0; exit 0; fi
n=0; while [ -e "$dir/call.$n.args" ]; do n=$((n+1)); done
printf '%s\n' "$@" >"$dir/call.$n.args"
if [ -d "$3" ]; then meta="$(cat "$3/Chart.yaml")"
elif [ -f "$3" ]; then meta="$(tar -xzOf "$3" --wildcards '*/Chart.yaml')"
else meta="$3"; fi
printf '%s\n' "$meta" >"$dir/call.$n.chart"
: >"$dir/call.$n.values"
previous=
for argument in "$@"; do
  [ "$previous" = -f ] && cat "$argument" >>"$dir/call.$n.values"
  previous="$argument"
done
case "$(cat "$dir/helm.mode" 2>/dev/null)" in
  fail) echo 'error: MARKERHELM from a template' >&2; exit 1 ;;
  big) head -c 9000000 /dev/zero | tr '\0' '#'; exit 0 ;;
esac
version="$(printf '%s\n' "$meta" | sed -n 's/^version: *//p')"
tag="$(sed -n 's/^ *tag: *//p' "$dir/call.$n.values" | tail -1 | tr -d '"')"
password="$(sed -n 's/^ *password: *//p' "$dir/call.$n.values" | tail -1 | tr -d '"')"
sum="$(cksum <"$dir/call.$n.values" | cut -d' ' -f1)"
cat <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: rendered, labels: {chart: "$version", sum: "$sum"}}
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers:
        - name: web
          image: example.com/web:${tag:-1.0.0}
          env: [{name: PASSWORD, value: "$password"}]
---
apiVersion: v1
kind: ConfigMap
metadata: {name: web, namespace: rendered}
data: {password: "$password"}
---
apiVersion: v1
kind: Secret
metadata: {name: web, namespace: rendered}
stringData: {password: "$password"}
EOF
`

// folderKustomize records what the folder it builds holds.
const folderKustomize = `#!/usr/bin/env bash
dir="$(cd "$(dirname "$0")/.." && pwd)"
if [ "$1" = version ]; then echo v5.99.0; exit 0; fi
n=0; while [ -e "$dir/build.$n" ]; do n=$((n+1)); done
for file in "$2"/*; do [ -f "$file" ] && /bin/cat "$file"; done >"$dir/build.$n"
sum="$(/usr/bin/cksum <"$dir/build.$n" | /usr/bin/cut -d' ' -f1)"
printf 'apiVersion: v1\nkind: ConfigMap\nmetadata: {name: web, namespace: rendered}\ndata: {sum: "%s"}\n' "$sum"
`

type tree map[string]string

// with is the tree with the files of edits in place of its own; an empty text
// removes a file.
func (t tree) with(edits tree) tree {
	out := tree{}
	for name, text := range t {
		out[name] = text
	}
	for name, text := range edits {
		if text == "" {
			delete(out, name)
		} else {
			out[name] = text
		}
	}
	return out
}

func trees(t *testing.T, before, after tree) change {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses shell scripts as helm")
	}
	dir := t.TempDir()
	c := change{dir: dir, before: filepath.Join(dir, "before"), after: filepath.Join(dir, "after")}
	for name, text := range before {
		writeFile(t, filepath.Join(c.before, name), text, 0o600)
	}
	for name, text := range after {
		writeFile(t, filepath.Join(c.after, name), text, 0o600)
	}
	writeFile(t, filepath.Join(dir, "path", "helm"), valuesHelm, 0o700)
	writeFile(t, filepath.Join(dir, "path", "kustomize"), folderKustomize, 0o700)
	return c
}

// handed writes a chart package and returns its path.
func (c change) handed(t *testing.T, name, version string) string {
	t.Helper()
	var out bytes.Buffer
	zipped := gzip.NewWriter(&out)
	archive := tar.NewWriter(zipped)
	for _, file := range [][2]string{
		{"Chart.yaml", "apiVersion: v2\nname: " + name + "\nversion: " + version + "\n"},
		{"values.yaml", "replicaCount: 1\n"},
		{"templates/deployment.yaml", "# made up\n"},
	} {
		if err := archive.WriteHeader(&tar.Header{Name: name + "/" + file[0], Mode: 0o600, Size: int64(len(file[1])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(file[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zipped.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(c.dir, "charts", name+"-"+version+".tgz")
	writeFile(t, path, out.String(), 0o600)
	return path
}

func (c change) pair(t *testing.T, name, old, next string) []string {
	t.Helper()
	return []string{"--old-chart", c.handed(t, name, old), "--new-chart", c.handed(t, name, next)}
}

func digestOf(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func first(text string) string {
	line, _, _ := strings.Cut(text, "\n")
	return line
}

// answer runs compare and requires the exit code and the texts of the report.
func (c change) answer(t *testing.T, args []string, code int, wants ...string) (string, string) {
	t.Helper()
	report, note, got := c.check(t, args...)
	if got != code {
		t.Fatalf("exit %d, want %d; stderr %q; report starts %q", got, code, first(note), first(report))
	}
	for _, want := range wants {
		if !strings.Contains(report, want) {
			t.Errorf("report lacks %q; it starts %q", want, first(report))
		}
	}
	return report, note
}

func (c change) helmCalls() int {
	found, _ := filepath.Glob(filepath.Join(c.dir, "call.*.args"))
	return len(found)
}

func (c change) builds() int {
	found, _ := filepath.Glob(filepath.Join(c.dir, "build.*"))
	return len(found)
}

func (c change) nothingRan(t *testing.T) {
	t.Helper()
	if c.helmCalls() != 0 || c.builds() != 0 {
		t.Errorf("programs ran: helm %d, kustomize %d", c.helmCalls(), c.builds())
	}
}

// side is what one side of a step has to be rendered from.
type side struct {
	version string
	values  []string
}

// rendered requires four helm calls, the before side twice and then the after
// side twice, each from a local package of its version with its own values and
// none of the other side.
func (c change) rendered(t *testing.T, before, after side) {
	t.Helper()
	if c.helmCalls() != 4 {
		t.Fatalf("helm calls: %d, want 4", c.helmCalls())
	}
	for i := 0; i < 4; i++ {
		read := func(what string) string {
			raw, err := os.ReadFile(filepath.Join(c.dir, fmt.Sprintf("call.%d.%s", i, what)))
			if err != nil {
				t.Fatal(err)
			}
			return string(raw)
		}
		own, other := before, after
		if i > 1 {
			own, other = after, before
		}
		if arguments := read("args"); strings.Contains(arguments, "--repo\n") || strings.Contains(arguments, "https://") || strings.Contains(arguments, "oci://") {
			t.Errorf("call %d asks helm for an address: %q", i, arguments)
		}
		if chart := read("chart"); !strings.Contains(chart, "version: "+own.version) {
			t.Errorf("call %d: chart %q, want version %s", i, chart, own.version)
		}
		values := read("values")
		for _, want := range own.values {
			if !strings.Contains(values, want) {
				t.Errorf("call %d lacks the value %q: %q", i, want, values)
			}
		}
		for _, unwanted := range other.values {
			if !slicesHas(own.values, unwanted) && strings.Contains(values, unwanted) {
				t.Errorf("call %d holds a value of the other side %q: %q", i, unwanted, values)
			}
		}
	}
}

func slicesHas(list []string, one string) bool {
	for _, entry := range list {
		if entry == one {
			return true
		}
	}
	return false
}

const demoRepository = "apiVersion: source.toolkit.fluxcd.io/v1\nkind: HelmRepository\nmetadata: {name: demo, namespace: prod}\nspec: {url: https://charts.example.org}\n"

// demoRelease is a HelmRelease prod/name of demo-chart; rest is the lines of
// spec after the chart, indented by two.
func demoRelease(name, version, rest string) string {
	return "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata: {name: " + name + ", namespace: prod}\nspec:\n" +
		"  chart:\n    spec:\n      chart: demo-chart\n      version: \"" + version + "\"\n      sourceRef: {kind: HelmRepository, name: demo}\n" + rest
}

func flux(version, rest string) tree {
	return tree{"apps/demo/repository.yaml": demoRepository, "apps/demo/release.yaml": demoRelease("web", version, rest)}
}

func inline(colour string) string {
	return "  values:\n    colour: " + colour + "\n"
}

const fromMap = "  valuesFrom:\n    - {kind: ConfigMap, name: web-values}\n"

func valuesMap(text string) string {
	return "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: web-values, namespace: prod}\ndata:\n  values.yaml: |\n    " +
		strings.ReplaceAll(text, "\n", "\n    ") + "\n"
}

func fluxMap(text string) tree {
	return flux("6.5.0", fromMap).with(tree{"apps/demo/values-map.yaml": valuesMap(text)})
}

func application(name, address, version, rest string) string {
	return "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata: {name: " + name + ", namespace: argocd}\nspec:\n" +
		"  destination: {namespace: prod, server: https://kubernetes.default.svc}\n  sources:\n" +
		"    - repoURL: " + address + "\n      chart: demo-chart\n      targetRevision: " + version + "\n" +
		"      helm:\n        releaseName: " + name + "\n        valueFiles: [$values/values/demo.yaml]\n" + rest +
		"    - repoURL: " + projectURL + "\n      targetRevision: main\n      ref: values\n"
}

func argo(version, colour string) tree {
	return tree{"apps/web.yaml": application("web", "https://charts.example.org", version, ""), "values/demo.yaml": "colour: " + colour + "\n"}
}

func argoArgs() []string {
	return []string{"--to", "kubernetes=1.34.0", "--repository-url", projectURL, "--branch", "main"}
}

func umbrella(version, colour string) tree {
	return tree{
		"charts/umbrella/Chart.yaml": "apiVersion: v2\nname: umbrella\nversion: 0.1.0\ndependencies:\n  - name: demo-chart\n    version: " +
			version + "\n    repository: https://charts.example.org\n",
		"charts/umbrella/values.yaml": "demo-chart:\n  colour: " + colour + "\nother:\n  colour: not-of-the-dependency\n",
	}
}

func ociTree(tag string) tree {
	return tree{
		"sources/demo.yaml": "apiVersion: source.toolkit.fluxcd.io/v1beta2\nkind: OCIRepository\nmetadata: {name: demo-oci, namespace: prod}\nspec:\n  url: oci://charts.example.org/demo/demo-chart\n  ref: {tag: " + tag + "}\n",
		"apps/release.yaml": "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata: {name: web, namespace: prod}\nspec:\n  chartRef: {kind: OCIRepository, name: demo-oci}\n" + inline("plain"),
	}
}

func notFetched(steps string) []string {
	return []string{steps + " compared", "the chart was not fetched", "run prufyx compare fetch, or give --old-chart and --new-chart"}
}

// Design cases 2, 3, 4, 5, 8 and 20: whatever the render reads makes a step,
// also when the release object itself is untouched. With no lock and no handed
// chart the step is named and not fetched, and no program runs.
func TestReferenceChangeOfInputsIsOneStep(t *testing.T) {
	for _, one := range []struct {
		name          string
		before, after tree
		args          []string
		want          []string
	}{
		{"chart version", flux("6.5.0", ""), flux("6.6.0", ""), declared(),
			[]string{"step 1 of 1: Flux HelmRelease prod/web, chart demo-chart from https://charts.example.org, 6.5.0 -> 6.6.0"}},
		{"inline values only", flux("6.5.0", inline("blue")), flux("6.5.0", inline("green")), declared(),
			[]string{"step 1 of 1: Flux HelmRelease prod/web, chart demo-chart 6.5.0 (same before and after)", "values differ at: colour (values are not printed)"}},
		{"values file only", argo("6.5.0", "blue"), argo("6.5.0", "green"), argoArgs(),
			[]string{"step 1 of 1: Argo CD Application", "chart demo-chart 6.5.0 (same before and after)", "values differ at: colour (values are not printed)"}},
		{"ConfigMap only", fluxMap("colour: blue"), fluxMap("colour: green"), declared(),
			[]string{"step 1 of 1: Flux HelmRelease prod/web", "values before: ConfigMap prod/web-values", "values differ at: colour (values are not printed)"}},
		{"OCIRepository tag only", ociTree("6.5.0"), ociTree("6.6.0"), declared(),
			[]string{"step 1 of 1: ", "prod/web", "demo-chart", "6.5.0 -> 6.6.0"}},
		{"dependency and its values", umbrella("6.5.0", "blue"), umbrella("6.6.0", "green"), declared(),
			[]string{"step 1 of 1: ", "demo-chart", "6.5.0 -> 6.6.0", "values differ at: colour (values are not printed)"}},
		{"parent values only", umbrella("6.5.0", "blue"), umbrella("6.5.0", "green"), declared(),
			[]string{"step 1 of 1: ", "chart demo-chart 6.5.0 (same before and after)"}},
	} {
		t.Run(one.name, func(t *testing.T) {
			c := trees(t, one.before, one.after)
			c.answer(t, one.args, 11, append(notFetched("0 of 1 step"), one.want...)...)
			c.nothingRan(t)
			empty := filepath.Join(c.dir, "no-lock")
			if err := os.Mkdir(empty, 0o700); err != nil {
				t.Fatal(err)
			}
			c.answer(t, append(one.args, "--charts", empty), 11, "0 of 1 step compared")
			c.nothingRan(t)
		})
	}
}

// Design cases 1 to 5 and 8: each side is rendered from its own chart and its
// own values.
func TestReferenceEachSideItsOwnChartAndValues(t *testing.T) {
	for _, one := range []struct {
		name          string
		before, after tree
		args          []string
		old, next     side
		differ        string
	}{
		{"HelmRelease chart and values", flux("6.5.0", inline("blue")), flux("6.6.0", inline("green")), declared(),
			side{"6.5.0", []string{"colour: blue"}}, side{"6.6.0", []string{"colour: green"}}, "colour"},
		{"image tag in inline values", flux("6.5.0", "  values:\n    image:\n      tag: \"2.1.0\"\n"), flux("6.5.0", "  values:\n    image:\n      tag: \"2.2.0\"\n"), declared(),
			side{"6.5.0", []string{"2.1.0"}}, side{"6.5.0", []string{"2.2.0"}}, "image.tag"},
		{"Argo CD values file", argo("6.5.0", "blue"), argo("6.5.0", "green"), argoArgs(),
			side{"6.5.0", []string{"colour: blue"}}, side{"6.5.0", []string{"colour: green"}}, "colour"},
		{"ConfigMap", fluxMap("colour: blue"), fluxMap("colour: green"), declared(),
			side{"6.5.0", []string{"colour: blue"}}, side{"6.5.0", []string{"colour: green"}}, "colour"},
		{"OCIRepository tag", ociTree("6.5.0"), ociTree("6.6.0"), declared(),
			side{"6.5.0", []string{"colour: plain"}}, side{"6.6.0", []string{"colour: plain"}}, ""},
		{"dependency and its values", umbrella("6.5.0", "blue"), umbrella("6.6.0", "green"), declared(),
			side{"6.5.0", []string{"colour: blue"}}, side{"6.6.0", []string{"colour: green"}}, "colour"},
	} {
		t.Run(one.name, func(t *testing.T) {
			c := trees(t, one.before, one.after)
			charts := c.pair(t, "demo-chart", one.old.version, one.next.version)
			wants := []string{"1 of 1 step compared", "What was rendered, with helm v3.99.0",
				"chart before: " + digestOf(t, charts[1]) + ", handed in by you; not checked against the repository",
				"chart after: " + digestOf(t, charts[3]) + ", handed in by you; not checked against the repository"}
			if one.differ != "" {
				wants = append(wants, "values differ at: "+one.differ+" (values are not printed)")
			}
			report, note := c.answer(t, append(one.args, charts...), 11, wants...)
			c.rendered(t, one.old, one.next)
			c.noTraces(t, report, note)
			if strings.Contains(report+note, "not-of-the-dependency") || strings.Contains(report, "colour: ") {
				t.Errorf("a value is printed:\n%s", report)
			}
		})
	}
}

// Design case 6, without charts: three releases are three steps, each named.
func TestReferenceThreeApplicationsAreThreeSteps(t *testing.T) {
	make3 := func(version string) tree {
		out := tree{"values/demo.yaml": "colour: blue\n"}
		for _, name := range []string{"one", "two", "three"} {
			out["apps/"+name+".yaml"] = application(name, "https://charts.example.org", version, "")
		}
		return out
	}
	c := trees(t, make3("6.5.0"), make3("6.6.0"))
	report, _ := c.answer(t, argoArgs(), 11, append(notFetched("0 of 3 steps"), "step 1 of 3: ", "step 2 of 3: ", "step 3 of 3: ")...)
	for _, name := range []string{"one", "two", "three"} {
		if !strings.Contains(report, "argocd/"+name) {
			t.Errorf("the report does not name argocd/%s", name)
		}
	}
	c.nothingRan(t)
}

// Design case 7: an address only the after folder names is refused.
func TestReferenceNewAddressInAfter(t *testing.T) {
	after := argo("6.5.0", "blue").with(tree{"apps/web.yaml": application("web", "https://other.example.org", "6.5.0", "")})
	c := trees(t, argo("6.5.0", "blue"), after)
	c.answer(t, argoArgs(), 11, "0 of 1 step compared", "the after folder names an address that the before folder does not", "read the address, then pass --allow-source")
	c.nothingRan(t)
}

// Design case 9: a source object or ConfigMap that is not in the folders is
// named.
func TestReferenceMissingObjectIsNamed(t *testing.T) {
	t.Run("repository", func(t *testing.T) {
		gone := tree{"apps/demo/repository.yaml": ""}
		c := trees(t, flux("6.5.0", "").with(gone), flux("6.6.0", "").with(gone))
		c.answer(t, declared(), 11, "0 of 1 step compared", "the source object HelmRepository demo is not in the folder",
			"add its file to both folders, or give --old-chart and --new-chart")
		c.nothingRan(t)
	})
	t.Run("ConfigMap", func(t *testing.T) {
		c := trees(t, flux("6.5.0", fromMap), flux("6.6.0", fromMap))
		c.answer(t, declared(), 11, "0 of 1 step compared", "the ConfigMap web-values is not in the folder", "add its manifest to both folders")
		c.nothingRan(t)
	})
}

// Design case 10: values of a Secret are refused and never printed.
func TestReferenceSecretValuesRefused(t *testing.T) {
	rest := "  valuesFrom:\n    - {kind: Secret, name: web-secret}\n"
	secret := tree{"apps/demo/secret.yaml": "apiVersion: v1\nkind: Secret\nmetadata: {name: web-secret, namespace: prod}\nstringData:\n  values.yaml: 'password: MARKERSECRET'\n"}
	c := trees(t, flux("6.5.0", rest).with(secret), flux("6.6.0", rest).with(secret))
	for _, format := range []string{"text", "markdown", "json"} {
		report, note := c.answer(t, append(declared(), "--format", format), 11, "values come from a cluster object")
		if strings.Contains(report+note, "MARKER") {
			t.Errorf("%s prints the Secret:\n%s%s", format, report, note)
		}
	}
	c.answer(t, declared(), 11, "0 of 1 step compared", "step 1 of 1: Flux HelmRelease prod/web")
	c.nothingRan(t)
}

// Design case 11: what only the after folder adds and cannot be read refuses
// the step.
func TestReferenceAfterSideAddsUnreadInput(t *testing.T) {
	for _, one := range []struct {
		name          string
		before, after tree
		args          []string
		reason        string
	}{
		{"parameters", argo("6.5.0", "blue"),
			argo("6.5.0", "blue").with(tree{"apps/web.yaml": application("web", "https://charts.example.org", "6.5.0", "        parameters:\n          - {name: password, value: MARKERPARAMETER}\n")}),
			argoArgs(), "the application sets chart parameters, which the renderer does not pass on"},
		{"valuesFiles", flux("6.5.0", ""),
			flux("6.5.0", "").with(tree{"apps/demo/release.yaml": strings.Replace(demoRelease("web", "6.5.0", ""), "      chart: demo-chart\n", "      chart: demo-chart\n      valuesFiles: [values-prod.yaml]\n", 1)}),
			declared(), "the release takes values files from inside the chart"},
		{"secretRef", flux("6.5.0", ""),
			flux("6.5.0", "").with(tree{"apps/demo/repository.yaml": strings.Replace(demoRepository, "spec: {url:", "spec: {secretRef: {name: repo-login}, url:", 1)}),
			declared(), "the chart repository is private"},
	} {
		t.Run(one.name, func(t *testing.T) {
			c := trees(t, one.before, one.after)
			report, note := c.answer(t, one.args, 11, "0 of 1 step compared", one.reason)
			if strings.Contains(report+note, "MARKER") {
				t.Errorf("a value is printed:\n%s%s", report, note)
			}
			c.nothingRan(t)
		})
	}
}

// Design case 12: two objects of one identity that no path tells apart are
// named and not compared.
func TestReferenceTwoObjectsOfOneIdentity(t *testing.T) {
	twice := func(version string) tree {
		return tree{"apps/demo/repository.yaml": demoRepository,
			"apps/demo/release.yaml": demoRelease("web", version, inline("blue")) + "---\n" + demoRelease("web", version, inline("green"))}
	}
	c := trees(t, twice("6.5.0"), twice("6.6.0"))
	c.answer(t, declared(), 11, "two objects are HelmRelease prod/web", "compare your own renders with prufyx compare")
	c.nothingRan(t)
}

// Two objects of one identity in two files are paired by path.
func TestReferenceOneIdentityInTwoFilesPairsByPath(t *testing.T) {
	two := func(version string) tree {
		return tree{"apps/demo/repository.yaml": demoRepository,
			"clusters/a/release.yaml": demoRelease("web", version, inline("blue")),
			"clusters/b/release.yaml": demoRelease("web", version, inline("green"))}
	}
	c := trees(t, two("6.5.0"), two("6.6.0"))
	c.answer(t, declared(), 11, append(notFetched("0 of 2 steps"), "step 1 of 2: ", "step 2 of 2: ", "clusters/a/release.yaml", "clusters/b/release.yaml")...)
	c.nothingRan(t)
}

// Design case 13: a release on one side only is named and the run is not 0.
func TestReferenceReleaseOnOneSide(t *testing.T) {
	extra := tree{"apps/demo/old.yaml": demoRelease("old", "6.5.0", "")}
	for _, one := range []struct {
		name          string
		before, after tree
		want          []string
	}{
		{"removed", flux("6.5.0", "").with(extra), flux("6.5.0", ""), []string{"not compared: HelmRelease prod/old is only in the before folder"}},
		{"added", flux("6.5.0", ""), flux("6.5.0", "").with(extra), []string{"HelmRelease prod/old", "only in the after folder"}},
	} {
		t.Run(one.name, func(t *testing.T) {
			c := trees(t, one.before, one.after)
			c.answer(t, declared(), 11, one.want...)
			c.answer(t, append(declared(), "--fail-on", "blocked"), 11, one.want...)
			c.nothingRan(t)
		})
	}
}

// Design case 14: eight steps are listed; nine give no comparison.
func TestReferenceAtMostEightSteps(t *testing.T) {
	many := func(count int, version string) tree {
		out := tree{"apps/demo/repository.yaml": demoRepository}
		for i := 1; i <= count; i++ {
			out[fmt.Sprintf("apps/demo/release-%d.yaml", i)] = demoRelease(fmt.Sprintf("web-%d", i), version, "")
		}
		return out
	}
	eight := trees(t, many(8, "6.5.0"), many(8, "6.6.0"))
	eight.answer(t, declared(), 11, "0 of 8 steps compared", "step 8 of 8: ")
	eight.nothingRan(t)
	nine := trees(t, many(9, "6.5.0"), many(9, "6.6.0"))
	report, _ := nine.answer(t, declared(), 11)
	if strings.Contains(report, "step 9 of 9") || strings.Contains(report, "steps compared") && !strings.Contains(report, "0 of 9 steps compared") {
		t.Errorf("nine steps:\n%s", report)
	}
	if !regexp.MustCompile(`\b8 steps\b`).MatchString(report) {
		t.Errorf("nine steps: the report does not say the bound of 8 steps; it starts %q", first(report))
	}
	nine.nothingRan(t)
}

func overlay(api, proxy, replicas string) tree {
	return tree{
		"apps/web/kustomization.yaml": "resources: [deployment.yaml]\nimages:\n  - {name: example.com/api, newTag: " + api + "}\n  - {name: example.com/proxy, newTag: " + proxy + "}\npatches:\n  - path: patch.yaml\n",
		"apps/web/deployment.yaml":    "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web}\nspec:\n  selector: {matchLabels: {app: web}}\n  template:\n    metadata: {labels: {app: web}}\n    spec:\n      containers:\n        - {name: api, image: example.com/api}\n        - {name: proxy, image: example.com/proxy}\n",
		"apps/web/patch.yaml":         "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web}\nspec: {replicas: " + replicas + "}\n",
	}
}

// Design case 15: each side of a kustomization is built from its own folder.
func TestReferenceKustomizePerSide(t *testing.T) {
	t.Run("two tags and a patch", func(t *testing.T) {
		c := trees(t, overlay("1.0.0", "2.0.0", "2"), overlay("1.1.0", "2.1.0", "3"))
		c.answer(t, declared(), 11, "1 of 1 step compared")
		if c.builds() != 4 {
			t.Fatalf("builds: %d, want 4", c.builds())
		}
		for i := 0; i < 4; i++ {
			raw, _ := os.ReadFile(filepath.Join(c.dir, fmt.Sprintf("build.%d", i)))
			own, other := []string{"1.0.0", "2.0.0", "replicas: 2"}, []string{"1.1.0", "2.1.0", "replicas: 3"}
			if i > 1 {
				own, other = other, own
			}
			for n := range own {
				if !bytes.Contains(raw, []byte(own[n])) || bytes.Contains(raw, []byte(other[n])) {
					t.Errorf("build %d: want %q and not %q in\n%s", i, own[n], other[n], raw)
				}
			}
		}
	})
	for name, line := range map[string]string{
		"remote base": "resources: [deployment.yaml, \"https://github.com/example-org/base//app?ref=v1.0.0\"]\n",
		"helmCharts":  "resources: [deployment.yaml]\nhelmCharts:\n  - {name: demo-chart, repo: https://charts.example.org, version: 6.5.0}\n",
	} {
		t.Run("after side with "+name, func(t *testing.T) {
			before := overlay("1.0.0", "2.0.0", "2")
			after := overlay("1.1.0", "2.0.0", "2")
			after["apps/web/kustomization.yaml"] = strings.Replace(after["apps/web/kustomization.yaml"], "resources: [deployment.yaml]\n", line, 1)
			c := trees(t, before, after)
			c.answer(t, declared(), 11, "0 of 1 step compared")
			c.nothingRan(t)
		})
	}
}

// Design case 16: no value of an inline block, a values object, a ConfigMap, a
// rendered env value, a Secret or a message of helm is printed.
func TestReferenceNoValueIsPrinted(t *testing.T) {
	password := func(word string) string { return "  values:\n    password: " + word + "\n" }
	object := func(word string) tree {
		return argo("6.5.0", "blue").with(tree{"apps/web.yaml": application("web", "https://charts.example.org", "6.5.0", "        valuesObject:\n          password: "+word+"\n")})
	}
	for _, one := range []struct {
		name          string
		before, after tree
		args          []string
	}{
		{"inline", flux("6.5.0", password("MARKEROLD")), flux("6.5.0", password("MARKERNEW")), declared()},
		{"values object", object("MARKEROLD"), object("MARKERNEW"), argoArgs()},
		{"ConfigMap", fluxMap("password: MARKEROLD"), fluxMap("password: MARKERNEW"), declared()},
	} {
		t.Run(one.name, func(t *testing.T) {
			c := trees(t, one.before, one.after)
			args := append(one.args, c.pair(t, "demo-chart", "6.5.0", "6.5.0")...)
			for _, format := range []string{"text", "markdown", "json"} {
				wants := []string{"password"}
				if format != "json" {
					wants = append(wants, "1 of 1 step compared", "values differ at: password (values are not printed)")
				}
				report, note := c.answer(t, append(args, "--format", format), 11, wants...)
				if strings.Contains(report+note, "MARKER") {
					t.Errorf("%s prints a value:\n%s%s", format, report, note)
				}
			}
			// The values did reach helm, so their absence above says something.
			raw, _ := os.ReadFile(filepath.Join(c.dir, "call.2.values"))
			if !bytes.Contains(raw, []byte("MARKERNEW")) {
				t.Errorf("the new value did not reach helm: %q", raw)
			}
		})
	}
	t.Run("helm error", func(t *testing.T) {
		c := trees(t, flux("6.5.0", password("MARKEROLD")), flux("6.6.0", password("MARKERNEW")))
		writeFile(t, filepath.Join(c.dir, "helm.mode"), "fail", 0o600)
		report, note := c.answer(t, append(declared(), c.pair(t, "demo-chart", "6.5.0", "6.6.0")...), 11, "0 of 1 step compared", "helm could not render")
		if strings.Contains(report+note, "MARKER") {
			t.Errorf("a value is printed:\n%s%s", report, note)
		}
	})
}

// Design case 17: with --redact no chart, address, release, namespace, object,
// file, values key or version is printed.
func TestReferenceRedact(t *testing.T) {
	names := []string{"demo-chart", "charts.example.org", "demo-web", "demo-space", "demo-settings", "demoKnob", "release.yaml", "apps/demo", "6.5.0", "6.6.0"}
	made := func(version, word string) tree {
		release := demoRelease("demo-web", version, "  valuesFrom:\n    - {kind: ConfigMap, name: demo-settings}\n")
		return tree{
			"apps/demo/repository.yaml": strings.Replace(demoRepository, "namespace: prod", "namespace: demo-space", 1),
			"apps/demo/release.yaml":    strings.Replace(release, "namespace: prod", "namespace: demo-space", 1),
			"apps/demo/settings.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: demo-settings, namespace: demo-space}\ndata:\n  values.yaml: |\n    demoKnob: " +
				word + "\n",
		}
	}
	check := func(t *testing.T, c change, args []string, wants ...string) {
		t.Helper()
		for _, format := range []string{"text", "markdown", "json"} {
			var asked []string
			if format != "json" {
				asked = wants
			}
			report, note := c.answer(t, append(args, "--redact", "--format", format), 11, asked...)
			for _, name := range names {
				if strings.Contains(report+note, name) {
					t.Errorf("%s holds %q:\n%s%s", format, name, report, note)
				}
			}
		}
	}
	t.Run("compared", func(t *testing.T) {
		c := trees(t, made("6.5.0", "blue"), made("6.6.0", "green"))
		check(t, c, append(declared(), c.pair(t, "demo-chart", "6.5.0", "6.6.0")...), "1 of 1 step compared")
	})
	t.Run("refused", func(t *testing.T) {
		gone := tree{"apps/demo/repository.yaml": ""}
		c := trees(t, made("6.5.0", "blue").with(gone), made("6.6.0", "green").with(gone))
		check(t, c, declared(), "0 of 1 step compared")
	})
}

// Design cases 18 and 19, one step: a render that fails or is over the bound is
// said, and --fail-on blocked does not lower it.
func TestReferenceRenderFailsOrIsTooLarge(t *testing.T) {
	for mode, want := range map[string]string{
		"fail": "helm could not render",
		"big":  "the render is larger than compare reads",
	} {
		t.Run(mode, func(t *testing.T) {
			c := trees(t, flux("6.5.0", ""), flux("6.6.0", ""))
			writeFile(t, filepath.Join(c.dir, "helm.mode"), mode, 0o600)
			args := append(declared(), c.pair(t, "demo-chart", "6.5.0", "6.6.0")...)
			c.answer(t, append(args, "--fail-on", "blocked"), 11, "0 of 1 step compared", want)
		})
	}
}

// A handed chart is the chart and version of its side, or it is not rendered.
func TestReferenceHandedChartOfAnotherName(t *testing.T) {
	for _, one := range []struct{ name, chart, version, want string }{
		{"another chart", "other-chart", "6.6.0", "the handed chart is not demo-chart 6.6.0"},
		{"another version", "demo-chart", "6.7.0", "the handed chart is not demo-chart 6.6.0"},
	} {
		t.Run(one.name, func(t *testing.T) {
			c := trees(t, flux("6.5.0", ""), flux("6.6.0", ""))
			args := append(declared(), "--old-chart", c.handed(t, "demo-chart", "6.5.0"), "--new-chart", c.handed(t, one.chart, one.version))
			c.answer(t, args, 11, "0 of 1 step compared", one.want, "give the package of that chart and version")
			c.nothingRan(t)
		})
	}
}

// Handed charts serve exactly one step.
func TestReferenceHandedChartsAndTwoSteps(t *testing.T) {
	two := func(version string) tree {
		return flux(version, "").with(tree{"apps/demo/second.yaml": demoRelease("second", version, "")})
	}
	c := trees(t, two("6.5.0"), two("6.6.0"))
	c.answer(t, append(declared(), c.pair(t, "demo-chart", "6.5.0", "6.6.0")...), 11, "0 of 2 steps compared", "prod/web", "prod/second")
	c.nothingRan(t)
}

// The handed charts belong to the folder form and come as a pair.
func TestReferenceChartFlags(t *testing.T) {
	c := trees(t, flux("6.5.0", ""), flux("6.6.0", ""))
	for _, flag := range []string{"--old-chart", "--new-chart", "--charts"} {
		out, note, code := runArgs("compare", "--old", "a", "--new", "b", flag, "hunter2secret")
		if code != 2 || out != "" || !strings.Contains(note, "cannot be mixed") || !strings.Contains(note, flag+" ") || strings.Contains(note, "hunter2secret") {
			t.Errorf("%s with the renders: %d %q %q", flag, code, out, note)
		}
	}
	for _, one := range [][2]string{{"--old-chart", "--new-chart"}, {"--new-chart", "--old-chart"}} {
		out, note := c.answer(t, append(declared(), one[0], c.handed(t, "demo-chart", "6.5.0")), 2)
		if out != "" || !strings.Contains(note, one[1]) {
			t.Errorf("%s alone: %q %q", one[0], out, note)
		}
	}
	c.nothingRan(t)
}

// A field the reader does not know that differs is said to be not applied.
func TestReferenceFieldNotApplied(t *testing.T) {
	c := trees(t, flux("6.5.0", ""), flux("6.6.0", "  commonMetadata:\n    labels: {team: MARKERLABEL}\n"))
	report, note := c.answer(t, append(declared(), c.pair(t, "demo-chart", "6.5.0", "6.6.0")...), 11,
		"1 of 1 step compared", "changed in the object and not applied to the renders: spec.commonMetadata")
	if strings.Contains(report+note, "MARKER") {
		t.Errorf("a value is printed:\n%s%s", report, note)
	}
}
