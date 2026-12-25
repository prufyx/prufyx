// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

// countedRun is one declared run under --fail-on blocked with the installed
// version rendered twice.
func countedRun(t *testing.T, old, again, next string, more ...string) (int, string) {
	t.Helper()
	args := append([]string{"--old", renderFile(t, "old.yaml", old), "--old-again", renderFile(t, "again.yaml", again),
		"--new", renderFile(t, "new.yaml", next), "--fail-on", "blocked"}, compareDeclared...)
	code, stdout, stderr := compareRun(t, append(args, more...)...)
	return code, stdout + stderr
}

func secretOf(labels, data string) string {
	return "apiVersion: v1\nkind: Secret\nmetadata: {name: s, namespace: shop" + labels + "}\nstringData: {" + data + "}\n"
}

// asList writes one object as the member of a List.
func asList(object string) string {
	return "apiVersion: v1\nkind: List\nitems:\n- " + strings.ReplaceAll(strings.TrimRight(object, "\n"), "\n", "\n  ") + "\n"
}

// A label or an annotation is no change that was compared, and a Secret never
// counts.
func TestCompareMetadataIsNotComparedForTheChange(t *testing.T) {
	switchCompare(t)
	changed := strings.ReplaceAll(nothingCustom, "size: 1", "size: 2")
	chart := func(object, version string) string {
		return strings.Replace(object, "namespace: shop}", "namespace: shop, labels: {helm.sh/chart: web-"+version+"}}", 1)
	}
	labelled := strings.Replace(compareDeployment, "  name: web\n", "  name: web\n  labels: {helm.sh/chart: web-2}\n", 1)
	for name, sides := range map[string][2]string{
		"a new chart label on a workload": {nothingCustom + "---\n" + compareDeployment, changed + "---\n" + labelled},
		"a chart label on a config map":   {nothingCustom + "---\n" + chart(nothingConfig, "1"), changed + "---\n" + chart(nothingConfig, "2")},
		"a new annotation on a config map": {nothingCustom + "---\n" + nothingConfig,
			changed + "---\n" + strings.Replace(nothingConfig, "namespace: shop}", "namespace: shop, annotations: {note: x}}", 1)},
		"a new label on a secret":       {nothingCustom + "---\n" + secretOf("", "p: a"), changed + "---\n" + secretOf(", labels: {tier: web}", "p: a")},
		"a new label on a secret alone": {secretOf("", "p: a"), secretOf(", labels: {tier: web}", "p: a")},
	} {
		if code, out := countedRun(t, sides[0], sides[0], sides[1]); code != ExitUnknown || !strings.Contains(out, "nothing was compared") {
			t.Errorf("%s: %d\n%s", name, code, out)
		}
	}
	// Where nothing but the chart label differs, nothing else was there to
	// compare.
	old := chart(nothingConfig, "1")
	if code, out := countedRun(t, old, old, chart(nothingConfig, "2")); code != ExitOK || strings.Contains(out, "nothing was compared") {
		t.Errorf("a chart label alone: %d\n%s", code, out)
	}
}

// What two renders of the installed version write differently is no change, in
// a Secret too, and a member of a List is read like an object of its own.
func TestCompareSecretMadeAnew(t *testing.T) {
	switchCompare(t)
	one, two, three := secretOf("", "p: aa, q: k"), secretOf("", "p: bb, q: k"), secretOf("", "p: cc, q: k")
	moved := secretOf("", "p: cc, q: other")
	for name, tc := range map[string]struct {
		old, again, next string
		want             int
	}{
		"made anew alone":                  {one, two, three, ExitOK},
		"made anew in a list":              {asList(one), asList(two), asList(three), ExitOK},
		"unchanged in a list":              {asList(one) + "---\n" + nothingConfig, asList(one) + "---\n" + nothingConfig, asList(one) + "---\n" + nothingConfig + "# new\n", ExitOK},
		"changed beside one made anew":     {one, two, moved, ExitUnknown},
		"changed in a list":                {asList(one), asList(one), asList(three), ExitUnknown},
		"changed, both old renders alike":  {one, one, three, ExitUnknown},
		"a key that goes":                  {one, two, secretOf("", "p: cc"), ExitUnknown},
		"a new key":                        {one, two, secretOf("", "p: cc, q: k, r: k"), ExitUnknown},
		"the key made anew goes":           {one, two, secretOf("", "q: k"), ExitUnknown},
		"a key made anew comes":            {secretOf("", "q: k"), two, three, ExitUnknown},
		"an anchored copy that changes": {secretOf(", annotations: {kubectl.kubernetes.io/last-applied-configuration: &a x}", "p: a"),
			secretOf(", annotations: {kubectl.kubernetes.io/last-applied-configuration: &a x}", "p: a"),
			secretOf(", annotations: {kubectl.kubernetes.io/last-applied-configuration: &a y}", "p: a"), ExitUnknown},
		"made anew beside a custom change": {nothingCustom + "---\n" + one, nothingCustom + "---\n" + two, strings.ReplaceAll(nothingCustom, "size: 1", "size: 2") + "---\n" + three, ExitUnknown},
	} {
		if code, out := countedRun(t, tc.old, tc.again, tc.next); code != tc.want {
			t.Errorf("%s: %d, want %d\n%s", name, code, tc.want, out)
		}
	}
}

// A checksum annotation of a Secret made anew differs on every render and is no
// change; each path is judged against the second render by itself.
func TestCompareChecksumMadeAnew(t *testing.T) {
	switchCompare(t)
	workload := func(annotations string) string {
		return strings.Replace(compareDeployment, "    metadata:\n      labels:",
			"    metadata:\n      annotations: {"+annotations+"}\n      labels:", 1)
	}
	render := func(secret, annotations string) string {
		return secretOf("", "p: "+secret) + "---\n" + workload(annotations)
	}
	one := func(sum string) string { return "checksum/secret: " + sum }
	two := func(secret, config string) string { return one(secret) + ", checksum/config: " + config }
	for name, tc := range map[string]struct {
		old, again, next string
		want             int
	}{
		"made anew":                  {render("a", one("a1")), render("b", one("b1")), render("c", one("c1")), ExitOK},
		"changed, old renders alike": {render("a", one("a1")), render("a", one("a1")), render("a", one("c1")), ExitUnknown},
		"another path changes":       {render("a", two("a1", "k1")), render("b", two("b1", "k1")), render("c", two("c1", "k2")), ExitUnknown},
		"the annotation goes":        {render("a", one("a1")), render("b", one("b1")), render("c", ""), ExitUnknown},
		"a new annotation":           {render("a", ""), render("b", one("b1")), render("c", one("c1")), ExitUnknown},
	} {
		if code, out := countedRun(t, tc.old, tc.again, tc.next); code != tc.want {
			t.Errorf("%s: %d, want %d\n%s", name, code, tc.want, out)
		}
	}
}

// A value of a custom resource is not printed, whatever its key is called: the
// path is.
func TestCompareCustomResourceImageIsNotPrinted(t *testing.T) {
	switchCompare(t)
	custom := func(spec string) string {
		return "apiVersion: example.io/v1\nkind: Widget\nmetadata: {name: one, namespace: shop}\nspec: " + spec + "\n"
	}
	for name, tc := range map[string]struct{ spec, path string }{
		"image":      {"{login: {image: WORD:1.0.0}}", "spec.login"},
		"base image": {"{baseImage: registry.example/WORD:1.0.0}", "spec.baseImage"},
		"split":      {"{image: {repository: registry.example/WORD, tag: 1.0.0}}", "spec.image"},
		"moving tag": {"{image: registry.example/WORD:latest, size: N}", "spec.size"},
		"containers": {"{containers: [{name: a, image: registry.example/WORD:1.0.0}]}", "spec.containers"},
	} {
		old := custom(strings.NewReplacer("WORD", "zqxwold", "N", "1").Replace(tc.spec))
		next := custom(strings.NewReplacer("WORD", "zqxwnew", "N", "2", "1.0.0", "2.0.0").Replace(tc.spec))
		for _, format := range []string{"human", "markdown", "json"} {
			code, out := countedRun(t, old, old, next, "--format", format)
			if code != ExitUnknown || strings.Contains(out, "zqxw") || !strings.Contains(out, tc.path) {
				t.Errorf("%s, %s: %d\n%s", name, format, code, out)
			}
		}
	}
}

// An image reference is printed from the image field of a container only.
func TestCompareImageInArgumentsIsNotPrinted(t *testing.T) {
	switchCompare(t)
	workload := func(tag string) string {
		return strings.Replace(wordsWorkload, "WORDS", strings.ReplaceAll(`command: [tool, "--tool-image=registry.example/zqxwcommand:TAG"]
        args: ["--sidecar-image=registry.example/zqxwargument:TAG", "--reloader", "registry.example/zqxwnext:TAG"]
        env: [{name: PROXY_IMAGE, value: "registry.example/zqxwvariable:TAG"}]`, "TAG", tag), 1)
	}
	for _, format := range []string{"human", "markdown", "json"} {
		code, out := countedRun(t, workload("1.0.0"), workload("1.0.0"), workload("2.0.0"), "--format", format)
		if code != ExitOK || strings.Contains(out, "zqxw") {
			t.Errorf("%s: %d\n%s", format, code, out)
		}
		for _, want := range []string{"command changed", "args changed", "env"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: want %q\n%s", format, want, out)
			}
		}
		// The image field of the container is still written.
		if !strings.Contains(out, "registry.example/web:1.0.0") {
			t.Errorf("%s: the image of the container\n%s", format, out)
		}
	}
}
