// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

const openingStart = "With your files "

// opening runs compare over old, a second render of it and next, with every
// declaration, and returns the first line, the whole text and the exit code.
func opening(t *testing.T, old, next string, extra ...string) (string, string, int) {
	t.Helper()
	args := stepArgs(t, old, next, append([]string{"--renders-include-crds"}, extra...)...)
	code, stdout, stderr := compareRun(t, args...)
	if stdout == "" {
		t.Fatalf("%d %q", code, stderr)
	}
	first, _, _ := strings.Cut(stdout, "\n")
	return first, stdout, code
}

var onlyWord = regexp.MustCompile(`(?i)\bonly\b`)

func webImage(tag string) string {
	return strings.Replace(compareDeployment, "web:1.0.0", "web:"+tag, 1)
}

// labelled is a ConfigMap with a chart label and a checksum annotation.
func labelled(name, chart, sum, data string) string {
	return "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: " + name + "\n  namespace: shop\n  labels:\n    helm.sh/chart: web-" + chart +
		"\n  annotations:\n    checksum/config: \"" + sum + "\"\ndata:\n  k: " + data + "\n"
}

func TestCompareOpensWithWhatChanges(t *testing.T) {
	switchCompare(t)
	old := compareDeployment + labelled("a", "1", "x", "v") + labelled("b", "1", "x", "v")
	next := webImage("2.0.0") + labelled("a", "2", "y", "v") + labelled("b", "2", "y", "v")
	first, stdout, code := opening(t, old, next)
	const want = "With your files this step changes only: image registry.example/web:1.0.0 becomes registry.example/web:2.0.0; " +
		"chart labels and checksum annotations in 2 objects."
	lines := strings.Split(stdout, "\n")
	if code != ExitUnknown || first != want || !strings.HasPrefix(lines[1], "UNKNOWN:") || !strings.HasPrefix(lines[2], "Checks done: ") {
		t.Fatalf("%d\n%s", code, stdout)
	}
	checked, not := strings.Index(stdout, "\nChecked: "), strings.Index(stdout, "\nNot checked: ")
	if checked < 0 || not < checked {
		t.Errorf("order:\n%s", stdout)
	}
	// JSON and Markdown carry the same sentence, the first one first.
	_, report, _ := compareForm(t, stepArgs(t, old, next, "--renders-include-crds")...)
	var held struct {
		Opening string `json:"opening"`
		Verdict string `json:"verdict"`
	}
	_, raw, _ := compareRun(t, stepArgs(t, old, next, "--renders-include-crds", "--format", "json")...)
	if err := json.Unmarshal([]byte(raw), &held); err != nil || held.Opening != want || held.Verdict != "UNKNOWN" || report.Verdict != "UNKNOWN" {
		t.Errorf("%v\n%s", err, raw)
	}
	_, markdown, _ := compareRun(t, stepArgs(t, old, next, "--renders-include-crds", "--format", "markdown")...)
	if !strings.HasPrefix(markdown, "# "+want+"\n") {
		t.Errorf("markdown:\n%s", markdown)
	}
	// Redacted, no image and no name is shown.
	first, _, _ = opening(t, old, next, "--redact")
	if !strings.HasPrefix(first, openingStart+"this step changes only: image ") || strings.Contains(first, "registry.example") {
		t.Errorf("redacted: %s", first)
	}
	// The same pair of images in two containers is named once, with the count.
	twice := func(tag string) string {
		return webImage(tag) + "      - name: second\n        image: registry.example/web:" + tag + "\n"
	}
	first, _, _ = opening(t, twice("1.0.0"), twice("2.0.0"))
	if strings.Count(first, "registry.example/web:2.0.0") != 1 || !strings.Contains(first, "(2 containers)") {
		t.Errorf("twice: %s", first)
	}
	// Nothing differs but a comment.
	first, _, _ = opening(t, compareDeployment, compareDeployment+"# new\n")
	if first != "With your files no object differs between the two sides." {
		t.Errorf("same: %s", first)
	}
	// A BLOCKED step keeps its verdict and exit code.
	first, stdout, code = opening(t, compareDeployment, compareChanged(), "--cluster-matches-old")
	if code != ExitBlocked || !strings.HasPrefix(first, openingStart) || onlyWord.MatchString(first) || !strings.Contains(stdout, "\nBLOCKED: ") {
		t.Errorf("blocked: %d\n%s", code, stdout)
	}
}

// Each of these has a difference the named list does not hold, or something that
// was not seen: the word "only" is not written.
func TestCompareOpeningWithoutOnly(t *testing.T) {
	switchCompare(t)
	image := webImage("2.0.0")
	configMap := func(value string) string {
		return "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\n  namespace: shop\ndata:\n  k: " + value + "\n"
	}
	secret := func(value string) string {
		return "---\napiVersion: v1\nkind: Secret\nmetadata:\n  name: s\n  namespace: shop\ndata:\n  k: " + value + "\n"
	}
	gizmo := func(image string) string { return customResource("Gizmo", "one", "  image: "+image+"\n") }
	monitor := func(version string) string {
		return "---\napiVersion: monitoring.coreos.com/v1\nkind: ServiceMonitor\nmetadata:\n  name: m\n  namespace: shop\nspec:\n  selector:\n    matchLabels:\n      version: \"" + version + "\"\n"
	}
	teamLabel := func(value string) string {
		return "---\napiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: sa\n  namespace: shop\n  labels:\n    team: " + value + "\n"
	}
	sidecar := "      - name: second\n        image: registry.example/second:1.0.0\n"
	for name, tc := range map[string]struct {
		old, next, want string
		extra           []string
	}{
		"data":            {compareDeployment + configMap("a"), image + configMap("b"), "other changes in 1 object (ConfigMap shop/c)", nil},
		"added":           {compareDeployment, image + configMap("a"), "1 new object (ConfigMap shop/c)", nil},
		"removed":         {compareDeployment + configMap("a"), image, "1 object gone (ConfigMap shop/c)", nil},
		"new container":   {compareDeployment, image + sidecar, "other changes in 1 object (Deployment shop/web)", nil},
		"argument":        {compareDeployment, strings.Replace(image, "VALUE-FROM-THE-USER", "OTHER", 1), "other changes in 1 object", nil},
		"other label":     {compareDeployment + teamLabel("a"), image + teamLabel("b"), "other changes in 1 object", nil},
		"selector":        {compareDeployment + monitor("1"), image + monitor("2"), "other changes in 1 object", nil},
		"secret":          {compareDeployment + secret("YQ=="), image + secret("Yg=="), "data of 1 Secret", nil},
		"unread":          {compareDeployment, image + "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\ndata:\n  x: ${HOME}\n", "not read", nil},
		"twice":           {compareDeployment, image + configMap("a") + configMap("a"), "written twice", nil},
		"moving, same":    {compareDeployment + moving("busybox:stable"), image + moving("busybox:stable"), "busybox:stable", nil},
		"moving, custom":  {compareDeployment + gizmo("registry.example/g:latest"), image + gizmo("registry.example/g:latest"), "registry.example/g:latest", nil},
		"not a reference": {compareDeployment + moving("\"${R}/x:1.0.0\""), image + moving("\"${R}/x:1.0.0\""), "cannot be read", nil},
	} {
		first, stdout, code := opening(t, tc.old, tc.next, tc.extra...)
		if code != ExitUnknown || !strings.HasPrefix(first, openingStart) || onlyWord.MatchString(first) || !strings.Contains(first, tc.want) {
			t.Errorf("%s: %d\n%s", name, code, stdout)
		}
	}
	// Without the declaration that crds/ is in the renders, something may be
	// unrendered.
	_, stdout, _ := compareRun(t, stepArgs(t, compareDeployment, image)...)
	first, _, _ := strings.Cut(stdout, "\n")
	if onlyWord.MatchString(first) || !strings.Contains(first, "crds/") {
		t.Errorf("crds: %s", first)
	}
	// A folder with an entry that is not read.
	partial := renderFolder(t, map[string]string{"b.yaml": image, "c.tpl": "x"})
	_, stdout, _ = compareRun(t, "--old", renderFile(t, "old.yaml", compareDeployment), "--new", partial, "--to", "kubernetes=1.34.0", "--rendered-for", "1.34", "--renders-include-crds")
	if first, _, _ = strings.Cut(stdout, "\n"); onlyWord.MatchString(first) || !strings.Contains(first, "not read") {
		t.Errorf("folder: %s", first)
	}
	// More pairs of images than are named.
	many := func(tag string) string {
		out := webImage(tag)
		for _, letter := range "abcdefghijklmnopqrstuvwxyz" {
			for _, prefix := range []string{"c", "d"} {
				name := prefix + string(letter)
				out += "      - name: " + name + "\n        image: registry.example/" + name + ":" + tag + "\n"
			}
		}
		return out
	}
	if first, _, _ = opening(t, many("1.0.0"), many("2.0.0")); onlyWord.MatchString(first) || !strings.Contains(first, "more image changes") {
		t.Errorf("many: %s", first)
	}
}

// moving is a Deployment whose one image is the same on both sides.
func moving(image string) string {
	return "---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: helper\n  namespace: shop\nspec:\n  template:\n    spec:\n      containers:\n      - name: helper\n        image: " + image + "\n"
}

func TestCompareMovingTag(t *testing.T) {
	switchCompare(t)
	for _, image := range []string{"busybox", "busybox:stable", "busybox:latest", "busybox:1", "busybox:v2", "busybox:1.36", "busybox:stable-alpine", "busybox:main"} {
		_, report, stdout := compareForm(t, stepArgs(t, compareDeployment+moving(image), compareDeployment+moving(image)+"# new\n", "--renders-include-crds")...)
		if report.state(t, "application") != "not done" || !strings.Contains(report.reasons("application"), "may change without the file changing") ||
			!strings.Contains(report.reasons("application"), "not checked") || !strings.Contains(report.Headline, "NOT checked") ||
			strings.Contains(report.Headline, "nothing found") {
			t.Errorf("%s:\n%s", image, stdout)
		}
	}
	for _, image := range []string{"busybox:1.36.1", "busybox:v1.36.1-musl", "busybox@sha256:" + strings.Repeat("a", 64), "busybox:stable@sha256:" + strings.Repeat("a", 64), "busybox:bookworm-20240101"} {
		_, report, stdout := compareForm(t, stepArgs(t, compareDeployment+moving(image), compareDeployment+moving(image)+"# new\n", "--renders-include-crds")...)
		if report.state(t, "application") != "nothing to ask" || strings.Contains(stdout, "without the file changing") {
			t.Errorf("%s:\n%s", image, stdout)
		}
	}
}

// Applications are programs by image repository, not containers.
func TestCompareCountsApplications(t *testing.T) {
	switchCompare(t)
	three := func(tag string) string {
		return webImage(tag) + "      - name: second\n        image: registry.example/web:" + tag + "\n" +
			"      - name: third\n        image: registry.example/other:" + tag + "\n"
	}
	first, stdout, _ := opening(t, three("1.0.0"), three("2.0.0"))
	if !strings.Contains(stdout, "\nUNKNOWN: 2 of 2 applications NOT checked.\nChecks done: manifests 2 of 2 (no definitions to compare), applications 0 of 2.\n") {
		t.Errorf("%s\n%s", first, stdout)
	}
	if strings.Contains(stdout, "3 of 3") || strings.Contains(stdout, "changed container(s)") {
		t.Errorf("containers counted:\n%s", stdout)
	}
}

// Where no image changed, no application was checked, and the report does not
// lead with "nothing found".
func TestCompareNoImageChangeNeverLeadsWithNothingFound(t *testing.T) {
	switchCompare(t)
	configMap := func(value string) string {
		return compareDeployment + "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  k: " + value + "\n"
	}
	_, stdout, code := opening(t, configMap("a"), configMap("b"))
	lines := strings.Split(stdout, "\n")
	if code != ExitUnknown || !strings.HasPrefix(lines[1], "UNKNOWN: No application was checked: ") || saysAll.MatchString(stdout) {
		t.Errorf("%d\n%s", code, stdout)
	}
}

var aboutHelm = regexp.MustCompile(`(?i)\bhelm\b|\brender|\breleases?\b|chart|test pod|dry-run|kubectl apply|include-crds`)

// helmWords is the text without the words that hold for any input.
func helmWords(text string) []string {
	text = strings.NewReplacer("release notes", "notes", "version and chart labels", "version labels", "--renders-include-crds", "",
		"prufyx.io/render-compare/v1alpha1", "").Replace(text)
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if aboutHelm.MatchString(line) {
			out = append(out, line)
		}
	}
	return out
}

// everything is a step with findings and gaps of every check.
func everything(changed bool) string {
	tag, extra, policy := "1.0.0", compareOldVersion, ""
	if changed {
		tag, extra = "2.0.0", ""
		policy = "---\napiVersion: batch/v1beta1\nkind: CronJob\nmetadata:\n  name: nightly\nspec:\n  schedule: \"0 2 * * *\"\n"
	}
	out := webImage(tag)
	if changed {
		out = compareChanged()
	}
	return out + strings.Replace(compareCRD("x", extra), "# Source: demo/x/widgets.yaml\n", "", 1) + compareWidgets + policy +
		"---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c-" + tag + "\ndata:\n  k: a\n" +
		"---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: u\ndata:\n  k: ${HOME}\n"
}

// Plain files are no renders: nothing speaks of a tool, a release or a test pod.
func TestComparePlainFilesWords(t *testing.T) {
	switchCompare(t)
	old, next := everything(false), everything(true)
	for name, args := range map[string][]string{
		"plain":            {"--old", renderFile(t, "old.yaml", old), "--new", renderFile(t, "new.yaml", next), "--plain-files", "--to", "kubernetes=1.34.0"},
		"plain, matching":  {"--old", renderFile(t, "old.yaml", old), "--new", renderFile(t, "new.yaml", next), "--plain-files", "--to", "kubernetes=1.34.0", "--cluster-matches-old"},
		"plain, no target": {"--old", renderFile(t, "old.yaml", old), "--new", renderFile(t, "new.yaml", next), "--plain-files", "--to", "kubernetes=1.99.0"},
		"plain, reversed":  {"--old", renderFile(t, "old.yaml", next), "--new", renderFile(t, "new.yaml", old), "--plain-files", "--to", "kubernetes=1.34.0"},
		"plain, thanos": {"--old", renderFile(t, "old.yaml", thanosDeployment("0.41.0")), "--new", renderFile(t, "new.yaml", thanosDeployment("0.42.4", thanosRemovedFlag)),
			"--plain-files", "--to", "kubernetes=1.34.0"},
	} {
		for _, format := range []string{"human", "markdown", "json"} {
			_, stdout, stderr := compareRun(t, append(args, "--format", format)...)
			if format == "json" {
				// The names of the members are the format, not words to the user.
				stdout = regexp.MustCompile(`"[A-Za-z]+":`).ReplaceAllString(stdout, "")
			}
			if stdout == "" || len(helmWords(stdout)) > 0 {
				t.Errorf("%s %s: %q\n%s", name, format, stderr, strings.Join(helmWords(stdout), "\n"))
			}
		}
	}
}

// Files that no line says Helm wrote, a kustomize build for one, are never told
// to run helm template.
func TestCompareNoHelmAdviceWithoutHelm(t *testing.T) {
	switchCompare(t)
	old, next := everything(false), everything(true)
	files := []string{"--old", renderFile(t, "old.yaml", old), "--new", renderFile(t, "new.yaml", next)}
	for name, args := range map[string][]string{
		"nothing declared": append(files, "--to", "kubernetes=1.34.0"),
		"other version":    append(files, "--to", "kubernetes=1.34.0", "--rendered-for", "1.33"),
		"all declared":     append(files, "--to", "kubernetes=1.34.0", "--rendered-for", "1.34", "--renders-include-crds", "--cluster-matches-old"),
	} {
		_, stdout, _ := compareRun(t, args...)
		if found := regexp.MustCompile(`(?i)helm|\s--include-crds|test pod`).FindString(stdout); stdout == "" || found != "" {
			t.Errorf("%s: %q\n%s", name, found, stdout)
		}
	}
	// Where Helm wrote the files, the advice stays.
	source := "# Source: demo/templates/web.yaml\n"
	_, stdout, _ := compareRun(t, "--old", renderFile(t, "old.yaml", "---\n"+source+compareDeployment), "--new", renderFile(t, "new.yaml", "---\n"+source+webImage("2.0.0")),
		"--to", "kubernetes=1.34.0")
	if !strings.Contains(stdout, "helm template") {
		t.Errorf("helm:\n%s", stdout)
	}
}

// No dry run is printed, on any input.
func TestCompareNamesNoDryRun(t *testing.T) {
	switchCompare(t)
	source := "---\n# Source: demo/templates/web.yaml\n"
	for name, pair := range map[string][2]string{
		"image":      {compareDeployment, webImage("2.0.0")},
		"helm":       {source + compareDeployment, source + compareChanged()},
		"everything": {everything(false), everything(true)},
	} {
		for _, extra := range [][]string{{"--to", "kubernetes=1.34.0"}, {"--to", "kubernetes=1.99.0"}, {"--to", "kubernetes=1.34.0", "--rendered-for", "1.34"}} {
			_, stdout, _ := compareRun(t, append([]string{"--old", renderFile(t, "old.yaml", pair[0]), "--new", renderFile(t, "new.yaml", pair[1])}, extra...)...)
			if stdout == "" || strings.Contains(stdout, "dry-run") || strings.Contains(stdout, "kubectl apply") {
				t.Errorf("%s %v:\n%s", name, extra, stdout)
			}
		}
	}
}

// Where neither side holds a definition there is none to compare, and that is
// not "done".
func TestCompareNoDefinitionToCompare(t *testing.T) {
	switchCompare(t)
	_, report, stdout := compareForm(t, stepArgs(t, compareDeployment, webImage("2.0.0"), "--renders-include-crds")...)
	if report.done(t, "definitions") || report.state(t, "definitions") != "nothing to compare" {
		t.Errorf("%s", stdout)
	}
	_, stdout, _ = compareRun(t, stepArgs(t, compareDeployment, webImage("2.0.0"), "--renders-include-crds")...)
	for _, want := range []string{"- custom resource definitions: nothing to compare", "none to compare", "applied by hand", "manifests 2 of 2 (no definitions to compare)", "None to compare: custom resource definitions"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("no %q in\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "custom resource definitions: done") || regexp.MustCompile(`\nChecked: [^\n]*definitions`).MatchString(stdout) {
		t.Errorf("%s", stdout)
	}
}
