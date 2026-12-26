// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/extract/supersedeids"
)

func TestCompareIsReleased(t *testing.T) {
	if !compareReleased {
		t.Fatal("compare is switched off in this branch")
	}
}

// switchCompare switches the command on and pins the clock of its knowledge
// check. Tests that use it do not run in parallel.
func switchCompare(t *testing.T) {
	t.Helper()
	now, err := time.Parse(time.RFC3339, supersedeids.ClockString())
	if err != nil {
		t.Fatal(err)
	}
	compareEnabled, compareClock = true, func() time.Time { return now }
	t.Cleanup(func() { compareEnabled, compareClock = compareReleased, nil })
}

func renderFile(t *testing.T, name, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func compareRun(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), append([]string{"compare"}, args...), &stdout, &stderr, "test")
	return code, stdout.String(), stderr.String()
}

type compareJSON struct {
	Verdict  string `json:"verdict"`
	Headline string `json:"headline"`
	Checks   []struct {
		ID       string   `json:"id"`
		Done     bool     `json:"done"`
		Reasons  []string `json:"reasons"`
		Findings []struct {
			Blocked bool `json:"blocked"`
			Object  struct {
				Kind string `json:"kind"`
				Name string `json:"name"`
			} `json:"object"`
			Field  string `json:"field"`
			Action string `json:"action"`
			Old    *struct {
				Line int `json:"line"`
			} `json:"old"`
			New *struct {
				Line int `json:"line"`
			} `json:"new"`
		} `json:"findings"`
		Images []struct {
			Container string `json:"container"`
			Before    string `json:"before"`
			After     string `json:"after"`
		} `json:"images"`
	} `json:"checks"`
	NotCovered []struct {
		Kind  string `json:"kind"`
		Count int    `json:"count"`
	} `json:"notCovered"`
}

// compareReport runs the command over three renders with every declaration and
// returns the exit code and the JSON report. An empty again gives none.
func compareReport(t *testing.T, old, again, next string, args ...string) (int, compareJSON, string) {
	t.Helper()
	// Two sides with the same bytes are refused; a trailing comment keeps the
	// objects equal.
	if next == old {
		next += "# proposed\n"
	}
	full := []string{"--old", renderFile(t, "old.yaml", old), "--new", renderFile(t, "new.yaml", next), "--format", "json"}
	if again != "" {
		full = append(full, "--old-again", renderFile(t, "again.yaml", again))
	}
	code, stdout, stderr := compareRun(t, append(full, args...)...)
	var report compareJSON
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("%d %v\n%s\n%s", code, err, stdout, stderr)
	}
	return code, report, stdout
}

var (
	compareBase     = []string{"--to", "kubernetes=1.34.0", "--rendered-for", "1.34"}
	compareDeclared = []string{"--to", "kubernetes=1.34.0", "--rendered-for", "1.34", "--cluster-matches-old",
		"--renders-include-crds", "--from", "kubernetes=1.33.0", "--distribution", "official_upstream"}
)

func checkOf(t *testing.T, report compareJSON, id string) int {
	t.Helper()
	for index, check := range report.Checks {
		if check.ID == id {
			return index
		}
	}
	t.Fatalf("no check %q in %+v", id, report.Checks)
	return 0
}

const compareDeployment = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: shop
spec:
  selector:
    matchLabels:
      app: web
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
      - name: web
        image: registry.example/web:1.0.0
        args: ["--token=VALUE-FROM-THE-USER"]
`

func compareChanged() string {
	return strings.NewReplacer("      app: web\n  template", "      app: web2\n  template",
		"        app: web\n    spec", "        app: web2\n    spec",
		"web:1.0.0", "web:2.0.0").Replace(compareDeployment)
}

func TestCompareIsUnknownCommandWhileOff(t *testing.T) {
	compareEnabled = false
	t.Cleanup(func() { compareEnabled = compareReleased })
	code, stdout, stderr := compareRun(t, "--old", "a", "--new", "b")
	if code != ExitUsage || stdout != "" || !strings.Contains(stderr, `unknown command "compare"`) {
		t.Fatalf("%d %q %q", code, stdout, stderr)
	}
}

func TestCompareBlocksOnlyRepeatedAndDeclared(t *testing.T) {
	switchCompare(t)
	code, report, stdout := compareReport(t, compareDeployment, compareDeployment, compareChanged(), compareDeclared...)
	check := report.Checks[checkOf(t, report, "fixed-fields")]
	if code != ExitBlocked || report.Verdict != "BLOCKED" || !check.Done || len(check.Findings) != 1 || !check.Findings[0].Blocked ||
		check.Findings[0].Object.Name != "web" || !strings.HasPrefix(check.Findings[0].Field, "spec.selector") ||
		check.Findings[0].Old == nil || check.Findings[0].New == nil || check.Findings[0].Old.Line == 0 {
		t.Fatalf("%d\n%s", code, stdout)
	}
	if strings.Contains(stdout, "VALUE-FROM-THE-USER") || strings.Contains(stdout, "web2") {
		t.Fatalf("a value of the input is printed:\n%s", stdout)
	}
	images := report.Checks[checkOf(t, report, "images")]
	if !images.Done || len(images.Images) != 1 || images.Images[0].Before != "registry.example/web:1.0.0" || images.Images[0].After != "registry.example/web:2.0.0" {
		t.Fatalf("images:\n%s", stdout)
	}

	// Without a second render, or without the declaration, the finding stays
	// but is not BLOCKED.
	code, report, stdout = compareReport(t, compareDeployment, "", compareChanged(), compareDeclared...)
	check = report.Checks[checkOf(t, report, "fixed-fields")]
	if code != ExitUnknown || check.Done || len(check.Findings) != 1 || check.Findings[0].Blocked {
		t.Fatalf("no second render: %d\n%s", code, stdout)
	}
	code, report, stdout = compareReport(t, compareDeployment, compareDeployment, compareChanged(), compareBase...)
	check = report.Checks[checkOf(t, report, "fixed-fields")]
	if code != ExitUnknown || len(check.Findings) != 1 || check.Findings[0].Blocked {
		t.Fatalf("not declared: %d\n%s", code, stdout)
	}
}

const compareCronJob = `apiVersion: batch/v1beta1
kind: CronJob
metadata:
  name: nightly
  namespace: shop
spec:
  schedule: "0 2 * * *"
  jobTemplate:
    spec:
      template:
        spec:
          restartPolicy: Never
          containers:
          - name: report
            image: registry.example/report:1.0.0
`

// TestCompareAPIVersionsAreScan: the answer on API versions is the one of
// scan: BLOCKED only from a reviewed rule with the declarations scan needs;
// otherwise the object is named and is not BLOCKED.
func TestCompareAPIVersionsAreScan(t *testing.T) {
	switchCompare(t)
	now := []string{"--to", "kubernetes=1.25.0", "--rendered-for", "1.25"}
	code, report, stdout := compareReport(t, compareCronJob, compareCronJob, compareCronJob,
		append([]string{"--from", "kubernetes=1.24.0", "--distribution", "official_upstream"}, now...)...)
	check := report.Checks[checkOf(t, report, "api-versions")]
	if code != ExitBlocked || len(check.Findings) != 1 || !check.Findings[0].Blocked || check.Findings[0].Object.Name != "nightly" || check.Findings[0].New == nil {
		t.Fatalf("%d\n%s", code, stdout)
	}
	code, report, stdout = compareReport(t, compareCronJob, compareCronJob, compareCronJob, now...)
	check = report.Checks[checkOf(t, report, "api-versions")]
	if code != ExitUnknown || len(check.Findings) != 1 || check.Findings[0].Blocked || check.Findings[0].Object.Name != "nightly" {
		t.Fatalf("no current version: %d\n%s", code, stdout)
	}
	// A chart step on a cluster that already runs the target answers too.
	code, report, stdout = compareReport(t, compareCronJob, compareCronJob, compareCronJob,
		append([]string{"--from", "kubernetes=1.25.0", "--distribution", "official_upstream"}, now...)...)
	if check = report.Checks[checkOf(t, report, "api-versions")]; (code != ExitUnknown && code != ExitBlocked) || len(check.Findings) != 1 {
		t.Fatalf("same version: %d\n%s", code, stdout)
	}
	// Renders made for another version decide nothing.
	code, report, stdout = compareReport(t, compareCronJob, compareCronJob, compareCronJob,
		"--to", "kubernetes=1.25.0", "--rendered-for", "1.24", "--from", "kubernetes=1.24.0", "--distribution", "official_upstream")
	check = report.Checks[checkOf(t, report, "api-versions")]
	fixed := report.Checks[checkOf(t, report, "fixed-fields")]
	if code != ExitUnknown || check.Done || fixed.Done || len(check.Findings) != 1 || check.Findings[0].Blocked {
		t.Fatalf("rendered for another version: %d\n%s", code, stdout)
	}
}

func compareCRD(source, extra string) string {
	return "---\n# Source: demo/" + source + "/widgets.yaml\n" + `apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: widgets.example.com
spec:
  group: example.com
  scope: Namespaced
  names:
    kind: Widget
    plural: widgets
  versions:
  - name: v1
    served: true
    storage: true
` + extra
}

const compareOldVersion = `  - name: v1beta1
    served: true
    storage: false
`

const compareWidgets = `---
apiVersion: example.com/v1
kind: Widget
metadata:
  name: one
---
apiVersion: example.com/v1
kind: Widget
metadata:
  name: two
`

func TestCompareDefinitions(t *testing.T) {
	switchCompare(t)
	old := compareDeployment + compareCRD("crds", compareOldVersion) + compareWidgets
	next := compareDeployment + compareCRD("crds", "") + compareWidgets
	code, report, stdout := compareReport(t, old, old, next, compareDeclared...)
	check := report.Checks[checkOf(t, report, "definitions")]
	if code != ExitUnknown || !check.Done || len(check.Findings) != 1 || check.Findings[0].Blocked ||
		check.Findings[0].Field != "spec.versions[v1beta1]" || !strings.Contains(check.Findings[0].Action, "helm upgrade does not install or update it") {
		t.Fatalf("%d\n%s", code, stdout)
	}
	// Custom resources are listed by kind with counts.
	if len(report.NotCovered) != 1 || report.NotCovered[0].Kind != "Widget" || report.NotCovered[0].Count != 2 ||
		report.Checks[checkOf(t, report, "api-versions")].Done {
		t.Fatalf("custom resources:\n%s", stdout)
	}
	// Without the declaration that the renders hold crds/, the check is not
	// done, and no definition is never a done check by itself.
	for _, render := range []string{next, compareDeployment} {
		_, report, stdout = compareReport(t, render, render, render, compareBase...)
		if report.Checks[checkOf(t, report, "definitions")].Done {
			t.Fatalf("done without the declaration:\n%s", stdout)
		}
	}
	// A definition that does not say which file it came from.
	plain := strings.Replace(next, "# Source: demo/crds/widgets.yaml\n", "", 1)
	_, report, stdout = compareReport(t, old, old, plain, compareDeclared...)
	if report.Checks[checkOf(t, report, "definitions")].Done {
		t.Fatalf("done without a source:\n%s", stdout)
	}
}

func TestCompareWords(t *testing.T) {
	switchCompare(t)
	old, next := renderFile(t, "old.yaml", compareDeployment), renderFile(t, "new.yaml", compareDeployment+"# proposed\n")
	for _, format := range []string{"human", "markdown", "json"} {
		args := append([]string{"--old", old, "--new", next, "--old-again", renderFile(t, "again.yaml", compareDeployment), "--format", format}, compareDeclared...)
		code, stdout, stderr := compareRun(t, args...)
		lower := strings.ToLower(stdout)
		if code != ExitUnknown || !strings.Contains(stdout, "UNKNOWN: No application was checked: no image or option of a container changes.") ||
			!strings.Contains(stdout, "Checks done: manifests 2 of 2 (no definitions to compare), application: nothing to ask (1 container with the same image and options).") ||
			strings.Contains(lower, "nothing found") ||
			strings.Contains(lower, "safe") || strings.Contains(lower, "no changes") || (!strings.Contains(lower, "not checked") && !strings.Contains(stdout, `"notChecked"`)) ||
			!strings.Contains(stdout, "registry.example/web:1.0.0") {
			t.Fatalf("%s: %d\n%s\n%s", format, code, stdout, stderr)
		}
	}
	// The verdict never stands without the line of what was done.
	code, stdout, _ := compareRun(t, append([]string{"--old", old, "--new", next}, compareBase...)...)
	if code != ExitUnknown || !strings.Contains(stdout, "\nUNKNOWN: No application was checked: no image or option of a container changes.\nChecks done: manifests 1 of 3, application: nothing to ask (1 container with the same image and options).\n") ||
		!strings.Contains(stdout, "\nNot done: fields that may not change; custom resource definitions.\n") {
		t.Fatalf("%d\n%s", code, stdout)
	}
}

// TestCompareAPIVersionsWithoutAList: an object the reviewed list of the
// target does not name, an alpha version and a target without a list each
// leave the check not done.
func TestCompareAPIVersionsWithoutAList(t *testing.T) {
	switchCompare(t)
	for name, tc := range map[string]struct{ extra, target string }{
		"not listed": {"---\napiVersion: apps/v9\nkind: Deployment\nmetadata:\n  name: x\n", "1.34"},
		"alpha":      {"---\napiVersion: storage.k8s.io/v1alpha1\nkind: VolumeAttributesClass\nmetadata:\n  name: x\n", "1.34"},
		"no list":    {"", "1.99"},
	} {
		render := compareDeployment + tc.extra
		code, report, stdout := compareReport(t, render, render, render, "--to", "kubernetes="+tc.target+".0", "--rendered-for", tc.target)
		if code != ExitUnknown || report.Checks[checkOf(t, report, "api-versions")].Done {
			t.Errorf("%s: %d\n%s", name, code, stdout)
		}
	}
}

// TestCompareText: the text of a report with a BLOCKED finding, a lost version
// and custom resources.
func TestCompareText(t *testing.T) {
	switchCompare(t)
	old := compareDeployment + compareCRD("crds", compareOldVersion) + compareWidgets
	next := compareChanged() + compareCRD("crds", "") + compareWidgets
	code, stdout, stderr := compareRun(t, append([]string{"--old", renderFile(t, "old.yaml", old), "--old-again", renderFile(t, "again.yaml", old),
		"--new", renderFile(t, "new.yaml", next)}, compareDeclared...)...)
	t.Log(code, "\n"+stdout)
	// A changed list of versions of a definition may be refused depending on
	// the cluster, so the check of fixed fields is not done either.
	want := "\nBLOCKED: this step is refused by the API server. 1 of 1 application NOT checked.\nChecks done: manifests 1 of 3, applications 0 of 1; fixed fields not checked.\n\n" +
		"A refused upgrade can be partly applied"
	if code != ExitBlocked || !strings.HasPrefix(stdout, "With your files ") || !strings.Contains(stdout, want) || !strings.Contains(stdout, "\nNot covered: 2 Widget (custom resources:") ||
		!strings.Contains(stdout, "- BLOCKED: Deployment shop/web, spec.selector") {
		t.Fatalf("%d\n%s\n%s", code, stdout, stderr)
	}
}

// TestCompareOldRendersDiffer: what two renders of the installed version write
// differently leaves the check over it not done.
func TestCompareOldRendersDiffer(t *testing.T) {
	switchCompare(t)
	definition := compareCRD("crds", "")
	for name, tc := range map[string]struct{ again, check string }{
		"image":         {strings.Replace(compareDeployment, "web:1.0.0", "web:1.0.1", 1) + definition, "images"},
		"definition":    {compareDeployment + compareCRD("crds", compareOldVersion), "definitions"},
		"more objects":  {compareDeployment + definition + "---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: extra\nspec:\n  containers:\n  - name: a\n    image: a:1\n", "images"},
		"fewer objects": {compareDeployment, "definitions"},
	} {
		render := compareDeployment + definition
		_, report, stdout := compareReport(t, render, tc.again, render, compareDeclared...)
		if report.Checks[checkOf(t, report, tc.check)].Done {
			t.Errorf("%s: done\n%s", name, stdout)
		}
	}
}

// TestCompareUnreadIsNotDone: a document the reader did not use leaves every
// check over its render not done.
func TestCompareUnreadIsNotDone(t *testing.T) {
	switchCompare(t)
	next := compareDeployment + "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\ndata:\n  x: ${HOME}\n"
	code, report, stdout := compareReport(t, compareDeployment, compareDeployment, next, compareDeclared...)
	if code != ExitUnknown {
		t.Fatalf("%d\n%s", code, stdout)
	}
	for _, check := range report.Checks {
		if check.Done {
			t.Fatalf("%s done over an unread document:\n%s", check.ID, stdout)
		}
	}
}

func TestCompareRefusesInput(t *testing.T) {
	switchCompare(t)
	good := renderFile(t, "good.yaml", compareDeployment)
	proposed := renderFile(t, "proposed.yaml", compareChanged())
	bad := renderFile(t, "bad.yaml", "a: [\n")
	with := func(args ...string) []string { return append(args, compareBase...) }
	for name, args := range map[string][]string{
		"nothing":           {},
		"no new":            with("--old", good),
		"no target":         {"--old", good, "--new", proposed, "--rendered-for", "1.34"},
		"unknown flag":      with("--old", good, "--new", proposed, "--verbose"),
		"twice":             with("--old", good, "--old", good, "--new", proposed),
		"argument":          with("--old", good, "--new", proposed, "extra"),
		"not YAML":          with("--old", good, "--new", bad),
		"missing":           with("--old", good, "--new", good+".none"),
		"newer than target": with("--old", good, "--new", proposed, "--from", "kubernetes=1.35.0"),
		"distribution":      with("--old", good, "--new", proposed, "--distribution", "x y"),
	} {
		code, stdout, stderr := compareRun(t, args...)
		if code != ExitUsage || stdout != "" || stderr == "" {
			t.Errorf("%s: %d %q %q", name, code, stdout, stderr)
		}
	}
	code := Run(context.Background(), append([]string{"compare", "--old", good, "--new", proposed}, compareBase...), failedBatchWriter{}, &bytes.Buffer{}, "test")
	if code != ExitIntegrity {
		t.Errorf("write failure: %d", code)
	}
}
