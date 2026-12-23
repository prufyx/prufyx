// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type compareFormJSON struct {
	Verdict    string   `json:"verdict"`
	Headline   string   `json:"headline"`
	ChecksDone string   `json:"checksDone"`
	Target     string   `json:"target"`
	Notes      []string `json:"notes"`
	Inputs     []struct {
		Side   string `json:"side"`
		File   string `json:"file"`
		SHA256 string `json:"sha256"`
	} `json:"inputs"`
	Declared map[string]any `json:"declared"`
	Checks   []struct {
		ID       string   `json:"id"`
		Done     bool     `json:"done"`
		Reasons  []string `json:"reasons"`
		Findings []struct {
			Blocked bool `json:"blocked"`
			New     *struct {
				File     string `json:"file"`
				Document int    `json:"document"`
				Line     int    `json:"line"`
			} `json:"new"`
		} `json:"findings"`
	} `json:"checks"`
}

func (r compareFormJSON) done(t *testing.T, id string) bool {
	t.Helper()
	for _, check := range r.Checks {
		if check.ID == id {
			return check.Done
		}
	}
	t.Fatalf("no check %q", id)
	return false
}

func (r compareFormJSON) blocked(id string) bool {
	for _, check := range r.Checks {
		for _, finding := range check.Findings {
			if check.ID == id && finding.Blocked {
				return true
			}
		}
	}
	return false
}

func compareForm(t *testing.T, args ...string) (int, compareFormJSON, string) {
	t.Helper()
	code, stdout, stderr := compareRun(t, append(args, "--format", "json")...)
	var report compareFormJSON
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("%d %v\n%s\n%s", code, err, stdout, stderr)
	}
	return code, report, stdout
}

// sides writes the unchanged old side twice and the changed new side.
func sides(t *testing.T) []string {
	t.Helper()
	return []string{
		"--old", renderFile(t, "old.yaml", compareDeployment),
		"--old-again", renderFile(t, "again.yaml", compareDeployment),
		"--new", renderFile(t, "new.yaml", compareChanged()),
	}
}

func renderFolder(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestCompareFormTo(t *testing.T) {
	switchCompare(t)
	code, report, stdout := compareForm(t, append(sides(t), "--to", "kubernetes=1.34.2", "--cluster-matches-old")...)
	if code != ExitBlocked || report.Target != "1.34.2" || !report.blocked("fixed-fields") {
		t.Fatalf("%d\n%s", code, stdout)
	}
	for _, to := range []string{"1.34.0", "1.34", "kubernetes=1.34", "kubernetes=v1.34.0", "kubernetes=1.34.0-rc.1", "istio=1.34.0", "kubernetes=2.0.0", "kubernetes="} {
		code, stdout, stderr := compareRun(t, append(sides(t), "--to", to)...)
		if code != ExitUsage || stdout != "" || stderr == "" {
			t.Errorf("%q: %d %q %q", to, code, stdout, stderr)
		}
	}
	twice := append(sides(t), "--to", "kubernetes=1.34.0", "--to", "kubernetes=1.33.0")
	if code, stdout, _ := compareRun(t, twice...); code != ExitUsage || stdout != "" {
		t.Errorf("twice: %d %q", code, stdout)
	}
}

// The names of the earlier form and the flags of the chart package checks,
// which are not built, are refused.
func TestCompareFormRefusedFlags(t *testing.T) {
	switchCompare(t)
	for _, extra := range [][]string{
		{"--target", "1.34"}, {"--cluster-holds-old-render"}, {"--format", "text"}, {"--format", "sarif"},
		{"--old-chart", "a.tgz"}, {"--new-chart", "b.tgz"}, {"--helm-values", "v.yaml"}, {"--helm-values-complete"},
		{"--fail-on", "never"}, {"--fail-on", ""}, {"--rendered-for", ""}, {"--rendered-for", "1.34.0"},
	} {
		args := append(append(sides(t), "--to", "kubernetes=1.34.0"), extra...)
		code, stdout, stderr := compareRun(t, args...)
		if code != ExitUsage || stdout != "" || stderr == "" {
			t.Errorf("%v: %d %q %q", extra, code, stdout, stderr)
		}
	}
}

// Without --cluster-matches-old no field finding is BLOCKED.
func TestCompareFormClusterMatchesOld(t *testing.T) {
	switchCompare(t)
	code, report, stdout := compareForm(t, append(sides(t), "--to", "kubernetes=1.34.0")...)
	if code != ExitUnknown || report.blocked("fixed-fields") || !strings.Contains(stdout, "--cluster-matches-old") {
		t.Fatalf("%d\n%s", code, stdout)
	}
}

func TestCompareFormRenderedFor(t *testing.T) {
	switchCompare(t)
	base := append(sides(t), "--to", "kubernetes=1.34.0")
	const unknown = "the Kubernetes version these files were rendered for is not known"
	code, report, stdout := compareForm(t, base...)
	if code != ExitUnknown || !strings.Contains(strings.Join(report.Notes, "\n"), unknown) || report.Declared["renderedFor"] != nil {
		t.Fatalf("missing: %d\n%s", code, stdout)
	}
	if _, human, _ := compareRun(t, base...); !strings.Contains(human, unknown) {
		t.Fatalf("missing, human:\n%s", human)
	}
	_, report, stdout = compareForm(t, append(base, "--rendered-for", "1.34")...)
	if strings.Contains(stdout, unknown) || report.Declared["renderedFor"] != "1.34" {
		t.Fatalf("given:\n%s", stdout)
	}
	code, report, stdout = compareForm(t, append(base, "--rendered-for", "1.33", "--cluster-matches-old")...)
	if code != ExitUnknown || report.done(t, "api-versions") || report.done(t, "fixed-fields") || report.blocked("fixed-fields") {
		t.Fatalf("other version: %d\n%s", code, stdout)
	}
}

func TestCompareFormWords(t *testing.T) {
	switchCompare(t)
	same := []string{"--old", renderFile(t, "old.yaml", compareDeployment), "--old-again", renderFile(t, "again.yaml", compareDeployment),
		"--new", renderFile(t, "new.yaml", compareDeployment+"# proposed\n"), "--to", "kubernetes=1.34.0"}
	for _, tc := range []struct {
		args          []string
		first, second string
	}{
		{same, "UNKNOWN: nothing found in the checks that were done.", "Checks done: manifests 2 of 2, definitions 0 of 1, container images 1 of 1."},
		{append(sides(t), "--to", "kubernetes=1.34.0", "--cluster-matches-old"), "BLOCKED: this step is refused by the API server.", "Checks done: manifests 2 of 2, definitions 0 of 1, container images 1 of 1."},
		{append(sides(t), "--to", "kubernetes=1.34.0"), "UNKNOWN: findings: 1, none BLOCKED.", "Checks done: manifests 2 of 2, definitions 0 of 1, container images 1 of 1."},
	} {
		_, human, stderr := compareRun(t, tc.args...)
		lines := strings.SplitN(human, "\n", 3)
		if len(lines) != 3 || lines[0] != tc.first || lines[1] != tc.second ||
			!strings.Contains(human, "\nNot done: ") || !strings.Contains(human, "\nNot covered: ") || !strings.Contains(human, "\nNot checked: how the application itself behaves") ||
			!strings.Contains(human, "chart packages") || strings.Contains(strings.ToLower(human), "safe") || strings.Contains(human, "PASS") {
			t.Errorf("%s\n%s", human, stderr)
		}
		_, markdown, _ := compareRun(t, append(tc.args, "--format", "markdown")...)
		if !strings.HasPrefix(markdown, "# "+tc.first+"\n") || !strings.Contains(markdown, tc.second) || !strings.Contains(markdown, "\nNot checked: ") {
			t.Errorf("markdown:\n%s", markdown)
		}
	}
}

// The JSON report carries the digest of every input and what was declared.
func TestCompareFormJSONInputs(t *testing.T) {
	switchCompare(t)
	_, report, stdout := compareForm(t, append(sides(t), "--to", "kubernetes=1.34.0", "--cluster-matches-old")...)
	if len(report.Inputs) != 3 || report.Inputs[0].Side != "old" || report.Inputs[1].Side != "old-again" || report.Inputs[2].Side != "new" ||
		!strings.HasPrefix(report.Inputs[0].SHA256, "sha256:") || report.Inputs[0].SHA256 != report.Inputs[1].SHA256 ||
		report.Inputs[0].SHA256 == report.Inputs[2].SHA256 || report.Declared["clusterMatchesOld"] != true || report.Declared["to"] != "kubernetes=1.34.0" {
		t.Fatalf("%s", stdout)
	}
}

func TestCompareFormSameOldFileTwice(t *testing.T) {
	switchCompare(t)
	old, next := renderFile(t, "old.yaml", compareDeployment), renderFile(t, "new.yaml", compareChanged())
	const said = "the old side was given twice as the same file"
	args := []string{"--old", old, "--old-again", old, "--new", next, "--to", "kubernetes=1.34.0"}
	code, report, stdout := compareForm(t, args...)
	if code != ExitUnknown || report.blocked("fixed-fields") || !strings.Contains(strings.Join(report.Notes, "\n"), said) {
		t.Fatalf("not declared: %d\n%s", code, stdout)
	}
	code, report, stdout = compareForm(t, append(args, "--cluster-matches-old")...)
	if code != ExitBlocked || !report.blocked("fixed-fields") || !strings.Contains(stdout, said) {
		t.Fatalf("declared: %d\n%s", code, stdout)
	}
	// Without the flag nothing stands in for a second render.
	code, report, stdout = compareForm(t, "--old", old, "--new", next, "--to", "kubernetes=1.34.0", "--cluster-matches-old")
	if code != ExitUnknown || report.done(t, "fixed-fields") || report.blocked("fixed-fields") || strings.Contains(stdout, said) {
		t.Fatalf("no second: %d\n%s", code, stdout)
	}
}

func TestCompareFormFailOn(t *testing.T) {
	switchCompare(t)
	blocked := append(sides(t), "--to", "kubernetes=1.34.0", "--cluster-matches-old")
	unknown := append(sides(t), "--to", "kubernetes=1.34.0")
	for name, tc := range map[string]struct {
		args   []string
		policy string
		code   int
		note   bool
	}{
		"blocked unknown": {blocked, "unknown", ExitBlocked, false},
		"blocked blocked": {blocked, "blocked", ExitBlocked, false},
		"blocked none":    {blocked, "none", ExitOK, true},
		"unknown unknown": {unknown, "unknown", ExitUnknown, false},
		"unknown blocked": {unknown, "blocked", ExitOK, true},
		"unknown none":    {unknown, "none", ExitOK, true},
	} {
		code, stdout, stderr := compareRun(t, append(tc.args, "--fail-on", tc.policy)...)
		if code != tc.code || strings.Contains(stderr, "this is not a PASS") != tc.note || !strings.Contains(stdout, "\nNot checked: ") {
			t.Errorf("%s: %d %q\n%s", name, code, stderr, stdout)
		}
	}
	// An object the target does not serve keeps the verdict's exit code, as
	// in scan; and no policy changes an input error.
	cron := renderFile(t, "cron.yaml", compareCronJob)
	proposed := renderFile(t, "proposed.yaml", compareCronJob+"# proposed\n")
	for _, policy := range []string{"blocked", "none"} {
		code, _, stderr := compareRun(t, "--old", cron, "--old-again", cron, "--new", proposed, "--to", "kubernetes=1.25.0", "--fail-on", policy)
		if code != ExitUnknown || strings.Contains(stderr, "not a PASS") {
			t.Errorf("not served, %s: %d %q", policy, code, stderr)
		}
	}
	bad := renderFile(t, "bad.yaml", "a: [\n")
	if code, _, _ := compareRun(t, "--old", cron, "--new", bad, "--to", "kubernetes=1.34.0", "--fail-on", "none"); code != ExitUsage {
		t.Errorf("input error: %d", code)
	}
}

func TestCompareFormRedact(t *testing.T) {
	switchCompare(t)
	args := append(sides(t), "--to", "kubernetes=1.34.0", "--cluster-matches-old", "--redact")
	for _, format := range []string{"human", "markdown", "json"} {
		code, stdout, stderr := compareRun(t, append(args, "--format", format)...)
		if code != ExitBlocked || !strings.Contains(stdout, "spec.selector") {
			t.Fatalf("%s: %d\n%s\n%s", format, code, stdout, stderr)
		}
		for _, secret := range []string{"shop", "registry.example", "Deployment web", "/web", `"web"`, "container web"} {
			if strings.Contains(stdout, secret) {
				t.Errorf("%s prints %q:\n%s", format, secret, stdout)
			}
		}
	}
	folder := renderFolder(t, map[string]string{"private-name.yaml": compareDeployment})
	proposed := renderFolder(t, map[string]string{"private-name.yaml": compareChanged()})
	_, stdout, _ := compareRun(t, "--old", folder, "--new", proposed, "--to", "kubernetes=1.34.0", "--redact", "--format", "json")
	if stdout == "" || strings.Contains(stdout, "private-name") {
		t.Errorf("a file name is printed:\n%s", stdout)
	}
	missing := filepath.Join(t.TempDir(), "private-missing.yaml")
	code, _, stderr := compareRun(t, "--old", missing, "--new", missing, "--to", "kubernetes=1.34.0", "--redact")
	if code != ExitUsage || strings.Contains(stderr, "private-missing") {
		t.Errorf("%d %q", code, stderr)
	}
}

func TestCompareFormFolder(t *testing.T) {
	switchCompare(t)
	other := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\n  namespace: shop\n"
	old := renderFolder(t, map[string]string{"a.yaml": other, "b.yaml": compareDeployment})
	next := renderFolder(t, map[string]string{"a.yaml": other, "b.yaml": compareChanged()})
	args := []string{"--old", old, "--old-again", old, "--new", next, "--to", "kubernetes=1.34.0", "--cluster-matches-old"}
	code, report, stdout := compareForm(t, args...)
	if code != ExitBlocked || !report.done(t, "fixed-fields") || len(report.Inputs) != 6 {
		t.Fatalf("%d\n%s", code, stdout)
	}
	// The place is in the user's file, not in a joined stream.
	found := false
	for _, check := range report.Checks {
		for _, finding := range check.Findings {
			if finding.Blocked && finding.New != nil {
				found = finding.New.File == filepath.Join(next, "b.yaml") && finding.New.Document == 1 && finding.New.Line == 7
			}
		}
	}
	if !found {
		t.Fatalf("place:\n%s", stdout)
	}
	// An entry that is not read leaves the checks over that side not done. The
	// API versions check reads the new side only.
	for name, add := range map[string]func(string) error{
		"other name": func(dir string) error { return os.WriteFile(filepath.Join(dir, "c.tpl"), []byte("x"), 0o600) },
		"symlink":    func(dir string) error { return os.Symlink("b.yaml", filepath.Join(dir, "d.yaml")) },
		"hidden":     func(dir string) error { return os.Mkdir(filepath.Join(dir, ".more"), 0o700) },
	} {
		partial := renderFolder(t, map[string]string{"b.yaml": compareDeployment})
		if err := add(partial); err != nil {
			t.Fatal(err)
		}
		_, report, stdout := compareForm(t, "--old", partial, "--old-again", partial, "--new", next, "--to", "kubernetes=1.34.0")
		for _, check := range report.Checks {
			if check.Done && check.ID != "api-versions" {
				t.Errorf("%s: %s done\n%s", name, check.ID, stdout)
			}
		}
		_, report, stdout = compareForm(t, "--old", next, "--old-again", next, "--new", partial, "--to", "kubernetes=1.34.0")
		for _, check := range report.Checks {
			if check.Done {
				t.Errorf("%s, new side: %s done\n%s", name, check.ID, stdout)
			}
		}
	}
	writable := renderFolder(t, map[string]string{"b.yaml": compareDeployment})
	if err := os.Chmod(filepath.Join(writable, "b.yaml"), 0o666); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(old, link); err != nil {
		t.Fatal(err)
	}
	for name, side := range map[string]string{
		"empty": t.TempDir(), "writable file": writable, "symlinked folder": link,
		"broken file": renderFolder(t, map[string]string{"a.yaml": "a: [\n", "b.yaml": compareDeployment}),
		"too many": renderFolder(t, map[string]string{
			"a.yaml": strings.Repeat("---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\n", 200),
			"b.yaml": strings.Repeat("---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: b\n", 200),
		}),
	} {
		code, stdout, stderr := compareRun(t, "--old", side, "--new", next, "--to", "kubernetes=1.34.0")
		if code != ExitUsage || stdout != "" || stderr == "" {
			t.Errorf("%s: %d %q %q", name, code, stdout, stderr)
		}
	}
}

// A "# Source:" comment of one file says nothing about the next file.
func TestCompareFormFolderSourceDoesNotCarry(t *testing.T) {
	switchCompare(t)
	plain := strings.Replace(compareCRD("crds", ""), "# Source: demo/crds/widgets.yaml\n", "", 1)
	side := renderFolder(t, map[string]string{"a.yaml": "# Source: demo/crds/other.yaml\n" + compareDeployment, "b.yaml": plain})
	old := renderFolder(t, map[string]string{"a.yaml": compareDeployment, "b.yaml": compareCRD("crds", compareOldVersion)})
	_, report, stdout := compareForm(t, "--old", old, "--old-again", old, "--new", side, "--to", "kubernetes=1.34.0", "--renders-include-crds")
	if report.done(t, "definitions") {
		t.Fatalf("done without a source:\n%s", stdout)
	}
}
