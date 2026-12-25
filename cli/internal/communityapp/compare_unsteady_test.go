// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A chart can write an annotation anew on every render. Two renders of one
// version that differ only there leave the check of fields that may not change
// done; any other difference between them leaves it not done, as before.

// annotatedTemplate is compareDeployment with a pod template annotation.
func annotatedTemplate(sum string) string {
	return strings.Replace(compareDeployment, "      labels:\n        app: web\n",
		"      labels:\n        app: web\n      annotations:\n        checksum/secret: \""+sum+"\"\n", 1)
}

const sumWords = "written differently by the two renders of the installed version"

// declaredAndNot are the runs of one case: with compareDeclared alone, and with
// the workload's own image declared, wrongly, to be a program of the rules.
// A --project-image changes nothing of what the check of fields says.
func declaredAndNot() map[string][]string {
	with := func(extra ...string) []string { return append(append([]string{}, compareDeclared...), extra...) }
	return map[string][]string{
		"not declared":      with(),
		"declared thanos":   with("--project-image", "thanos=registry.example/web"),
		"declared and side": with("--project-image", "prometheus=registry.example/web", "--project-image", "cortex=registry.example/side"),
	}
}

func TestCompareRandomAnnotationLeavesFieldsChecked(t *testing.T) {
	switchCompare(t)
	object := func(sum string) string {
		return annotatedTemplate(sum) + object3("ConfigMap", "c", "  namespace: shop\n  annotations:\n    checksum/config: \""+sum+"\"\ndata: {k: v}\n")
	}
	next := strings.Replace(object("planted-three"), "web:1.0.0", "web:2.0.0", 1)
	for how, args := range declaredAndNot() {
		code, report, stdout := compareReport(t, object("planted-one"), object("planted-two"), next, args...)
		check := report.Checks[checkOf(t, report, "fixed-fields")]
		if code != ExitUnknown || report.Verdict != "UNKNOWN" || !check.Done || len(check.Reasons) != 0 || len(check.Findings) != 0 {
			t.Fatalf("%s: %d\n%s", how, code, stdout)
		}
	}
	for _, format := range []string{"human", "markdown", "json"} {
		for _, redact := range []bool{false, true} {
			args := []string{"--old", renderFile(t, "old.yaml", object("planted-one")), "--old-again", renderFile(t, "again.yaml", object("planted-two")),
				"--new", renderFile(t, "new.yaml", next), "--format", format}
			args = append(args, compareDeclared...)
			if redact {
				args = append(args, "--redact")
			}
			_, stdout, stderr := compareRun(t, args...)
			for _, want := range []string{sumWords, "spec.template.metadata.annotations", "metadata.annotations"} {
				if !strings.Contains(stdout, want) {
					t.Errorf("%s redact=%v: no %q\n%s", format, redact, want, stdout)
				}
			}
			if named := strings.Contains(stdout, "checksum/secret"); named == redact {
				t.Errorf("%s redact=%v: annotation name\n%s", format, redact, stdout)
			}
			if strings.Contains(stdout+stderr, "planted-") {
				t.Errorf("%s redact=%v: a value is printed\n%s", format, redact, stdout)
			}
		}
	}
}

func TestCompareRealChangeNextToRandomAnnotation(t *testing.T) {
	switchCompare(t)
	next := strings.NewReplacer("      app: web\n  template", "      app: web2\n  template",
		"        app: web\n      annotations", "        app: web2\n      annotations").Replace(annotatedTemplate("planted-three"))
	for how, args := range declaredAndNot() {
		code, report, stdout := compareReport(t, annotatedTemplate("planted-one"), annotatedTemplate("planted-two"), next, args...)
		check := report.Checks[checkOf(t, report, "fixed-fields")]
		if code != ExitBlocked || !check.Done || len(check.Findings) != 1 || !check.Findings[0].Blocked ||
			!strings.HasPrefix(check.Findings[0].Field, "spec.selector") || strings.Contains(stdout, "planted-") {
			t.Fatalf("%s: %d\n%s", how, code, stdout)
		}
	}
}

// Every other difference between the two renders of the installed version
// leaves the check not done, with a random annotation beside it too.
func TestCompareOtherDifferencesLeaveFieldsNotDone(t *testing.T) {
	switchCompare(t)
	one, two := annotatedTemplate("planted-one"), annotatedTemplate("planted-two")
	edit := func(text, old, new string) string {
		out := strings.Replace(text, old, new, 1)
		if out == text {
			t.Fatalf("no %q in %s", old, text)
		}
		return out
	}
	env := func(first, second string) string {
		return "        env:\n        - {name: " + first + ", value: x}\n        - {name: " + second + ", value: x}\n"
	}
	pod := func(sum string) string {
		return "---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n  namespace: shop\n  annotations:\n    checksum/config: \"" + sum + "\"\nspec:\n  containers:\n  - {name: a, image: \"registry.example/a:1.0.0\"}\n"
	}
	custom := func(sum string) string {
		return "---\napiVersion: batch/v2\nkind: CronJob\nmetadata:\n  name: j\n  namespace: shop\n  annotations:\n    checksum/config: \"" + sum + "\"\nspec: {}\n"
	}
	noted := func(value string) string {
		return object3("ConfigMap", "c", "  namespace: shop\n  annotations:\n    "+value+"\ndata: {k: v}\n")
	}
	for name, pair := range map[string][2]string{
		"selector":           {one, edit(two, "      app: web\n  template", "      app: planted-label\n  template")},
		"template label":     {one, edit(two, "        app: web\n      annotations", "        app: planted-label\n      annotations")},
		"argument":           {one, edit(two, "VALUE-FROM-THE-USER", "planted-token")},
		"list order":         {one + env("A", "B"), two + env("B", "A")},
		"list length":        {one, two + "      - {name: side, image: \"registry.example/side:1.0.0\"}\n"},
		"annotations once":   {compareDeployment, two},
		"not a string":       {one, edit(two, "checksum/secret: \"planted-two\"", "checksum/secret: {a: planted-two}")},
		"object name":        {one + noted("a: b"), two + strings.Replace(noted("a: b"), "name: c\n", "name: c-planted\n", 1)},
		"hook annotation":    {one + noted("helm.sh/resource-policy: planted-one"), two + noted("helm.sh/resource-policy: planted-two")},
		"sync options":       {one + noted("argocd.argoproj.io/sync-options: Prune=false"), two + noted("argocd.argoproj.io/sync-options: Prune=true")},
		"pod annotation":     {one + pod("planted-one"), two + pod("planted-two")},
		"kind not in tables": {one + custom("planted-one"), two + custom("planted-two")},
		"config data":        {one + object3("ConfigMap", "d", "  namespace: shop\ndata: {k: planted-one}\n"), two + object3("ConfigMap", "d", "  namespace: shop\ndata: {k: planted-two}\n")},
	} {
		for how, args := range declaredAndNot() {
			t.Log(name, how)
			code, report, stdout := compareReport(t, pair[0], pair[1], strings.Replace(pair[0], "web:1.0.0", "web:2.0.0", 1), args...)
			check := report.Checks[checkOf(t, report, "fixed-fields")]
			if code == ExitOK || check.Done || len(check.Reasons) == 0 {
				t.Errorf("%s, %s: %d\n%s", name, how, code, stdout)
			}
			for _, never := range []string{"planted-one", "planted-two", "planted-token", "VALUE-FROM-THE-USER"} {
				if strings.Contains(stdout, never) {
					t.Errorf("%s, %s holds %q:\n%s", name, how, never, stdout)
				}
			}
		}
	}
}

// An object the second render of the installed version lacks: the advice does
// not ask for an --old-again that was given.
func TestCompareObjectMissingFromSecondRender(t *testing.T) {
	switchCompare(t)
	other := object3("ConfigMap", "c", "  namespace: shop\ndata: {k: v}\n")
	code, report, stdout := compareReport(t, compareDeployment+other, other, compareChanged()+other, compareDeclared...)
	check := report.Checks[checkOf(t, report, "fixed-fields")]
	if code == ExitBlocked || check.Done || len(check.Findings) != 1 || check.Findings[0].Blocked {
		t.Fatalf("control: %d\n%s", code, stdout)
	}
	if strings.Contains(stdout, "add --old-again") || !strings.Contains(stdout, "--old-again does not hold this object once") {
		t.Errorf("the advice:\n%s", stdout)
	}
}

// Who gave folders has no old and old-again file to compare.
func TestCompareStepOverFoldersNamesNoFiles(t *testing.T) {
	switchCompare(t)
	folder := func(text string) string {
		path := t.TempDir()
		if err := os.WriteFile(filepath.Join(path, "all.yaml"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	old := compareDeployment
	again := strings.NewReplacer("      app: web\n  template", "      app: web3\n  template", "web:1.0.0", "web:1.0.1").Replace(old)
	for name, side := range map[string]func(string) string{"folders": folder, "files": func(text string) string { return renderFile(t, "r.yaml", text) }} {
		args := []string{"--old", side(old), "--old-again", side(again), "--new", side(webImage("2.0.0"))}
		_, stdout, stderr := compareRun(t, append(args, compareDeclared...)...)
		want, never := "diff -r OLDDIR OLDAGAINDIR", "OLDFILE"
		if name == "files" {
			want, never = "diff OLDFILE OLDAGAINFILE", "OLDDIR"
		}
		if !strings.Contains(stdout, want) || strings.Contains(stdout, never) {
			t.Errorf("%s:\n%s\n%s", name, stdout, stderr)
		}
	}
	args := []string{"--old", folder(old), "--old-again", renderFile(t, "r.yaml", again), "--new", folder(webImage("2.0.0"))}
	_, stdout, _ := compareRun(t, append(args, compareDeclared...)...)
	if strings.Contains(stdout, "OLDFILE") || strings.Contains(stdout, "OLDDIR") || !strings.Contains(stdout, "--old-again") {
		t.Errorf("one folder:\n%s", stdout)
	}
}
