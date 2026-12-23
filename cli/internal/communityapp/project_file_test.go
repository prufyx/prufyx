// SPDX-License-Identifier: AGPL-3.0-only

//go:build darwin || linux

package communityapp

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const projectFileMinimal = `apiVersion: prufyx.io/v1alpha1
kind: ProjectSources
repository: example/operator
products:
  - name: operator
    tagPrefix: v
`

func projectFileRepo(t *testing.T, content string) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".prufyx-project.yaml"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func projectFile(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), append([]string{"project-file"}, args...), &stdout, &stderr, "test")
	return code, stdout.String(), stderr.String()
}

func TestProjectFileCheckAccepted(t *testing.T) {
	dir := projectFileRepo(t, projectFileMinimal+"    chart: {repository: example/charts, path: charts/operator}\n")
	code, out, errOut := projectFile("check", dir)
	if code != ExitOK || errOut != "" {
		t.Fatal(code, errOut)
	}
	for _, want := range []string{".prufyx-project.yaml: accepted (form)", "operator", "tags v*", "not checked here, needs its own word", "tags       not checked", "Takes effect from the first release that contains this file.", "GitHub shows a release"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in\n%s", want, out)
		}
	}
	for _, never := range []string{"PASS", "SAFE", "compatible"} {
		if strings.Contains(out, never) {
			t.Fatalf("says %q:\n%s", never, out)
		}
	}
}

func TestProjectFileCheckTagsInEitherOrder(t *testing.T) {
	dir := projectFileRepo(t, projectFileMinimal)
	tags := filepath.Join(dir, "tags.txt")
	if err := os.WriteFile(tags, []byte("v1.0.0\nv1.1.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"check", dir, "--tags", tags}, {"check", "--tags", tags, dir}, {"check", "--tags=" + tags, dir}} {
		code, out, errOut := projectFile(args...)
		if code != ExitOK || !strings.Contains(out, "2 placed, 0 not placed") {
			t.Fatal(args, code, out, errOut)
		}
	}
}

func TestProjectFileCheckDefaultsToTheCurrentFolder(t *testing.T) {
	t.Chdir(projectFileRepo(t, projectFileMinimal))
	if code, out, errOut := projectFile("check"); code != ExitOK || !strings.Contains(out, "accepted (form)") {
		t.Fatal(code, out, errOut)
	}
}

func TestProjectFileCheckRefused(t *testing.T) {
	dir := projectFileRepo(t, projectFileMinimal+"    command: make\n")
	code, out, errOut := projectFile("check", dir)
	if code != ExitUsage || out != "" {
		t.Fatal(code, out)
	}
	for _, want := range []string{"not accepted", "FIELD_UNKNOWN", "line 7", "products[0].command"} {
		if !strings.Contains(errOut, want) {
			t.Fatalf("missing %q in %s", want, errOut)
		}
	}
}

func TestProjectFileCheckNamesEveryTagNotPlaced(t *testing.T) {
	dir := projectFileRepo(t, projectFileMinimal)
	tags := filepath.Join(dir, "tags.txt")
	if err := os.WriteFile(tags, []byte("v1.0.0\nzeta\nalpha-1.0.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := projectFile("check", dir, "--tags", tags)
	if code != ExitUsage || out != "" {
		t.Fatal(code, out)
	}
	for _, want := range []string{"TAG_NOT_PLACED", `"zeta"`, `"alpha-1.0.0"`} {
		if !strings.Contains(errOut, want) {
			t.Fatalf("missing %q in %s", want, errOut)
		}
	}
}

func TestProjectFileUsage(t *testing.T) {
	dir := projectFileRepo(t, projectFileMinimal)
	for _, args := range [][]string{nil, {"fix"}, {"check", dir, dir}, {"check", "--tags"}, {"check", "--tags="}, {"check", "--tags", "a", "--tags", "b"}, {"check", "--repository", "a/b"}, {"check", "-x"}, {"check", ""}} {
		code, out, errOut := projectFile(args...)
		if code != ExitUsage || out != "" || errOut == "" {
			t.Fatal(args, code, out, errOut)
		}
	}
	for _, args := range [][]string{{"help"}, {"--help"}, {"check", "--help"}, {"check", "-h"}} {
		code, out, _ := projectFile(args...)
		if code != ExitOK || !strings.Contains(out, "prufyx project-file check [DIR] [--tags FILE]") {
			t.Fatal(args, code, out)
		}
	}
	if code, out := helpOut(t, "help", "project-file"); code != ExitOK || !strings.Contains(out, "prufyx project-file check") {
		t.Fatal(code, out)
	}
}

// The three published examples are accepted as they are shipped.
func TestProjectFileExamples(t *testing.T) {
	root, err := filepath.EvalSymlinks(filepath.Join("..", "..", "examples", "project-file"))
	if err != nil {
		t.Fatal(err)
	}
	root, err = filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"one-operator", "chart-elsewhere", "several-products"} {
		dir := filepath.Join(root, name)
		code, out, errOut := projectFile("check", dir, "--tags", filepath.Join(dir, "tags.txt"))
		if code != ExitOK || !strings.Contains(out, " 0 not placed") {
			t.Fatal(name, code, out, errOut)
		}
	}
}
