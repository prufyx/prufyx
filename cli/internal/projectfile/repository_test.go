// SPDX-License-Identifier: AGPL-3.0-only

//go:build darwin || linux

package projectfile

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const full = minimal + `    definitions:
      - path: config/crd/bases
    chart:
      path: charts/operator
      tagPrefix: operator-
    changelog: CHANGELOG.md
otherTags: [nightly-, docs-, latest]
`

// repo makes a folder with the given files; a path ending in "/" is a folder.
func repo(t *testing.T, project string, files ...string) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if project != "" {
		write(t, dir, FileName, project)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "/") {
			if err := os.MkdirAll(filepath.Join(dir, name), 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		write(t, dir, name, "a: 1\n")
	}
	return dir
}

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func link(t *testing.T, target, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

func complete(t *testing.T) string {
	return repo(t, full, "config/crd/bases/a.yaml", "config/crd/bases/sub/b.yml", "config/crd/bases/README.md", "charts/operator/Chart.yaml", "CHANGELOG.md")
}

func TestCheckFindsThePlaces(t *testing.T) {
	result, err := Check(complete(t), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Products) != 1 || result.Tags != nil {
		t.Fatalf("%+v", result)
	}
	p := result.Products[0]
	if len(p.Definitions) != 1 || p.Definitions[0].Files != 2 {
		t.Fatalf("%+v", p.Definitions)
	}
}

func TestCheckDefinitionsMayBeOneFile(t *testing.T) {
	dir := repo(t, with("    definitions: [{path: deploy/crds.yaml}]\n"), "deploy/crds.yaml")
	result, err := Check(dir, "")
	if err != nil || result.Products[0].Definitions[0].Files != 1 {
		t.Fatal(result, err)
	}
}

// A chart in another repository is not looked up here.
func TestCheckDoesNotLookUpAnotherRepository(t *testing.T) {
	dir := repo(t, with("    chart: {repository: example/charts, path: charts/operator}\n"))
	if _, err := Check(dir, ""); err != nil {
		t.Fatal(err)
	}
	// Naming this repository as the chart's is this repository.
	dir = repo(t, with("    chart: {repository: example/operator, path: charts/operator}\n"))
	_, err := Check(dir, "")
	wantCode(t, err, PathNotFound)
	// In any letter case.
	dir = repo(t, with("    chart: {repository: Example/Operator, path: charts/operator}\n"))
	_, err = Check(dir, "")
	wantCode(t, err, PathNotFound)
}

// A folder with two reasons to refuse it gives the one of the first name, every
// time.
func TestCheckRefusalDoesNotDependOnListingOrder(t *testing.T) {
	for _, c := range []struct {
		link, nested string
		code         Code
	}{
		{"crds/a-link", "crds/b-repo", ValueNotAllowed},
		{"crds/b-link", "crds/a-repo", PathNotFound},
	} {
		dir := repo(t, with("    definitions: [{path: crds}]\n"), "crds/c.yaml", c.nested+"/.git", c.nested+"/a.yaml")
		link(t, "c.yaml", filepath.Join(dir, c.link))
		for range 64 {
			_, err := Check(dir, "")
			wantCode(t, err, c.code)
		}
	}
}

func TestCheckMissingPlaces(t *testing.T) {
	cases := []struct {
		name, lines string
		files       []string
		field       string
	}{
		{"definitions", "    definitions: [{path: config/crd}]\n", nil, "products[0].definitions[0].path"},
		{"empty definitions folder", "    definitions: [{path: config}]\n", []string{"config/"}, "products[0].definitions[0].path"},
		{"no definition files", "    definitions: [{path: config}]\n", []string{"config/README.md"}, "products[0].definitions[0].path"},
		{"definitions file of another kind", "    definitions: [{path: a.txt}]\n", []string{"a.txt"}, "products[0].definitions[0].path"},
		{"other spelling", "    changelog: Changelog.md\n", []string{"CHANGELOG.md"}, "products[0].changelog"},
		{"changelog is a folder", "    changelog: docs\n", []string{"docs/a.md"}, "products[0].changelog"},
		{"chart without Chart.yaml", "    chart: {path: charts/operator}\n", []string{"charts/operator/values.yaml"}, "products[0].chart.path"},
		{"chart is a file", "    chart: {path: Chart.yaml}\n", []string{"Chart.yaml"}, "products[0].chart.path"},
		{"under a file", "    changelog: a/b\n", []string{"a"}, "products[0].changelog"},
		{"nested repository", "    definitions: [{path: dep/crds}]\n", []string{"dep/.git", "dep/crds/a.yaml"}, "products[0].definitions[0].path"},
		{"nested repository below", "    definitions: [{path: crds}]\n", []string{"crds/dep/.git", "crds/dep/a.yaml", "crds/b.yaml"}, "products[0].definitions[0].path"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Check(repo(t, with(c.lines), c.files...), "")
			refused := wantCode(t, err, PathNotFound)
			if refused.Field != c.field || refused.Line == 0 {
				t.Fatalf("%+v", refused)
			}
		})
	}
}

// No symbolic link is followed, wherever it points: outside the repository or
// inside it.
func TestCheckRefusesSymlinks(t *testing.T) {
	outside := repo(t, "", "crds/a.yaml", "CHANGELOG.md", "chart/Chart.yaml", "project.yaml")
	cases := []struct {
		name, lines, at, target string
		files                   []string
	}{
		{"folder out", "    definitions: [{path: crds}]\n", "crds", filepath.Join(outside, "crds"), nil},
		{"folder in", "    definitions: [{path: crds}]\n", "crds", "real", []string{"real/a.yaml"}},
		{"file out", "    changelog: CHANGELOG.md\n", "CHANGELOG.md", filepath.Join(outside, "CHANGELOG.md"), nil},
		{"parent component", "    definitions: [{path: link/crds}]\n", "link", outside, nil},
		{"entry inside definitions", "    definitions: [{path: crds}]\n", "crds/b.yaml", filepath.Join(outside, "CHANGELOG.md"), []string{"crds/a.yaml"}},
		{"Chart.yaml", "    chart: {path: c}\n", "c/Chart.yaml", filepath.Join(outside, "chart/Chart.yaml"), []string{"c/values.yaml"}},
		{"relative escape", "    changelog: CHANGELOG.md\n", "CHANGELOG.md", "../../../../etc/hostname", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := repo(t, with(c.lines), c.files...)
			link(t, c.target, filepath.Join(dir, c.at))
			_, err := Check(dir, "")
			wantCode(t, err, ValueNotAllowed)
		})
	}
}

func TestCheckRefusesALinkedOrSpecialProjectFile(t *testing.T) {
	outside := repo(t, "", "project.yaml")
	write(t, outside, "project.yaml", minimal)
	dir := repo(t, "")
	link(t, filepath.Join(outside, "project.yaml"), filepath.Join(dir, FileName))
	_, err := Check(dir, "")
	wantCode(t, err, ValueNotAllowed)

	fifo := repo(t, "")
	if err := syscall.Mkfifo(filepath.Join(fifo, FileName), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = Check(fifo, "")
	wantCode(t, err, ValueNotAllowed)

	folder := repo(t, "", FileName+"/")
	_, err = Check(folder, "")
	wantCode(t, err, ValueNotAllowed)
}

func TestCheckTooLargeFile(t *testing.T) {
	_, err := Check(repo(t, with("# "+strings.Repeat("a", 1<<20)+"\n")), "")
	wantCode(t, err, FileTooLarge)
}

func TestCheckNoFile(t *testing.T) {
	_, err := Check(repo(t, ""), "")
	wantCode(t, err, PathNotFound)
	for _, wrong := range []string{"prufyx.yaml", ".prufyx.yaml"} {
		dir := repo(t, "")
		// The wrongly named file is not opened: its content does not matter.
		if err := os.WriteFile(filepath.Join(dir, wrong), []byte("x"), 0); err != nil {
			t.Fatal(err)
		}
		_, err := Check(dir, "")
		refused := wantCode(t, err, PathNotFound)
		if !strings.Contains(refused.Error(), "its name is "+FileName) {
			t.Fatal(refused)
		}
	}
}

func tags(t *testing.T, content string) string {
	t.Helper()
	dir := repo(t, "")
	write(t, dir, "tags", content)
	return filepath.Join(dir, "tags")
}

func TestCheckPlacesTags(t *testing.T) {
	result, err := Check(complete(t), tags(t, "v1.0.0\nv1.1.0\r\nv1.1.0-rc.1\noperator-0.3.0\nnightly-20261201\ndocs-old\nlatest\n\n"))
	if err != nil {
		t.Fatal(err)
	}
	got := result.Tags
	if got.Placed != 7 || len(got.NotPlaced) != 0 || got.Other != 3 {
		t.Fatalf("%+v", got)
	}
	p := got.Products[0]
	if p.Name != "operator" || p.Releases != 2 || p.Suffixed != 1 || p.Chart != 1 {
		t.Fatalf("%+v", p)
	}
}

func TestCheckTagsOfSeveralProducts(t *testing.T) {
	project := minimal + "  - name: cli\n    tagPrefix: release/cli/v\n  - name: plain\n    tagPrefix: \"\"\n"
	result, err := Check(repo(t, project), tags(t, "v1.0.0\nrelease/cli/v2.0.0\n3.0.0\n"))
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range result.Tags.Products {
		if p.Releases != 1 {
			t.Fatalf("%d %+v", i, p)
		}
	}
}

func TestCheckTagNotPlaced(t *testing.T) {
	cases := map[string]string{
		"unknown prefix":                  "other-1.0.0",
		"not a version":                   "snapshot",
		"two parts":                       "v1.2",
		"four parts":                      "v1.2.3.4",
		"leading zero":                    "v01.2.3",
		"release shape under other tags":  "nightly-1.2.3",
		"release with build under others": "docs-1.2.3+build",
		"other separator":                 "v1.2.3_1",
		"not printable":                   "v1.0.0\x1b[31m",
		"space":                           "v1.0.0 x",
		"very long":                       "v" + strings.Repeat("9", 300),
	}
	for name, tag := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Check(complete(t), tags(t, "v1.0.0\n"+tag+"\n"))
			refused := wantCode(t, err, TagNotPlaced)
			if len(refused.Tags) != 1 || strings.ContainsAny(refused.Tags[0], "\x1b ") || len(refused.Tags[0]) > 120 {
				t.Fatalf("%q", refused.Tags)
			}
		})
	}
}

// Here the declared prefixes would otherwise hide plain releases.
func TestCheckOtherTagsNeverHideAFinalRelease(t *testing.T) {
	project := strings.Replace(minimal, "tagPrefix: v", "tagPrefix: release/v", 1) + "otherTags: [v]\n"
	_, err := Check(repo(t, project), tags(t, "release/v1.0.0\nv1.2.3\nv-old\n"))
	refused := wantCode(t, err, TagNotPlaced)
	if len(refused.Tags) != 1 || refused.Tags[0] != "v1.2.3" {
		t.Fatalf("%q", refused.Tags)
	}
}

func TestCheckTagsFileRefusals(t *testing.T) {
	_, err := Check(complete(t), tags(t, "\n\n"))
	wantCode(t, err, ValueNotAllowed)
	_, err = Check(complete(t), tags(t, strings.Repeat("v1.0.0\n", 1<<18)))
	wantCode(t, err, FileTooLarge)
	_, err = Check(complete(t), filepath.Join(repo(t, ""), "absent"))
	wantCode(t, err, PathNotFound)
	_, err = Check(complete(t), repo(t, ""))
	wantCode(t, err, ValueNotAllowed)
}

func TestCheckFolderCannotBeOpened(t *testing.T) {
	_, err := Check(filepath.Join(repo(t, ""), "absent"), "")
	wantCode(t, err, PathNotFound)
}
