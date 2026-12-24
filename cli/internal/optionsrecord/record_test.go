// SPDX-License-Identifier: AGPL-3.0-only

package optionsrecord

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

const good = `{
 "accepted": [{"allowed": ["a", "b"], "default": "a", "name": "alpha", "proof": "help", "takesValue": true},
  {"allowed": null, "default": null, "name": "beta", "proof": "start", "takesValue": null}],
 "deprecated": [{"name": "alpha"}],
 "forms": null,
 "image": {"digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000", "platform": "linux/amd64", "repository": "registry.example/demo"},
 "moving": null,
 "program": "demo",
 "project": "demo",
 "refused": [{"name": "gone", "newName": "alpha"}],
 "release": "1.2.3",
 "schema": "prufyx.io/program-options/v1",
 "start": {"args": [], "entrypoint": ["/bin/demo"]},
 "subcommand": "serve",
 "tool": {"reader": "own-flags", "version": "1"}
}
`

func TestParseReadsARecord(t *testing.T) {
	record, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	a, accepted := record.Accepted("alpha")
	newName, isRefused := record.Refused("gone")
	if !accepted || a.TakesValue == nil || !*a.TakesValue || !isRefused || newName != "alpha" || !record.Deprecated("alpha") ||
		record.Path() != "demo/1.2.3/demo.serve.linux-amd64.json" {
		t.Fatalf("%+v", record)
	}
}

func TestParseReadsAReleaseWrittenWithV(t *testing.T) {
	raw := strings.Replace(good, `"release": "1.2.3"`, `"release": "v1.2.3"`, 1)
	record, err := Parse([]byte(raw))
	if err != nil || record.Release != "v1.2.3" || record.Path() != "demo/v1.2.3/demo.serve.linux-amd64.json" {
		t.Fatal(record, err)
	}
	for _, release := range []string{"v", "vv1.2.3", "V1.2.3", "va", "v../x"} {
		raw := strings.Replace(good, `"release": "1.2.3"`, `"release": "`+release+`"`, 1)
		if record, err := Parse([]byte(raw)); record != nil || !errors.Is(err, ErrRecord) {
			t.Errorf("%s: %v %v", release, record, err)
		}
	}
}

// A folder and its record are of one release with or without the v.
func TestLoadTakesTheReleaseWithAndWithoutV(t *testing.T) {
	load := func(folder, release string) error {
		dir := filepath.Join(t.TempDir(), "records")
		full := filepath.Join(dir, "demo", folder, "demo.serve.linux-amd64.json")
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		raw := strings.Replace(good, `"release": "1.2.3"`, `"release": "`+release+`"`, 1)
		if err := os.WriteFile(full, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(dir)
		return err
	}
	for _, pair := range [][2]string{{"v1.2.3", "v1.2.3"}, {"v1.2.3", "1.2.3"}, {"1.2.3", "v1.2.3"}} {
		if err := load(pair[0], pair[1]); err != nil {
			t.Errorf("%v: %v", pair, err)
		}
	}
	for _, pair := range [][2]string{{"vv1.2.3", "1.2.3"}, {"vv1.2.3", "v1.2.3"}, {"V1.2.3", "1.2.3"}, {"v1.2.4", "1.2.3"}, {"v", "1.2.3"}} {
		if err := load(pair[0], pair[1]); !errors.Is(err, ErrRecord) {
			t.Errorf("%v: %v", pair, err)
		}
	}
}

// A release is the tag as published: it may carry the project's own name, and a
// project's name may hold an underscore. Nothing else is taken.
func TestLoadTakesAPublishedTag(t *testing.T) {
	load := func(project, folder, release string) error {
		dir := filepath.Join(t.TempDir(), "records")
		full := filepath.Join(dir, project, folder, "demo.serve.linux-amd64.json")
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		raw := strings.Replace(good, `"release": "1.2.3"`, `"release": "`+release+`"`, 1)
		raw = strings.Replace(raw, `"project": "demo"`, `"project": "`+project+`"`, 1)
		if err := os.WriteFile(full, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(dir)
		return err
	}
	for _, test := range [][3]string{
		{"mimir", "mimir-2.11.0", "mimir-2.11.0"},
		{"mimir", "mimir-v2.11.0", "mimir-v2.11.0"},
		{"mimir", "mimir-v2.11.0", "mimir-2.11.0"},
		{"k8s-csi", "k8s-csi-1.0", "k8s-csi-1.0"},
		{"mysqld_exporter", "v0.21.0", "v0.21.0"},
		{"mysqld_exporter", "mysqld_exporter-0.21.0", "mysqld_exporter-0.21.0"},
	} {
		if err := load(test[0], test[1], test[2]); err != nil {
			t.Errorf("%v: %v", test, err)
		}
	}
	for _, release := range []string{"other-2.11.0", "mimir-", "mimir-v", "mimir-vv2", "mimir_2.11.0", "mimir2.11.0",
		"mimir-mimir-2", "vmimir-2", "v-mimir-2", "Mimir-2", "mimir-rc-2"} {
		if err := load("mimir", release, release); !errors.Is(err, ErrRecord) {
			t.Errorf("release %s: %v", release, err)
		}
	}
	// The folder and the content name the same prefix.
	for _, pair := range [][2]string{{"2.11.0", "mimir-2.11.0"}, {"mimir-2.11.0", "2.11.0"}} {
		if err := load("mimir", pair[0], pair[1]); !errors.Is(err, ErrRecord) {
			t.Errorf("%v: %v", pair, err)
		}
	}
	for _, project := range []string{"_demo", "Demo_x", "demo.x", "demo x"} {
		if err := load(project, "1.2.3", "1.2.3"); !errors.Is(err, ErrRecord) {
			t.Errorf("project %q: %v", project, err)
		}
	}
	for _, project := range []string{"..", "a/b", "a_/../b"} {
		raw := strings.Replace(good, `"project": "demo"`, `"project": "`+project+`"`, 1)
		if record, err := Parse([]byte(raw)); record != nil || !errors.Is(err, ErrRecord) {
			t.Errorf("project %q: %v %v", project, record, err)
		}
	}
}

// The refused file is named, quoted, so that its name cannot write a line.
func TestLoadNamesTheRefusedFile(t *testing.T) {
	for name, test := range map[string]struct{ path, content string }{
		"not a record":   {"demo/1.2.3/demo.serve.linux-amd64.json", "x"},
		"another path":   {"demo/1.2.4/demo.serve.linux-amd64.json", good},
		"a stray file":   {"demo/1.2.3/a\nb.json", "x"},
		"too shallow":    {"demo/note.json", good},
		"a deep folder":  {"demo/1.2.3/deeper/x.json", good},
		"a control name": {"demo/1.2.3/\x1b[31m.json", "x"},
	} {
		if runtime.GOOS == "windows" {
			return
		}
		dir := filepath.Join(t.TempDir(), "records")
		full := filepath.Join(dir, filepath.FromSlash(test.path))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(test.content), 0o600); err != nil {
			t.Fatal(err)
		}
		at := test.path
		if name == "a deep folder" {
			at = "demo/1.2.3/deeper"
		}
		_, err := Load(dir)
		if !errors.Is(err, ErrRecord) || !strings.Contains(err.Error(), strconv.QuoteToASCII(at)) || strings.ContainsAny(err.Error(), "\n\x1b") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	swap := func(old, new string) string {
		out := strings.Replace(good, old, new, 1)
		if out == good {
			t.Fatalf("%q is not in the record", old)
		}
		return out
	}
	for name, raw := range map[string]string{
		"empty":                "",
		"too large":            "{" + strings.Repeat(" ", MaxRecordBytes) + "}\n",
		"unknown field":        swap(`"moving": null,`, `"moving": null, "note": null,`),
		"unknown inner field":  swap(`"name": "gone",`, `"name": "gone", "since": null,`),
		"field missing":        swap(` "forms": null,`+"\n", ""),
		"other case":           swap(`"forms"`, `"Forms"`),
		"keys out of order":    swap("\"program\": \"demo\",\n \"project\": \"demo\",", "\"project\": \"demo\",\n \"program\": \"demo\","),
		"key twice":            swap(`"program": "demo",`, `"program": "demo", "program": "demo",`),
		"names out of order":   swap(`"name": "alpha", "proof": "help"`, `"name": "zeta", "proof": "help"`),
		"name twice":           swap(`"name": "beta"`, `"name": "alpha"`),
		"allowed out of order": swap(`["a", "b"]`, `["b", "a"]`),
		"accepted and refused": swap(`"name": "gone"`, `"name": "beta"`),
		"new name refused":     swap(`"newName": "alpha"`, `"newName": "gone"`),
		"name with dashes":     swap(`"name": "gone"`, `"name": "--gone"`),
		"escaped control":      swap(`"default": "a"`, `"default": "a\u001b[31m"`),
		"direction mark":       swap(`"default": "a"`, "\"default\": \"a‮\""),
		"raw tab":              swap(` "forms"`, "\t\"forms\""),
		"carriage return":      strings.ReplaceAll(good, "\n", "\r\n"),
		"no final newline":     strings.TrimSuffix(good, "\n"),
		"two final newlines":   good + "\n",
		"two objects":          strings.TrimSuffix(good, "\n") + "{}\n",
		"a number":             swap(`"default": "a"`, `"default": 1`),
		"nested too deep":      swap(`"default": "a"`, `"default": [[[[[[[]]]]]]]`),
		"other schema":         swap("program-options/v1", "program-options/v2"),
		"short digest":         swap(strings.Repeat("0", 64), "00"),
		"other platform":       swap("linux/amd64", "windows/amd64"),
		"release as a path":    swap(`"release": "1.2.3"`, `"release": "../x"`),
		"other proof":          swap(`"proof": "start"`, `"proof": "guess"`),
		"not UTF-8":            swap(`"default": "a"`, "\"default\": \"\xff\""),
	} {
		if record, err := Parse([]byte(raw)); record != nil || !errors.Is(err, ErrRecord) {
			t.Errorf("%s: %v %v", name, record, err)
		}
	}
}

func TestLoadRefusesTheWholeDirectory(t *testing.T) {
	const at = "demo/1.2.3/demo.serve.linux-amd64.json"
	layout := func(path string) (string, string) {
		dir := filepath.Join(t.TempDir(), "records")
		full := filepath.Join(dir, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(good), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir, full
	}
	dir, _ := layout(at)
	set, err := Load(dir)
	if err != nil || len(set.Records()) != 1 || !strings.HasPrefix(set.Records()[0].SHA256, "sha256:") {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"at another path": "demo/1.2.4/demo.serve.linux-amd64.json",
		"too shallow":     "demo/demo.serve.linux-amd64.json",
		"too deep":        "demo/1.2.3/x/demo.serve.linux-amd64.json",
	} {
		dir, _ := layout(path)
		if _, err := Load(dir); !errors.Is(err, ErrRecord) {
			t.Errorf("%s: %v", name, err)
		}
	}
	dir, _ = layout(at)
	if err := os.WriteFile(filepath.Join(dir, "demo", "1.2.3", "README.md"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); !errors.Is(err, ErrRecord) {
		t.Errorf("a stray file: %v", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	dir, full := layout(at)
	if err := os.Symlink(full, filepath.Join(dir, "demo", "1.2.3", "link.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); !errors.Is(err, ErrRecord) {
		t.Errorf("a symlink: %v", err)
	}
	link := filepath.Join(t.TempDir(), "link")
	other, _ := layout(at)
	if err := os.Symlink(other, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(link); !errors.Is(err, ErrRecord) {
		t.Errorf("a symlinked directory: %v", err)
	}
	for name, target := range map[string]func(dir, full string) string{
		"a writable file":   func(_, full string) string { return full },
		"a writable folder": func(dir, _ string) string { return filepath.Join(dir, "demo") },
	} {
		dir, full := layout(at)
		if err := os.Chmod(target(dir, full), 0o777); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(dir); !errors.Is(err, ErrRecord) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
