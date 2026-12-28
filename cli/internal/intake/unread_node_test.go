// SPDX-License-Identifier: AGPL-3.0-only

package intake

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestUnreadNodes: which entries of a directory may be a k3s configuration file
// that was not read.
func TestUnreadNodes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for name, text := range map[string]string{
		"a.yaml":          "kubelet-arg: [v=2]\n",
		"b.yaml":          "kubelet-arg: {{ .Args }}\n",
		"c.yaml":          "- one\n",
		"d.yaml":          "kubelet-arg: [v=2]\nsops: {mac: x}\n",
		"e.yaml":          "token: x\n---\nkubelet-arg: [v=2]\n",
		"f.yaml.j2":       "kubelet-arg: [v=2]\n",
		"g.yml.enc":       "x\n",
		"h.yaml":          "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n",
		"i.yaml":          "apiVersion: v1\nkind: List\nitems: [1]\n",
		"notes.txt":       "x\n",
		"README.md":       "x\n",
		"values.yaml":     "replicas: 1\n",
		"z-empty.yaml":    "",
		"z-comments.yaml": "# x\n",
		// Empty documents before the keys, and one start marker.
		"j.yaml": "---\n---\nkubelet-arg: [v=2]\n",
		"k.yaml": "# x\n---\nkubelet-arg: [v=2]\n",
		// Templates by name.
		"l.j2":       "x\n",
		"m.jinja":    "x\n",
		"n.jinja2":   "x\n",
		"o.TMPL":     "x\n",
		"p.tpl":      "x\n",
		"q.gotmpl":   "x\n",
		"r.tftpl":    "x\n",
		"r.erb":      "x\n",
		"r.ctmpl":    "x\n",
		"r.envsubst": "x\n",
		"r.mustache": "x\n",
		"r.template": "x\n",
		"r.hbs":      "x\n",
		"r.liquid":   "x\n",
		"r.njk":      "x\n",
		// Template marks in comments of a file that may be a node file. A shell
		// variable in a comment is no mark: s3.yaml is read.
		"s1.yaml": "# {{ if .X }}\nkubelet-arg: [v=2]\n# {{ end }}\n",
		"s2.yaml": "kubelet-arg: [v=2] # {% if x %}\n",
		"s3.yaml": "# ${ARGS}\ntoken: x\n",
		"s4.yaml": "# {{ .Config }}\n",
		"s5.yaml": "#<% if x %>\nkubelet-arg: [v=2]\n",
		// The same in Kubernetes objects only, and a plain comment.
		"t1.yaml": "# {{ if .X }}\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n",
		"t2.yaml": "# set {name} here\nkubelet-arg: [v=2]\n",
		// Hidden directories: a tool's own, and any other.
		".git/x.yaml":    "kubelet-arg: [v=2]\n",
		".github/x.yaml": "kubelet-arg: [v=2]\n",
		".k3s/x.yaml":    "kubelet-arg: [v=2]\n",
	} {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("a.yaml", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	workspace, err := Open([]string{dir}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, source := range workspace.UnreadNodes {
		got = append(got, filepath.Base(source.Display))
	}
	// a.yaml, k.yaml and t2.yaml carry the keys under a name that is not one
	// for certain: they are not read as a node file and may be one.
	want := []string{".k3s", "a.yaml", "b.yaml", "c.yaml", "d.yaml", "e.yaml", "f.yaml.j2", "g.yml.enc",
		"j.yaml", "k.yaml", "l.j2", "link", "m.jinja", "n.jinja2", "o.TMPL", "p.tpl", "q.gotmpl",
		"r.ctmpl", "r.envsubst", "r.erb", "r.hbs", "r.liquid", "r.mustache", "r.njk", "r.template", "r.tftpl",
		"s1.yaml", "s2.yaml", "s4.yaml", "s5.yaml", "t2.yaml"}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
