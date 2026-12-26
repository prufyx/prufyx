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
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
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
	want := []string{"b.yaml", "c.yaml", "d.yaml", "e.yaml", "f.yaml.j2", "g.yml.enc", "link"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
