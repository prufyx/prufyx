// SPDX-License-Identifier: AGPL-3.0-only

package intake

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func carriedDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func carriedNames(t *testing.T, dir string, options Options) []string {
	t.Helper()
	workspace, err := Open([]string{dir}, options)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, source := range workspace.CarriedConfigs {
		names = append(names, filepath.Base(source.Display))
	}
	return names
}

const carriedManifest = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n"

// TestCarriedConfigs: which unread text is taken to write node settings.
func TestCarriedConfigs(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		file, text string
		carried    bool
	}{
		"a quoted disable key":     {"main.tf", "  \"disable-agent\" = true\n", true},
		"a nested disable key":     {"vars.yaml", "k3s:\n  disable-agent: true\n", true},
		"a nested list key":        {"vars.yaml", "k3s:\n  kubelet-arg: [v=2]\n", true},
		"a nix configuration":       {"configuration.nix", "services.k3s.extraConfig = { \"kube-apiserver-arg\" = [ \"insecure-port=0\" ]; };\n", true},
		"a disable option in text": {"run.sh", "app --disable-agent=true\n", false},
		"a nested key of an app":   {"values.yaml", "app:\n  disable-metrics: true\n", false},
		"unrelated terraform":      {"main.tf", "bucket = \"logs\"\n", false},
		"a file not searched":      {"notes.txt", "kubelet-arg\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := carriedNames(t, carriedDir(t, map[string]string{c.file: c.text}), Options{})
			if (len(got) == 1) != c.carried {
				t.Errorf("carried %v, want %t", got, c.carried)
			}
		})
	}
}

// Past the bound a file is not read and holds.
func TestCarriedSearchBound(t *testing.T) {
	t.Parallel()
	dir := carriedDir(t, map[string]string{"a.yaml": carriedManifest, "one.tf": "x\n", "two.tf": "x\n"})
	if got := carriedNames(t, dir, Options{}); len(got) != 0 {
		t.Errorf("within the bound: %v", got)
	}
	if got := carriedNames(t, dir, Options{Limits: Limits{Files: 1}}); !slices.Equal(got, []string{"two.tf"}) {
		t.Errorf("past the file bound: %v", got)
	}
}

// The same bytes read as a manifest and only searched are not the same input.
func TestCarriedDigestMarksSearched(t *testing.T) {
	t.Parallel()
	digest := func(name string) string {
		dir := carriedDir(t, map[string]string{"a.yaml": carriedManifest, name: carriedManifest})
		workspace, err := Open([]string{dir}, Options{})
		if err != nil {
			t.Fatal(err)
		}
		return workspace.Digest
	}
	if digest("b.yaml") == digest("b.sh") {
		t.Error("a searched file and a manifest give one digest")
	}
}

// A searched file is part of the input digest. One the permission policy would
// refuse in a manifest is held and refuses nothing.
func TestCarriedSearchIsInput(t *testing.T) {
	t.Parallel()
	dir := carriedDir(t, map[string]string{"a.yaml": carriedManifest})
	before, err := Open([]string{dir}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "run.sh")
	if err := os.WriteFile(script, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	after, err := Open([]string{dir}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if before.Digest == after.Digest {
		t.Error("the digest does not cover the searched file")
	}
	for _, c := range []struct {
		mode   os.FileMode
		policy PermissionPolicy
	}{{0o666, RefuseWritable}, {0o775, RefuseWritable}, {0o755, Strict}} {
		if err := os.Chmod(script, c.mode); err != nil {
			t.Fatal(err)
		}
		workspace, err := Open([]string{dir}, Options{Permissions: c.policy})
		if err != nil {
			t.Fatalf("mode %o: %v", c.mode, err)
		}
		// The text holds no setting: only holding it unopened names it.
		if len(workspace.CarriedConfigs) != 1 || len(workspace.UnreadNodes) != 1 || workspace.Digest != before.Digest {
			t.Errorf("mode %o: not held unopened: %v", c.mode, workspace.CarriedConfigs)
		}
	}
}
