// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

const unreadPort = "kube-apiserver-arg: [insecure-port=0]\n"

// unreadForms are second inputs that may be a k3s configuration file and are
// not read as one.
var unreadForms = map[string]string{
	"unparsable":           "kube-apiserver-arg: {{ .Args }}\n",
	"unparsable elsewhere": "token: {{ .Token }}\nkube-apiserver-arg: [v=2]\n",
	"encrypted":            "kube-apiserver-arg: [\"ENC[AES256_GCM,data:aaaa,type:str]\"]\nsops: {mac: x, version: \"3\"}\n",
	"encrypted whole":      "data: \"ENC[AES256_GCM,data:aaaa,type:str]\"\nsops: {mac: x, version: \"3\"}\n",
	"a list":               "- kube-apiserver-arg: [v=2]\n",
	"a string":             "$ANSIBLE_VAULT;1.1;AES256\n  6162636465\n",
	"a templated string":   "\"{{ .Config }}\"\n",
	"a templated key":      "\"{{ .Key }}\": [v=2]\n",
	"a kind beside":        "kind: Config\nkube-apiserver-arg: [v=2]\n",
	"an apiVersion beside": "apiVersion: v1\ndisable-apiserver: true\n",
	"two documents":        "token: not-a-token\n---\nkube-apiserver-arg: [v=2, insecure-port=0]\n",
}

// TestK3sUnreadFileHoldsTheBlock: a second file that is not read may replace
// the list or disable the component, so the first one does not block, under any
// --fail-on, and the gap names the file and the release.
func TestK3sUnreadFileHoldsTheBlock(t *testing.T) {
	t.Parallel()
	for name, other := range unreadForms {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := k3sCase("1.23.17", "1.24.17", unreadPort, other)
			for _, extra := range [][]string{nil, {"--fail-on", "blocked"}, {"--fail-on", "unknown"}, {"--fail-on", "none"}} {
				c.extra = extra
				result := scanPathCase(t, c)
				if got := refusedIDs(result.Report); result.Exit != scanreport.ExitUnknown || len(got) != 0 {
					t.Fatalf("%v: exit %d, findings %v\n%s", extra, result.Exit, got, gapText(result.Report, ""))
				}
				text := gapText(result.Report, removedReason)
				for _, word := range []string{"--insecure-port, removed in Kubernetes 1.24", "not blocked, it is not known what", "b.yaml", "source: https://"} {
					if !strings.Contains(text, word) {
						t.Errorf("%v: %q is not said:\n%s", extra, word, text)
					}
				}
				if strings.Contains(text, "AES256") || strings.Contains(text, ".Args") {
					t.Errorf("%v: a value of the file is written:\n%s", extra, text)
				}
			}
		})
	}
}

// scanK3sDir scans one directory holding the files, on the 1.24 step of k3s.
func scanK3sDir(t *testing.T, files map[string]string) Result {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return mustScan(t, nil, dir, "--from", "kubernetes=1.23.17", "--to", "kubernetes=1.24.17",
		"--resource-scope-complete", "--target-api-apply-required", "--kubelet-version-min", "1.23.17",
		"--distribution", "k3s", "--now", embeddedNow)
}

// TestK3sSkippedEntriesHoldTheBlock: a template by its name, a hidden directory
// and empty documents before the keys leave it unknown what k3s starts with.
func TestK3sSkippedEntriesHoldTheBlock(t *testing.T) {
	t.Parallel()
	const other = "kube-apiserver-arg: [v=2]\n"
	for name, files := range map[string]map[string]string{
		"leading empty documents": {"a.yaml": "---\n---\n" + unreadPort},
		"j2":                      {"a.yaml": unreadPort, "b.j2": other},
		"jinja":                   {"a.yaml": unreadPort, "b.jinja": other},
		"jinja2":                  {"a.yaml": unreadPort, "b.jinja2": other},
		"tmpl":                    {"a.yaml": unreadPort, "b.tmpl": other},
		"tpl":                     {"a.yaml": unreadPort, "b.tpl": other},
		"gotmpl":                  {"a.yaml": unreadPort, "b.gotmpl": other},
		"a hidden directory":      {"a.yaml": unreadPort, ".k3s/b.yaml": other},
		"tftpl":                   {"a.yaml": unreadPort, "b.tftpl": other},
		"erb":                     {"a.yaml": unreadPort, "b.erb": other},
		"ctmpl":                   {"a.yaml": unreadPort, "b.ctmpl": other},
		"envsubst":                {"a.yaml": unreadPort, "b.envsubst": other},
		"mustache":                {"a.yaml": unreadPort, "b.mustache": other},
		"a condition in comments": {"a.yaml": "# {{ if .Old }}\n" + unreadPort + "# {{ end }}\n"},
		"a jinja comment":         {"a.yaml": "# {% if old %}\n" + unreadPort + "# {% endif %}\n"},
		"a variable in a comment": {"a.yaml": unreadPort, "b.yaml": "token: x # ${ARGS}\n"},
		"comments only":           {"a.yaml": unreadPort, "b.yaml": "# {{ .Config }}\n"},
		"a terraform comment":     {"a.yaml": "# %{ if before_124 }\n" + unreadPort + "# %{ endif }\n"},
		// Folded by YAML into the value before them.
		"a jinja condition":             {"a.yaml": "kube-apiserver-arg:\n- v=2\n    {% if old %}\n- insecure-port=0\n    {% endif %}\n"},
		"a go condition":                {"a.yaml": "token: a\n  {{ if .Old }}\n" + unreadPort + "node-name: b\n  {{- end }}\n"},
		"a go range":                    {"a.yaml": unreadPort, "b.yaml": "token: a\n  {{- range .All }}\n"},
		"an erb condition":              {"a.yaml": "token: a\n  <% if old %>\n" + unreadPort},
		"a jinja comment off the lines": {"a.yaml": "token: a\n  {# off\n" + unreadPort + "node-name: b\n  #}\n"},
		"a go comment off the lines":    {"a.yaml": "token: a\n  {{/* off\n" + unreadPort + "node-name: b\n  */}}\n"},
		"a go comment with dashes":      {"a.yaml": "token: a\n  {{- /* off\n" + unreadPort + "node-name: b\n  */ -}}\n"},
		"a mustache section":            {"a.yaml": "token: a\n  {{#old}}\n" + unreadPort + "node-name: b\n  {{/old}}\n"},
		"a mustache inverted section":   {"a.yaml": "token: a\n  {{^new}}\n" + unreadPort},
		"a mustache section end":        {"a.yaml": unreadPort, "b.yaml": "token: a\n  {{/old}}\n"},
		"a mustache comment":            {"a.yaml": "token: a\n  {{! off\n" + unreadPort + "node-name: b\n  }}\n"},
		"a handlebars block comment":    {"a.yaml": "token: a\n  {{!-- off\n" + unreadPort + "node-name: b\n  --}}\n"},
		"a trimmed handlebars comment":  {"a.yaml": "token: a\n  {{~! off\n" + unreadPort + "node-name: b\n  ~}}\n"},
		"a trimmed handlebars section":  {"a.yaml": "token: a\n  {{~#old}}\n" + unreadPort + "node-name: b\n  {{~/old}}\n"},
		"a trimmed inverted section":    {"a.yaml": "token: a\n  {{~^new}}\n" + unreadPort},
		"a trimmed section end":         {"a.yaml": unreadPort, "b.yaml": "token: a\n  {{~/old}}\n"},
		"a jinja comment end":           {"a.yaml": unreadPort, "b.yaml": "token: \"x#}\"\n"},
		"a terraform condition":         {"a.yaml": "kube-apiserver-arg:\n- v=2\n    %{ if old }\n- insecure-port=0\n    %{ endif }\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			result := scanK3sDir(t, files)
			text := gapText(result.Report, removedReason)
			if got := refusedIDs(result.Report); result.Exit != scanreport.ExitUnknown || len(got) != 0 || !strings.Contains(text, "not blocked, it is not known what") {
				t.Fatalf("exit %d, findings %v\n%s", result.Exit, got, text)
			}
		})
	}
	for name, files := range map[string]map[string]string{
		"repository directories": {"a.yaml": unreadPort, ".git/b.yaml": other, ".github/workflows/b.yml": other},
		"one start marker":       {"a.yaml": "---\n" + unreadPort},
		"a plain comment":        {"a.yaml": "# the {old} port\n" + unreadPort},
		"a variable in a value":  {"a.yaml": unreadPort, "b.yaml": "token: \"{{ .Token }}\"\n"},
		"marks in a manifest":    {"a.yaml": unreadPort, "b.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\ndata: {t: \"{% if x %}{# y #}\"}\n"},
		"a commented manifest":   {"a.yaml": unreadPort, "b.yaml": "# {{ .X }}\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n"},
		"other names":            {"a.yaml": unreadPort, "Makefile": "x\n", "main.tf": "x\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			result := scanK3sDir(t, files)
			if got := refusedIDs(result.Report); result.Exit != scanreport.ExitBlocked || !slices.Equal(got, []string{"flag.kube-apiserver.insecure-port"}) {
				t.Fatalf("exit %d, findings %v\n%s", result.Exit, got, gapText(result.Report, ""))
			}
		})
	}
}

// TestK3sReadFilesStillBlock: with every file read, the block stays.
func TestK3sReadFilesStillBlock(t *testing.T) {
	t.Parallel()
	for name, other := range map[string]string{
		"a second node file":   "kube-apiserver-arg+: [v=2]\n",
		"no option key":        "token: not-a-token\n",
		"an empty file":        "# nothing\n",
		"a manifest":           "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n",
		"an encrypted Secret":  "apiVersion: v1\nkind: Secret\nmetadata: {name: a}\nsops: {mac: x}\n",
		"a two part manifest":  "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: b}\n",
		"a templated manifest": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: \"{{ .N }}\"}\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			blocks(t, k3sCase("1.23.17", "1.24.17", unreadPort, other), "flag.kube-apiserver.insecure-port")
		})
	}
}

// TestUnreadFileLeavesOtherDistributions: an unread file changes nothing that
// does not come from a k3s configuration file.
func TestUnreadFileLeavesOtherDistributions(t *testing.T) {
	t.Parallel()
	const other = "kube-apiserver-arg: {{ .Args }}\n"
	t.Run("a kubeadm block stays", func(t *testing.T) {
		t.Parallel()
		c := upstreamStep(joinPlug, "1.23.17", "1.24.0")
		c.manifests = map[string]string{"a.yaml": joinPlug, "b.yaml": other}
		blocks(t, c, "flag.kubelet.network-plugin")
	})
	for _, distribution := range []string{"official_upstream", ""} {
		t.Run("node file, distribution "+distribution, func(t *testing.T) {
			t.Parallel()
			c := k3sCase("1.23.17", "1.24.17", unreadPort, other)
			c.distribution = distribution
			result := scanPathCase(t, c)
			if text := gapText(result.Report, removedReason); result.Exit != scanreport.ExitUnknown || strings.Contains(text, "not blocked") {
				t.Fatalf("exit %d\n%s", result.Exit, text)
			}
		})
	}
}
