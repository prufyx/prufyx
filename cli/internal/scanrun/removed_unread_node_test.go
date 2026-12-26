// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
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
