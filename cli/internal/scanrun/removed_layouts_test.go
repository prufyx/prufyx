// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

type layoutCase struct {
	files                  map[string]string
	from, to, distribution string
}

// layoutScan scans a directory holding the files and logs what the user sees.
func layoutScan(t *testing.T, c layoutCase, words []string) Result {
	t.Helper()
	dir := t.TempDir()
	for name, text := range c.files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	result := mustScan(t, nil, dir, "--from", "kubernetes="+c.from, "--to", "kubernetes="+c.to,
		"--resource-scope-complete", "--target-api-apply-required", "--kubelet-version-min", c.from,
		"--distribution", c.distribution, "--now", embeddedNow)
	out, err := scanreport.Render(result.Report, "human", scanreport.RenderOptions{ShowPasses: true, Verbose: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("exit %d, findings %v, headline %q", result.Exit, refusedIDs(result.Report), result.Report.Headline)
	lines := 0
	for _, line := range strings.Split(string(out), "\n") {
		for _, word := range words {
			if strings.Contains(line, word) {
				t.Logf("output: %s", line)
				lines++
				break
			}
		}
	}
	t.Logf("output lines about the check (words %q): %d", words, lines)
	t.Logf("all gaps:\n%s", gapText(result.Report, ""))
	return result
}

// gapNames says whether one gap has every word.
func gapNames(report scanreport.Report, words ...string) bool {
	for _, gap := range report.Gaps {
		text := gap.Reason + ": " + gap.Detail + " / " + gap.Action
		all := true
		for _, word := range words {
			all = all && strings.Contains(text, word)
		}
		if all {
			return true
		}
	}
	return false
}

func wantUnknownNaming(t *testing.T, result Result, words ...string) {
	t.Helper()
	if result.Exit != scanreport.ExitUnknown || !gapNames(result.Report, words...) {
		t.Errorf("want UNKNOWN with a gap that has all of %q, got exit %d", words, result.Exit)
	}
}

func wantNoBlock(t *testing.T, result Result) {
	t.Helper()
	if result.Exit == scanreport.ExitBlocked || len(refusedIDs(result.Report)) != 0 {
		t.Errorf("want no block, got exit %d, findings %v", result.Exit, refusedIDs(result.Report))
	}
}

func upstreamLayout(files map[string]string) layoutCase {
	return layoutCase{files: files, from: "1.23.17", to: "1.24.0", distribution: "official_upstream"}
}

func k3sLayout(files map[string]string) layoutCase {
	return layoutCase{files: files, from: "1.25.16", to: "1.26.15", distribution: "k3s"}
}

var (
	portWords   = []string{"insecure-port", "PASS", "kubeadm"}
	pluginWords = []string{"network-plugin", "PASS", "kubeadm"}
	logWords    = []string{"logtostderr", "PASS", "kubelet-arg", "main.tf", "cloud-init", "values.yaml"}
)

const (
	logArg        = "kubelet-arg:\n  - logtostderr=true\n"
	otherObject   = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: other}\ndata: {a: b}\n"
	kubeadmHead   = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: kubeadm-config, namespace: kube-system}\n"
	kubeadmBody   = "  ClusterConfiguration: |\n    apiVersion: kubeadm.k8s.io/v1beta3\n    kind: ClusterConfiguration\n    apiServer:\n      extraArgs: {insecure-port: \"0\"}\n"
	valuesInChart = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\ndata:\n  config.yaml: |\n    {{ toYaml .Values.kubelet-arg | nindent 4 }}\n"
)

func TestLayoutKubeadmConfigMapStringData(t *testing.T) {
	t.Parallel()
	result := layoutScan(t, upstreamLayout(map[string]string{"cm.yaml": kubeadmHead + "stringData:\n" + kubeadmBody}), portWords)
	blocked := result.Exit == scanreport.ExitBlocked && len(refusedIDs(result.Report)) == 1
	if !blocked {
		wantUnknownNaming(t, result, "cm.yaml")
	}
}

func TestLayoutKubeadmConfigMapDataControl(t *testing.T) {
	t.Parallel()
	result := layoutScan(t, upstreamLayout(map[string]string{"cm.yaml": kubeadmHead + "data:\n" + kubeadmBody}), portWords)
	if result.Exit != scanreport.ExitBlocked {
		t.Errorf("control: exit %d", result.Exit)
	}
}

func TestLayoutTemplatedImageRepository(t *testing.T) {
	t.Parallel()
	result := layoutScan(t, upstreamLayout(map[string]string{
		"a.yaml": clusterV3 + "imageRepository: \"{{ .Values.registry }}\"\n",
		"b.yaml": joinPlug,
	}), pluginWords)
	wantNoBlock(t, result)
}

// capiFile is a KubeadmConfig object that writes the content to a file.
func capiFile(content string) string {
	return "apiVersion: bootstrap.cluster.x-k8s.io/v1beta1\nkind: KubeadmConfig\nmetadata: {name: a}\nspec:\n  files:\n  - path: /etc/kubeadm.yaml\n    content: |\n      " +
		strings.ReplaceAll(strings.TrimSuffix(content, "\n"), "\n", "\n      ") + "\n"
}

func TestLayoutOptionInCustomResourceString(t *testing.T) {
	t.Parallel()
	content := "apiVersion: kubeadm.k8s.io/v1beta3\nkind: InitConfiguration\nnodeRegistration:\n  kubeletExtraArgs: {network-plugin: cni}\n"
	result := layoutScan(t, upstreamLayout(map[string]string{"capi.yaml": capiFile(content)}), pluginWords)
	blocked := result.Exit == scanreport.ExitBlocked && len(refusedIDs(result.Report)) == 1
	if !blocked {
		wantUnknownNaming(t, result, "capi.yaml")
	}
}

func TestLayoutRegistryInCustomResourceString(t *testing.T) {
	t.Parallel()
	result := layoutScan(t, upstreamLayout(map[string]string{
		"capi.yaml": capiFile(clusterV3 + "imageRepository: registry.example.org\n"),
		"join.yaml": joinPlug,
	}), pluginWords)
	wantNoBlock(t, result)
}

const tfLog = "resource \"local_file\" \"k3s\" {\n  filename = \"/etc/rancher/k3s/config.yaml\"\n  content  = <<-EOT\n    kubelet-arg:\n      - logtostderr=true\n  EOT\n}\n"

const tfReplace = "resource \"local_file\" \"k3s\" {\n  filename = \"/etc/rancher/k3s/config.yaml\"\n  content  = <<-EOT\n    kubelet-arg:\n      - v=2\n  EOT\n}\n"

func TestLayoutNodeFileInTerraform(t *testing.T) {
	t.Parallel()
	result := layoutScan(t, k3sLayout(map[string]string{"main.tf": tfLog, "other.yaml": otherObject}), logWords)
	wantUnknownNaming(t, result, "main.tf")
}

func TestLayoutTerraformBesideNodeFile(t *testing.T) {
	t.Parallel()
	result := layoutScan(t, k3sLayout(map[string]string{"config.yaml": logArg, "main.tf": tfReplace}), logWords)
	wantNoBlock(t, result)
	wantUnknownNaming(t, result, "main.tf")
}

func TestLayoutNodeFileControl(t *testing.T) {
	t.Parallel()
	result := layoutScan(t, k3sLayout(map[string]string{"config.yaml": logArg}), logWords)
	if result.Exit != scanreport.ExitBlocked {
		t.Errorf("control: exit %d", result.Exit)
	}
}

func TestLayoutNodeFileInCloudInit(t *testing.T) {
	t.Parallel()
	cloud := "#cloud-config\nwrite_files:\n- path: /etc/rancher/k3s/config.yaml\n  content: |\n    kubelet-arg:\n      - logtostderr=true\n"
	result := layoutScan(t, k3sLayout(map[string]string{"cloud-init.yaml": cloud}), logWords)
	wantUnknownNaming(t, result, "cloud-init.yaml")
}

func TestLayoutNullOptionInPatch(t *testing.T) {
	t.Parallel()
	result := layoutScan(t, upstreamLayout(map[string]string{
		"patch.yaml": clusterV3 + "apiServer:\n  extraArgs: {insecure-port: null}\n",
	}), portWords)
	wantNoBlock(t, result)
}

func TestLayoutChartValues(t *testing.T) {
	t.Parallel()
	result := layoutScan(t, k3sLayout(map[string]string{
		"chart/Chart.yaml":        "apiVersion: v2\nname: a\nversion: 1.0.0\n",
		"chart/values.yaml":       logArg,
		"chart/templates/cm.yaml": valuesInChart,
	}), logWords)
	wantNoBlock(t, result)
}

// The same without Chart.yaml.
func TestLayoutValuesAndTemplate(t *testing.T) {
	t.Parallel()
	result := layoutScan(t, k3sLayout(map[string]string{
		"values.yaml":       logArg,
		"templates/cm.yaml": valuesInChart,
	}), logWords)
	wantNoBlock(t, result)
}
