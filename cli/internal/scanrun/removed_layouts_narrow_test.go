// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import "testing"

// Files that carry no node or component setting hold nothing: the block stays
// and no gap speaks of configuration that is not read.
func TestLayoutUnrelatedFilesKeepTheBlock(t *testing.T) {
	t.Parallel()
	for name, files := range map[string]map[string]string{
		"terraform":  {"main.tf": "resource \"aws_s3_bucket\" \"a\" {\n  bucket = \"disable-agent-logs\"\n}\n"},
		"cloud-init": {"cloud-init.yaml": "#cloud-config\nwrite_files:\n- path: /etc/motd\n  content: hello\n"},
		"a script":   {"run.sh": "app --disable-scheduler=true\n"},
		"a chart": {
			"chart/Chart.yaml":        "apiVersion: v2\nname: a\nversion: 1.0.0\n",
			"chart/values.yaml":       "replicas: 2\n",
			"chart/templates/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: \"{{ .Release.Name }}\"}\n",
		},
		"values without a chart": {"values.yaml": "replicas: 2\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			files["config.yaml"] = logArg
			result := layoutScan(t, k3sLayout(files), logWords)
			wantOneBlock(t, result)
			if gapNames(result.Report, "configuration that is not read") {
				t.Error("a file without such settings is named")
			}
		})
	}
}

// A templated object of another kind says nothing of the image registry.
func TestLayoutTemplatedObjectKeepsTheKubeadmBlock(t *testing.T) {
	t.Parallel()
	result := layoutScan(t, upstreamLayout(map[string]string{
		"a.yaml": joinPlug,
		"b.yaml": "apiVersion: v1\nkind: Service\nmetadata: {name: \"{{ .Release.Name }}\"}\n",
	}), pluginWords)
	wantOneBlock(t, result)
}

// A component configuration held as text in a custom resource that names the
// upstream registry holds no block.
func TestLayoutUpstreamRegistryInTextKeepsTheBlock(t *testing.T) {
	t.Parallel()
	result := layoutScan(t, upstreamLayout(map[string]string{
		"capi.yaml": capiFile(clusterV3 + "imageRepository: registry.k8s.io\n"),
		"join.yaml": joinPlug,
	}), pluginWords)
	wantOneBlock(t, result)
	wantGap := gapNames(result.Report, "configuration that is not read", "capi.yaml")
	if !wantGap {
		t.Error("the text that was not read is not named")
	}
}
