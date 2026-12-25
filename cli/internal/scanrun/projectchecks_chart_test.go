// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// The shapes below are cut down from what the public charts render: loki chart
// 5.48.0 (application 2.9.6) and grafana chart 7.3.7 (application 10.4.0).

const lokiChartConfig = `auth_enabled: true
common:
  path_prefix: /var/loki
  storage:
    s3: {bucketnames: chunks}
limits_config:
  allow_structured_metadata: true
  reject_old_samples: true
memberlist:
  join_members:
  - loki-memberlist
schema_config:
  configs:
  - from: "2022-01-01"
    index: {period: 24h, prefix: index_}
    object_store: s3
    schema: v11
    store: boltdb-shipper
storage_config:
  boltdb_shipper:
    shared_store: s3
`

func lokiChartBundle(image, config string) string {
	container := "image: " + image + "\nargs:\n- -config.file=/etc/loki/config/config.yaml\n- -target=write\nvolumeMounts:\n- {name: config, mountPath: /etc/loki/config}\n"
	volume := "- name: config\n  configMap:\n    name: loki\n    items:\n    - {key: config.yaml, path: config.yaml}\n"
	return workloadYAML("StatefulSet", "loki-write", "apps", container, volume) + "---\n" + configMapYAML("loki", "apps", "config.yaml", config)
}

// Chart 5.48.0 runs application 2.9.6, which reads these settings as 2.9.8
// does: the step to 3.0.0 blocks on the configuration it mounts.
func TestScanLokiCheckReadsTheChartApplicationVersion(t *testing.T) {
	t.Parallel()
	result := projectScan(t, map[string]string{"a.yaml": lokiChartBundle("docker.io/grafana/loki:2.9.6", lokiChartConfig)}, lokiUpgrade...)
	requireBlocked(t, result, lokiSchemaRule)
	if text := projectGapText(result.Report); !strings.Contains(text, "storage_config.boltdb_shipper.shared_store, which no reviewed check reads") {
		t.Fatalf("the shipper setting is not named:\n%s", text)
	}
}

func TestScanLokiChartApplicationVersionDoesNotWidenAnythingElse(t *testing.T) {
	t.Parallel()
	bundle := lokiChartBundle("docker.io/grafana/loki:2.9.6", lokiChartConfig)
	pair := func(from, to string) []string { return []string{"--from", "loki=" + from, "--to", "loki=" + to} }
	cases := map[string]struct {
		manifest string
		upgrade  []string
		want     string
	}{
		"older patch":         {lokiChartBundle("grafana/loki:2.9.5", lokiChartConfig), lokiUpgrade, "no workload"},
		"patch between":       {lokiChartBundle("grafana/loki:2.9.7", lokiChartConfig), lokiUpgrade, "no workload"},
		"longer tag":          {lokiChartBundle("grafana/loki:2.9.60", lokiChartConfig), lokiUpgrade, "no workload"},
		"suffixed tag":        {lokiChartBundle("grafana/loki:2.9.6-custom", lokiChartConfig), lokiUpgrade, "no workload"},
		"other image":         {lokiChartBundle("registry.example.com/grafana/loki:2.9.6", lokiChartConfig), lokiUpgrade, "no workload"},
		"metadata unset":      {lokiChartBundle("grafana/loki:2.9.6", strings.Replace(lokiChartConfig, "  allow_structured_metadata: true\n", "", 1)), lokiUpgrade, "--loki-schema-config FILE"},
		"metadata off":        {lokiChartBundle("grafana/loki:2.9.6", strings.Replace(lokiChartConfig, "metadata: true", "metadata: false", 1)), lokiUpgrade, "found nothing to block"},
		"declared from 2.9.6": {bundle, pair("2.9.6", "3.0.0"), "scan has no knowledge about loki yet"},
		"other target":        {bundle, pair("2.9.8", "3.1.0"), "scan has no knowledge about loki yet"},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			result := projectScan(t, map[string]string{"a.yaml": test.manifest}, test.upgrade...)
			requireUnread(t, result, test.want)
		})
	}
}

func TestScanGrafanaCheckBlocksTheChartStep(t *testing.T) {
	t.Parallel()
	container := `image: "docker.io/grafana/grafana:10.4.0"
env:
- name: POD_IP
  valueFrom: {fieldRef: {fieldPath: status.podIP}}
- name: GF_SECURITY_ADMIN_PASSWORD
  valueFrom: {secretKeyRef: {name: grafana, key: admin-password}}
- {name: GF_PATHS_DATA, value: /var/lib/grafana/}
- {name: GF_PATHS_PROVISIONING, value: /etc/grafana/provisioning}
volumeMounts:
- {name: config, mountPath: /etc/grafana/grafana.ini, subPath: grafana.ini}
- {name: storage, mountPath: /var/lib/grafana}
`
	volumes := "- name: config\n  configMap: {name: grafana}\n- name: storage\n  emptyDir: {}\n"
	ini := grafanaLegacyINI + "[analytics]\ncheck_for_updates = true\n[server]\ndomain = ''\n"
	manifest := workloadYAML("Deployment", "grafana", "apps", container, volumes) + "---\n" + configMapYAML("grafana", "apps", "grafana.ini", ini)
	result := projectScan(t, map[string]string{"a.yaml": manifest}, grafanaUpgrade...)
	requireBlocked(t, result, grafanaBlockRule)
	if result.Report.Verdict != scanreport.VerdictBlocked {
		t.Fatalf("verdict %s", result.Report.Verdict)
	}
}
