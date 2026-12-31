// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// promTestNow is later than the newest review of the rules these tests read.
const promTestNow = "2027-01-01T00:00:00Z"

const (
	promOldJob = "scrape_configs:\n- job_name: a\n  scrape_classic_histograms: true\n"
	promNewJob = "scrape_configs:\n- job_name: a\n  always_scrape_classic_histograms: true\n"
	promAMV1   = "alerting:\n  alertmanagers:\n  - api_version: v1\n    static_configs:\n    - targets: [am:9093]\n"
	promAMNone = "alerting:\n  alertmanagers:\n  - static_configs:\n    - targets: [am:9093]\n"
	promRWTrue = "remote_write:\n- name: a\n  url: https://r.example/w\n  enable_http2: true\n"
)

type promManifest struct {
	image, args, command, mount, volume, extra, configName, namespace string
}

func promDefaultManifest(from string) promManifest {
	return promManifest{
		image:      "quay.io/prometheus/prometheus:v" + from,
		args:       "[\"--config.file=/etc/prometheus/prometheus.yml\"]",
		mount:      "{name: cfg, mountPath: /etc/prometheus}",
		volume:     "{name: cfg, configMap: {name: prom}}",
		configName: "prom",
	}
}

func (m promManifest) yaml(config string) string {
	deployment := "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: prometheus, namespace: mon}\nspec:\n  template:\n    spec:\n      containers:\n      - name: prometheus\n        image: " + m.image + "\n"
	if m.args != "" {
		deployment += "        args: " + m.args + "\n"
	}
	if m.command != "" {
		deployment += "        command: " + m.command + "\n"
	}
	deployment += "        volumeMounts: [" + m.mount + "]\n      volumes: [" + m.volume + "]\n"
	configMap := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: " + m.configName + ", namespace: mon}\ndata:\n  prometheus.yml: |\n    " +
		strings.ReplaceAll(strings.TrimSuffix(config, "\n"), "\n", "\n    ") + "\n"
	out := deployment + "---\n" + configMap
	if m.extra != "" {
		out += "---\n" + m.extra
	}
	return out
}

func promScan(t *testing.T, manifests, from, to string, extra ...string) Result {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app.yaml")
	if err := os.WriteFile(path, []byte(manifests), 0o600); err != nil {
		t.Fatal(err)
	}
	return mustScan(t, nil, append([]string{path, "--from", "prometheus=" + from, "--to", "prometheus=" + to, "--now", promTestNow}, extra...)...)
}

func promFindings(report scanreport.Report) []string {
	var ids []string
	for _, finding := range report.Findings {
		ids = append(ids, finding.RuleID)
	}
	return ids
}

func promPasses(report scanreport.Report) []string {
	var ids []string
	for _, pass := range report.Passes {
		ids = append(ids, pass.RuleID)
	}
	return ids
}

// promUndecided fails unless nothing was decided, the exit is UNKNOWN and some
// gap gives the reason.
func promUndecided(t *testing.T, result Result, reason string) {
	t.Helper()
	if len(result.Report.Findings) != 0 || len(result.Report.Passes) != 0 || result.Exit != scanreport.ExitUnknown {
		t.Fatalf("exit=%d findings=%v passes=%v", result.Exit, promFindings(result.Report), promPasses(result.Report))
	}
	for _, gap := range result.Report.Gaps {
		if strings.Contains(gap.Detail, reason) {
			return
		}
	}
	t.Fatalf("no gap with %q: %+v", reason, result.Report.Gaps)
}

var promPairs = []struct{ from, to, scrape, alert string }{
	{"2.55.1", "3.1.0", "prometheus.scrape-classic-histograms-key-renamed.3-1", "prometheus.alertmanager-api-v1-removed.3-1"},
	{"2.55.1", "3.14.0", "prometheus.scrape-classic-histograms-key-renamed.2-55-1-to-3-14-0", "prometheus.alertmanager-api-v1-removed.2-55-1-to-3-14-0"},
	{"3.9.1", "3.14.0", "prometheus.scrape-classic-histograms.target-config.3-9-1-to-3-14-0", "prometheus.alertmanager-api-v1.target-config.3-9-1-to-3-14-0"},
	{"3.10.0", "3.14.0", "prometheus.scrape-classic-histograms.target-config.3-10-0-to-3-14-0", "prometheus.alertmanager-api-v1.target-config.3-10-0-to-3-14-0"},
	{"3.11.3", "3.14.0", "prometheus.scrape-classic-histograms.target-config.3-11-3-to-3-14-0", "prometheus.alertmanager-api-v1.target-config.3-11-3-to-3-14-0"},
	{"3.12.0", "3.14.0", "prometheus.scrape-classic-histograms.target-config.3-12-0-to-3-14-0", "prometheus.alertmanager-api-v1.target-config.3-12-0-to-3-14-0"},
	{"3.13.3", "3.14.0", "prometheus.scrape-classic-histograms.target-config.3-13-3-to-3-14-0", "prometheus.alertmanager-api-v1.target-config.3-13-3-to-3-14-0"},
}

func TestPromConfigMountedKeysEveryPair(t *testing.T) {
	for _, pair := range promPairs {
		t.Run(pair.from+"-"+pair.to, func(t *testing.T) {
			manifest := promDefaultManifest(pair.from)
			for _, c := range []struct {
				config, rule string
				blocked      bool
			}{
				{promOldJob, pair.scrape, true}, {promNewJob, pair.scrape, false},
				{promAMV1, pair.alert, true}, {promAMNone, pair.alert, false},
			} {
				result := promScan(t, manifest.yaml(c.config), pair.from, pair.to)
				got, exit := promPasses(result.Report), scanreport.ExitUnknown
				if c.blocked {
					got, exit = promFindings(result.Report), scanreport.ExitBlocked
				}
				if result.Exit != exit || strings.Join(got, ",") != c.rule {
					t.Fatalf("%q: exit=%d findings=%v passes=%v gaps=%+v", c.config, result.Exit, promFindings(result.Report), promPasses(result.Report), result.Report.Gaps)
				}
			}
		})
	}
}

func TestPromConfigRemoteWrite(t *testing.T) {
	const rule = "prometheus.remote-write-http2-default.2-55-1-to-3-14-0"
	manifest := promDefaultManifest("2.55.1")
	result := promScan(t, manifest.yaml(promRWTrue), "2.55.1", "3.14.0")
	if strings.Join(promPasses(result.Report), ",") != rule || result.Exit != scanreport.ExitUnknown {
		t.Fatalf("passes=%v gaps=%+v", promPasses(result.Report), result.Report.Gaps)
	}
	omitted := strings.Replace(promRWTrue, "  enable_http2: true\n", "", 1)
	for _, config := range []string{omitted, strings.Replace(promRWTrue, "http2: true", "http2: false", 1), promRWTrue + "- name: b\n  url: https://r2.example/w\n"} {
		promUndecided(t, promScan(t, manifest.yaml(config), "2.55.1", "3.14.0"), "HTTP/2")
	}
}

func TestPromConfigUnmountedConfigMapDoesNotBlock(t *testing.T) {
	manifest := promDefaultManifest("2.55.1")
	manifest.mount, manifest.volume = "", ""
	promUndecided(t, promScan(t, manifest.yaml(promOldJob), "2.55.1", "3.14.0"), "not mounted")
	// Another ConfigMap is mounted; the one with the old key is not.
	manifest = promDefaultManifest("2.55.1")
	manifest.volume = "{name: cfg, configMap: {name: other}}"
	promUndecided(t, promScan(t, manifest.yaml(promOldJob), "2.55.1", "3.14.0"), "ConfigMap")
}

func TestPromConfigUnknownCases(t *testing.T) {
	sidecar := func(m *promManifest) {
		m.extra = "apiVersion: v1\nkind: Pod\nmetadata: {name: second, namespace: mon}\nspec:\n  containers:\n  - {name: p, image: \"quay.io/prometheus/prometheus:v2.55.1\"}\n"
	}
	cases := map[string]struct {
		edit   func(*promManifest)
		reason string
	}{
		"two containers": {sidecar, "several Prometheus"},
		"operator object": {func(m *promManifest) {
			m.extra = "apiVersion: monitoring.coreos.com/v1\nkind: Prometheus\nmetadata: {name: k, namespace: mon}\n"
		}, "several Prometheus"},
		"secret":    {func(m *promManifest) { m.volume = "{name: cfg, secret: {secretName: prom}}" }, "Secret"},
		"emptyDir":  {func(m *promManifest) { m.volume = "{name: cfg, emptyDir: {}}" }, "emptyDir"},
		"projected": {func(m *promManifest) { m.volume = "{name: cfg, projected: {sources: [{configMap: {name: prom}}]}}" }, "projected"},
		"subPath": {func(m *promManifest) {
			m.mount = "{name: cfg, mountPath: /etc/prometheus/prometheus.yml, subPath: prometheus.yml}"
		}, "subPath"},
		"env path":       {func(m *promManifest) { m.args = "[\"--config.file=$(CONFIG)\"]" }, "variable"},
		"env argument":   {func(m *promManifest) { m.args = "[\"--config.file=/etc/prometheus/prometheus.yml\", \"$(EXTRA)\"]" }, "variable"},
		"args file":      {func(m *promManifest) { m.args = "[\"--config.file=/etc/prometheus/prometheus.yml\", \"@/x\"]" }, "variable"},
		"shell":          {func(m *promManifest) { m.command = "[\"/bin/sh\", \"-c\", \"prometheus\"]" }, "shell"},
		"no config.file": {func(m *promManifest) { m.args = "" }, "--config.file"},
		"two config.file": {func(m *promManifest) {
			m.args = "[\"--config.file=/etc/prometheus/prometheus.yml\", \"--config.file=/x\"]"
		}, "--config.file"},
		"other version": {func(m *promManifest) { m.image = "quay.io/prometheus/prometheus:v2.54.0" }, "does not agree"},
		"digest": {func(m *promManifest) {
			m.image += "@sha256:0000000000000000000000000000000000000000000000000000000000000000"
		}, "does not agree"},
		"mirror":          {func(m *promManifest) { m.image = "reg.corp/prometheus/prometheus:v2.55.1" }, "upstream"},
		"other image":     {func(m *promManifest) { m.image = "nginx:1.27.0" }, "upstream"},
		"other namespace": {func(m *promManifest) { m.configName = "elsewhere" }, "ConfigMap"},
		"missing key":     {func(m *promManifest) { m.args = "[\"--config.file=/etc/prometheus/other.yml\"]" }, "key"},
		"duplicate configmap": {func(m *promManifest) {
			m.extra = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: prom, namespace: mon}\ndata: {prometheus.yml: \"\"}\n"
		}, "ConfigMap"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			manifest := promDefaultManifest("2.55.1")
			c.edit(&manifest)
			promUndecided(t, promScan(t, manifest.yaml(promOldJob), "2.55.1", "3.14.0"), c.reason)
		})
	}
}

func TestPromConfigContent(t *testing.T) {
	manifest := promDefaultManifest("2.55.1")
	for name, config := range map[string]string{
		"jobs disagree":     promOldJob + "- job_name: b\n  always_scrape_classic_histograms: true\n",
		"one job sets none": promOldJob + "- job_name: b\n",
		"key absent":        "scrape_configs:\n- job_name: a\n",
		"duplicate job":     promOldJob + "- job_name: a\n  scrape_classic_histograms: true\n",
		"job files":         promOldJob + "scrape_config_files: [x.yml]\n",
		"alias":             "x: &k {scrape_classic_histograms: true}\nscrape_configs:\n- job_name: a\n  <<: *k\n",
		"duplicate section": promOldJob + promOldJob,
		"two documents":     promOldJob + "---\n" + promOldJob,
		"variable value":    "scrape_configs:\n- job_name: a\n  scrape_classic_histograms: $X\n",
		"mappings disagree": promAMV1 + "  - api_version: v2\n    scheme: http\n",
		"variable mapping":  "alerting:\n  alertmanagers:\n  - api_version: v1\n    path_prefix: $P\n",
	} {
		t.Run(name, func(t *testing.T) {
			promUndecided(t, promScan(t, manifest.yaml(config), "2.55.1", "3.14.0"), "rule prometheus.")
		})
	}
	// Jobs that agree decide.
	both := promOldJob + "- job_name: b\n  scrape_classic_histograms: false\n"
	if result := promScan(t, manifest.yaml(both), "2.55.1", "3.14.0"); result.Exit != scanreport.ExitBlocked {
		t.Fatalf("exit=%d gaps=%+v", result.Exit, result.Report.Gaps)
	}
}

// A mark in front of or inside api_version must not make the mapping read as one
// without the key: the split entry writes such a mark as an escape, so the file
// is judged before it is split.
func TestPromConfigHiddenCharacterInAlertmanagerKeyIsNotAPass(t *testing.T) {
	manifest := promDefaultManifest("2.55.1")
	for name, config := range map[string]string{
		"in front of the key": "alerting:\n  alertmanagers:\n  - \ufeffapi_version: v1\n",
		"inside the key":      strings.Replace(promAMV1, "api_version", "api_\ufeffversion", 1),
		"elsewhere":           promAMNone + "# a \ufeff note\n",
	} {
		t.Run(name, func(t *testing.T) {
			promUndecided(t, promScan(t, manifest.yaml(config), "2.55.1", "3.14.0"), "rule prometheus.")
		})
	}
}

func TestPromConfigOmittedDocumentStopsPassNotBlock(t *testing.T) {
	manifest := promDefaultManifest("2.55.1")
	manifest.extra = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: t, namespace: mon}\ndata: {x: \"{{ .Values.x }}\"}\n"
	promUndecided(t, promScan(t, manifest.yaml(promNewJob), "2.55.1", "3.14.0"), "not read")
	if result := promScan(t, manifest.yaml(promOldJob), "2.55.1", "3.14.0"); result.Exit != scanreport.ExitBlocked {
		t.Fatalf("exit=%d gaps=%+v", result.Exit, result.Report.Gaps)
	}
}

func TestPromConfigIncompleteListStopsPass(t *testing.T) {
	list := "apiVersion: v1\nkind: List\nmetadata: {continue: next}\nitems:\n- {apiVersion: v1, kind: Service, metadata: {name: s, namespace: mon}}\n"
	manifest := promDefaultManifest("2.55.1")
	manifest.extra = list
	promUndecided(t, promScan(t, manifest.yaml(promNewJob), "2.55.1", "3.14.0"), "not read")
	manifest.extra = "apiVersion: example.com/v1\nkind: Bundle\nmetadata: {name: b}\nitems: []\n"
	promUndecided(t, promScan(t, manifest.yaml(promNewJob), "2.55.1", "3.14.0"), "not read")
}

// A second document of the same object (an unrendered patch) leaves it open
// which of the two is applied.
func TestPromConfigSecondDocumentOfTheObject(t *testing.T) {
	for name, extra := range map[string]string{
		"workload patch":           "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: prometheus, namespace: mon}\nspec: {template: {spec: {volumes: [{name: cfg, configMap: {name: new}}]}}}\n",
		"workload patch unplaced":  "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: prometheus}\nspec: {replicas: 2}\n",
		"configmap patch unplaced": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: prom}\ndata: {prometheus.yml: \"\"}\n",
	} {
		t.Run(name, func(t *testing.T) {
			manifest := promDefaultManifest("2.55.1")
			manifest.extra = extra
			promUndecided(t, promScan(t, manifest.yaml(promOldJob), "2.55.1", "3.14.0"), "another document")
		})
	}
	manifest := promDefaultManifest("2.55.1")
	manifest.extra = "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: prometheus, namespace: elsewhere}\nspec: {replicas: 2}\n"
	if result := promScan(t, manifest.yaml(promOldJob), "2.55.1", "3.14.0"); result.Exit != scanreport.ExitBlocked {
		t.Fatalf("exit=%d gaps=%+v", result.Exit, result.Report.Gaps)
	}
}

func TestPromConfigRestartingInitContainer(t *testing.T) {
	pod := func(name, policy string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata: {name: " + name + ", namespace: mon}\nspec:\n  initContainers:\n  - {name: p, image: \"quay.io/prometheus/prometheus:v2.55.1\"" + policy + "}\n  containers:\n  - {name: app, image: \"nginx:1.27.0\"}\n"
	}
	manifest := promDefaultManifest("2.55.1")
	manifest.extra = pod("second", ", restartPolicy: Always")
	promUndecided(t, promScan(t, manifest.yaml(promOldJob), "2.55.1", "3.14.0"), "several Prometheus")
	// An init container that runs to completion is not a candidate.
	manifest.extra = pod("second", "")
	if result := promScan(t, manifest.yaml(promOldJob), "2.55.1", "3.14.0"); result.Exit != scanreport.ExitBlocked {
		t.Fatalf("exit=%d gaps=%+v", result.Exit, result.Report.Gaps)
	}
	// Alone it is a candidate that is not followed.
	promUndecided(t, promScan(t, pod("only", ", restartPolicy: Always"), "2.55.1", "3.14.0"), "init container")
}

func TestPromConfigReasons(t *testing.T) {
	manifest := promDefaultManifest("2.55.1")
	const refused = "the reader does not support this entry"
	for name, config := range map[string]string{
		"scrape":     "scrape_configs:\n- job_name: a\n  scrape_classic_histograms: $X\n",
		"neitherKey": "scrape_configs:\n- job_name: a\n",
		"alert":      "alerting:\n  alertmanagers:\n  - api_version: v1\n    path_prefix: $P\n",
		"remote":     promRWTrue + "  write_relabel_configs: [{replacement: $1}]\n",
	} {
		t.Run(name, func(t *testing.T) {
			result := promScan(t, manifest.yaml(config), "2.55.1", "3.14.0")
			promUndecided(t, result, refused)
			for _, gap := range result.Report.Gaps {
				if strings.Contains(gap.Detail, "same answer") || strings.Contains(gap.Detail, "HTTP/2 need") {
					// Only a rule whose section is absent may say otherwise.
					t.Fatalf("gap=%+v", gap)
				}
			}
		})
	}
	omitted := strings.Replace(promRWTrue, "  enable_http2: true\n", "", 1)
	promUndecided(t, promScan(t, manifest.yaml(omitted), "2.55.1", "3.14.0"),
		"prufyx check cncf --project prometheus --prometheus-rule remote-write-http2-default --prometheus-remote-write-http2-required")
	promUndecided(t, promScan(t, manifest.yaml(promOldJob+"- job_name: b\n  always_scrape_classic_histograms: true\n"), "2.55.1", "3.14.0"),
		"prufyx check cncf --project prometheus --scrape-job")
}

// Whatever may be a second Prometheus, or may change what is applied, and is
// not read stops a pass. A blocker of the followed container stays.
func TestPromConfigUnreadStopsPassNotBlock(t *testing.T) {
	const image = "image: \"reg.corp/obs/prom-server:v2.55.1\""
	pod := func(container string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata: {name: second, namespace: mon}\nspec:\n  containers:\n  - {" + container + "}\n"
	}
	initPod := func(container string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata: {name: second, namespace: mon}\nspec:\n  initContainers:\n  - {restartPolicy: Always, " + container + "}\n  containers:\n  - {name: app, image: \"nginx:1.27.0\"}\n"
	}
	labelled := "labels: {app.kubernetes.io/name: prometheus}"
	plain := "{name: app, image: \"nginx:1.27.0\"}"
	signals := map[string]string{
		"command":    "name: app, " + image + ", command: [\"/opt/bin/prometheus\"]",
		"name":       "name: prometheus, " + image,
		"tsdb":       "name: app, " + image + ", args: [\"--storage.tsdb.path=/data\"]",
		"shell line": "name: app, " + image + ", command: [\"sh\", \"-c\", \"exec /bin/prometheus\"]",
	}
	extras := map[string]string{
		"label on pod":     "apiVersion: v1\nkind: Pod\nmetadata: {name: p2, namespace: mon, " + labelled + "}\nspec:\n  containers:\n  - " + plain + "\n",
		"label on cronjob": "apiVersion: batch/v1\nkind: CronJob\nmetadata: {name: p2, namespace: mon}\nspec:\n  jobTemplate:\n    spec:\n      template:\n        metadata: {" + labelled + "}\n        spec:\n          containers:\n          - " + plain + "\n",
		"label on rollout": "apiVersion: argoproj.io/v1alpha1\nkind: Rollout\nmetadata: {name: p2, namespace: mon}\nspec:\n  template:\n    metadata: {" + labelled + "}\n    spec:\n      containers:\n      - " + plain + "\n",
		"unfollowed path":  "apiVersion: example.com/v1\nkind: App\nmetadata: {name: p2, namespace: mon}\nspec:\n  podTemplate:\n    spec:\n      containers:\n      - {name: c, image: \"quay.io/prometheus/prometheus:v2.55.1\"}\n",
		"pod template":     "apiVersion: v1\nkind: PodTemplate\nmetadata: {name: p2, namespace: mon}\ntemplate:\n  spec:\n    containers:\n    - {name: c, image: \"quay.io/prometheus/prometheus:v2.55.1\"}\n",
		"deeper image":     "apiVersion: example.com/v1\nkind: Stack\nmetadata: {name: p2, namespace: mon}\nspec: {server: {image: \"quay.io/prometheus/prometheus:v2.55.1\"}}\n",
		"other operator":   "apiVersion: monitoring.rhobs/v1\nkind: Prometheus\nmetadata: {name: k, namespace: mon}\n",
		"kustomization":    "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nmetadata: {name: k}\nconfigMapGenerator: [{name: prom, behavior: replace, files: [prometheus.yml]}]\n",
		"helm release":     "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata: {name: prometheus, namespace: mon}\nspec: {chart: {spec: {chart: prometheus}}}\n",
		"argo application": "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata: {name: monitoring, namespace: argocd}\nspec: {source: {repoURL: \"https://example.com/r\", path: monitoring}}\n",
		"helm chart":       "apiVersion: helm.cattle.io/v1\nkind: HelmChart\nmetadata: {name: m, namespace: kube-system}\nspec: {chart: prometheus}\n",
	}
	// A wrapper in front of the server, and containers inside a list that the
	// candidate search does not descend.
	signals["exec wrapper"] = "name: app, " + image + ", command: [\"/sbin/tini\", \"--\", \"prometheus\"]"
	signals["wrapped path"] = "name: app, " + image + ", command: [\"/sbin/tini\", \"--\"], args: [\"/usr/local/bin/prometheus\"]"
	extras["list in the path"] = "apiVersion: example.com/v1\nkind: Stack\nmetadata: {name: p2, namespace: mon}\nspec: [{containers: [{name: c, image: \"quay.io/prometheus/prometheus:v2.55.1\"}]}]\n"
	for name, container := range signals {
		extras[name] = pod(container)
		extras["init "+name] = initPod(container)
	}
	for name, extra := range extras {
		t.Run(name, func(t *testing.T) {
			manifest := promDefaultManifest("2.55.1")
			manifest.extra = extra
			promUndecided(t, promScan(t, manifest.yaml(promNewJob), "2.55.1", "3.14.0"), "no pass")
			if result := promScan(t, manifest.yaml(promOldJob), "2.55.1", "3.14.0"); result.Exit != scanreport.ExitBlocked {
				t.Fatalf("blocker lost: exit=%d gaps=%+v", result.Exit, result.Report.Gaps)
			}
		})
	}
}

// Ordinary neighbours do not stop a pass.
func TestPromConfigNeighboursKeepPass(t *testing.T) {
	manifest := promDefaultManifest("2.55.1")
	manifest.extra = "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: am, namespace: mon}\nspec:\n  template:\n    spec:\n      containers:\n      - {name: alertmanager, image: \"quay.io/prometheus/alertmanager:v0.27.0\", args: [\"--storage.path=/data\", \"--config.file=/etc/am.yml\"]}\n      - {name: reloader, image: \"quay.io/prometheus-operator/prometheus-config-reloader:v0.76.0\", args: [\"--reload-url=http://localhost:9090/-/reload\"]}\n" +
		"---\napiVersion: v1\nkind: Service\nmetadata: {name: prometheus, namespace: mon, labels: {app.kubernetes.io/name: prometheus}}\n"
	if result := promScan(t, manifest.yaml(promNewJob), "2.55.1", "3.14.0"); len(result.Report.Passes) != 1 {
		t.Fatalf("passes=%v gaps=%+v", promPasses(result.Report), result.Report.Gaps)
	}
}

// Alone, a renamed server is named as not followed.
func TestPromConfigRenamedImageAlone(t *testing.T) {
	for _, change := range []func(*promManifest){
		func(m *promManifest) { m.image = "reg.corp/obs/prom-server:v2.55.1" },
		func(m *promManifest) {
			m.image, m.args = "reg.corp/obs/server:v2.55.1", "[\"--storage.tsdb.path=/data\"]"
		},
	} {
		manifest := promDefaultManifest("2.55.1")
		change(&manifest)
		promUndecided(t, promScan(t, manifest.yaml(promOldJob), "2.55.1", "3.14.0"), "not one of the upstream")
	}
}

func promNoted(t *testing.T, result Result, text string) {
	t.Helper()
	for _, note := range result.Report.Notes {
		if strings.Contains(note, text) {
			return
		}
	}
	t.Fatalf("no note with %q: %q", text, result.Report.Notes)
}

// Every answer says which workloads it is about and what was not recognised.
func TestPromConfigAnswerNamesWorkloads(t *testing.T) {
	const recognisedAs = "for the workloads recognised as Prometheus: "
	manifest := promDefaultManifest("2.55.1")
	for _, config := range []string{promOldJob, promNewJob, "scrape_configs:\n- job_name: a\n"} {
		promNoted(t, promScan(t, manifest.yaml(config), "2.55.1", "3.14.0"), recognisedAs+"Deployment mon/prometheus")
	}
	manifest.extra = "apiVersion: v1\nkind: Pod\nmetadata: {name: tools, namespace: mon}\nspec:\n  containers:\n" +
		"  - {name: a, image: \"reg.corp/a:1\"}\n  - {name: b, image: \"reg.corp/b:1\"}\n  - {name: c, image: \"reg.corp/c:1\"}\n  - {name: d, image: \"reg.corp/d:1\"}\n" +
		"  - {name: am, image: \"quay.io/prometheus/alertmanager:v0.27.0\"}\n"
	result := promScan(t, manifest.yaml(promNewJob), "2.55.1", "3.14.0")
	promNoted(t, result, "4 containers not recognised: Pod mon/tools (a), Pod mon/tools (b), Pod mon/tools (c) and 1 more")
	redacted := promScan(t, manifest.yaml(promNewJob), "2.55.1", "3.14.0", "--redact")
	promNoted(t, redacted, recognisedAs)
	for _, note := range redacted.Report.Notes {
		if strings.Contains(note, "mon/") || strings.Contains(note, "tools") {
			t.Fatalf("note=%q", note)
		}
	}
	// Nothing recognised: unknown, and the answer says so.
	manifest = promDefaultManifest("2.55.1")
	manifest.image = "reg.corp/obs/server:v2.55.1"
	manifest.args = ""
	unnamed := strings.Replace(manifest.yaml(promNewJob), "- name: prometheus\n", "- name: srv\n", 1)
	result = promScan(t, unnamed, "2.55.1", "3.14.0")
	promUndecided(t, result, "no Prometheus container")
	promNoted(t, result, recognisedAs+"none")
	promNoted(t, result, "1 container not recognised: Deployment mon/prometheus (srv)")
}

// --project-image ties a mirror or a renamed build to Prometheus; nothing else
// about the container is assumed, and its tag must still agree.
func TestPromConfigProjectImage(t *testing.T) {
	const tie = "prometheus=reg.corp/obs/prom-server"
	manifest := promDefaultManifest("2.55.1")
	manifest.image = "reg.corp/obs/prom-server:v2.55.1"
	blocked := promScan(t, manifest.yaml(promOldJob), "2.55.1", "3.14.0", "--project-image", tie)
	if blocked.Exit != scanreport.ExitBlocked {
		t.Fatalf("exit=%d gaps=%+v", blocked.Exit, blocked.Report.Gaps)
	}
	// What rests on the declaration is marked, and only that.
	promNoted(t, blocked, "for the workloads recognised as Prometheus: Deployment mon/prometheus (declared)")
	if blocked.Report.Findings[0].DeclaredEvidence != promDeclaredImage {
		t.Fatalf("finding=%+v", blocked.Report.Findings[0])
	}
	// Read on the declaration alone, a clean configuration passes nothing.
	promUndecided(t, promScan(t, manifest.yaml(promNewJob), "2.55.1", "3.14.0", "--project-image", tie), "no pass is given on it alone")
	upstream := promScan(t, promDefaultManifest("2.55.1").yaml(promOldJob), "2.55.1", "3.14.0", "--project-image", "prometheus=quay.io/prometheus/prometheus")
	if upstream.Report.Findings[0].DeclaredEvidence != "" {
		t.Fatalf("finding=%+v", upstream.Report.Findings[0])
	}
	for _, note := range upstream.Report.Notes {
		if strings.Contains(note, "(declared)") {
			t.Fatalf("note=%q", note)
		}
	}
	// A component no reader takes is refused.
	if _, err := scan(t, nil, "-", "--to", "prometheus=3.14.0", "--project-image", "grafana=reg.corp/a"); !isUsage(err) {
		t.Fatalf("err=%v", err)
	}
	for _, other := range []string{"prometheus=reg.corp/obs/other", "thanos=reg.corp/obs/prom-server"} {
		promUndecided(t, promScan(t, manifest.yaml(promOldJob), "2.55.1", "3.14.0", "--project-image", other), "--project-image prometheus=")
	}
	manifest.image = "reg.corp/obs/prom-server:v2.54.0"
	promUndecided(t, promScan(t, manifest.yaml(promOldJob), "2.55.1", "3.14.0", "--project-image", tie), "does not agree")

	// The absence of the option is named as the next step, and an image tied to
	// another component is no longer counted as unrecognised.
	manifest = promDefaultManifest("2.55.1")
	manifest.extra = "apiVersion: v1\nkind: Pod\nmetadata: {name: tools, namespace: mon}\nspec:\n  containers:\n  - {name: a, image: \"reg.corp/a:1\"}\n"
	result := promScan(t, manifest.yaml(promNewJob), "2.55.1", "3.14.0")
	promNoted(t, result, "--project-image COMPONENT=REPOSITORY")
	for _, note := range promScan(t, manifest.yaml(promNewJob), "2.55.1", "3.14.0", "--project-image", "thanos=reg.corp/a").Report.Notes {
		if strings.Contains(note, "not recognised") {
			t.Fatalf("note=%q", note)
		}
	}
}

// An image given as repository and tag is seen too.
func TestPromConfigSplitImageStopsPass(t *testing.T) {
	manifest := promDefaultManifest("2.55.1")
	manifest.extra = "apiVersion: example.com/v1\nkind: Stack\nmetadata: {name: p2, namespace: mon}\nspec: {server: {image: {repository: quay.io/prometheus/prometheus, tag: v2.55.1}}}\n"
	promUndecided(t, promScan(t, manifest.yaml(promNewJob), "2.55.1", "3.14.0"), "no pass")
}

func TestPromConfigUnreviewedPairReadsNothing(t *testing.T) {
	result := promScan(t, promDefaultManifest("3.8.0").yaml(promOldJob), "3.8.0", "3.14.0")
	if result.Exit != scanreport.ExitUnknown || len(result.Report.Findings)+len(result.Report.Passes) != 0 {
		t.Fatalf("exit=%d report=%+v", result.Exit, result.Report)
	}
	for _, gap := range result.Report.Gaps {
		if strings.Contains(gap.Detail, "rule prometheus.") {
			t.Fatalf("gap=%+v", gap)
		}
	}
}

func TestPromConfigRedactHidesNames(t *testing.T) {
	result := promScan(t, promDefaultManifest("2.55.1").yaml(promOldJob), "2.55.1", "3.14.0", "--redact")
	if result.Exit != scanreport.ExitBlocked {
		t.Fatalf("exit=%d", result.Exit)
	}
	for _, location := range result.Report.Findings[0].Locations {
		if location.Name == "prom" || location.Name == "prometheus" || location.Namespace == "mon" {
			t.Fatalf("location=%+v", location)
		}
	}
}
