// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"os"
	"path/filepath"
	"testing"
)

func writeBeside(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// overrideScan scans the grafana bundle, which blocks alone, with one more file.
func overrideScan(t *testing.T, name, content string) Result {
	t.Helper()
	return directoryScan(t, func(dir string) { writeBeside(t, dir, name, content) })
}

const grafanaCommand = "prufyx check project --project grafana --effective-config FILE"

// A template file that is seen and not read may render what replaces the
// configuration that was read.
func TestScanProjectCheckHoldsBesideATemplateFile(t *testing.T) {
	t.Parallel()
	const configMap = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: grafana, namespace: monitoring}\ndata:\n  grafana.ini: \"{{ grafana_ini }}\"\n"
	for _, name := range []string{
		"configmap.yaml.j2", "configmap.yaml.jinja2", "configmap.yaml.tmpl", "configmap.yaml.tpl",
		"configmap.yaml.gotmpl", "configmap.yaml.template", "configmap.tftpl", "main.tf",
		"grafana.jsonnet", "configmap.yaml.envsubst",
	} {
		t.Run(name, func(t *testing.T) {
			requireUnread(t, overrideScan(t, name, configMap), notRendered, grafanaCommand)
		})
	}
	// A variable in a document that is not Kubernetes shaped.
	t.Run("variable in a headerless document", func(t *testing.T) {
		requireUnread(t, overrideScan(t, "override.yaml", "data:\n  grafana.ini: ${GRAFANA_INI}\n"), notRendered, grafanaCommand)
	})
	for _, name := range []string{"notes.txt", "README.md", "run.sh", "tf.lock"} {
		t.Run("kept beside "+name, func(t *testing.T) {
			requireBlocked(t, overrideScan(t, name, configMap), grafanaBlockRule)
		})
	}
}

// A null or a patch directive removes a setting: what reads as present is a
// deletion.
func TestScanProjectCheckDoesNotBlockADeletedSetting(t *testing.T) {
	t.Parallel()
	upgrade := []string{"--from", "mariadb-operator=25.8.4", "--to", "mariadb-operator=25.10.4"}
	resource := func(metadata, spec string) string {
		return "apiVersion: k8s.mariadb.com/v1alpha1\nkind: MariaDB\nmetadata: {name: db, namespace: data" + metadata + "}\nspec: " + spec + "\n"
	}
	for name, spec := range map[string]string{
		"null":                    "{maxScale: null}",
		"tilde":                   "{maxScale: ~}",
		"null below the field":    "{galera: {primary: {automaticFailover: null}}}",
		"patch directive":         "{maxScale: {$patch: delete}}",
		"null beside a set field": "{maxScale: {enabled: true}, replication: null}",
	} {
		t.Run(name, func(t *testing.T) {
			result := projectScan(t, map[string]string{"a.yaml": resource("", spec)}, upgrade...)
			requireUnread(t, result, "cannot read it exactly", "--mariadb-resource FILE")
		})
	}
	t.Run("a null outside the spec is kept", func(t *testing.T) {
		result := projectScan(t, map[string]string{"a.yaml": resource(", creationTimestamp: null", "{maxScale: {enabled: true}}")}, upgrade...)
		requireBlocked(t, result, mariaMaxScaleRule)
	})
	for name, patch := range map[string]string{
		"headerless merge patch":      "data:\n  grafana.ini: null\n",
		"headerless merge patch json": "{\"data\": {\"grafana.ini\": null}}\n",
		"headerless spec patch":       "spec:\n  template:\n    spec:\n      volumes: null\n",
	} {
		t.Run(name, func(t *testing.T) {
			requireUnread(t, overrideScan(t, "patch.yaml", patch), notRendered, grafanaCommand)
		})
	}
	for name, other := range map[string]string{
		"a null elsewhere":    "on:\n  push: null\n",
		"data without a null": "data:\n  a: b\n",
	} {
		t.Run("kept beside "+name, func(t *testing.T) {
			requireBlocked(t, overrideScan(t, "other.yaml", other), grafanaBlockRule)
		})
	}
}

// A values file configures a chart whose templates are not read.
func TestScanProjectCheckHoldsBesideAValuesFile(t *testing.T) {
	t.Parallel()
	const values = "grafana.ini:\n  alerting:\n    enabled: false\n"
	for _, name := range []string{"values.yaml", "values.yml", "values-prod.yaml", "prod-values.yaml", "grafana.values.yaml", "Values_eu.json"} {
		t.Run(name, func(t *testing.T) {
			content := values
			if name == "Values_eu.json" {
				content = "{\"grafana.ini\": {\"alerting\": {\"enabled\": false}}}\n"
			}
			requireUnread(t, overrideScan(t, name, content), notRendered, grafanaCommand)
		})
	}
	t.Run("a values file shaped like a manifest", func(t *testing.T) {
		result := projectScan(t, map[string]string{"values.yaml": "apiVersion: k8s.mariadb.com/v1alpha1\nkind: MariaDB\nmetadata: {name: db, namespace: data}\nspec: {maxScale: {enabled: true}}\n"},
			"--from", "mariadb-operator=25.8.4", "--to", "mariadb-operator=25.10.4")
		requireUnread(t, result, notRendered, "--mariadb-resource FILE")
	})
	t.Run("kept beside another name", func(t *testing.T) {
		requireBlocked(t, overrideScan(t, "myvalueset.yaml", values), grafanaBlockRule)
	})
}

// A deployer object carries chart values that may override what was read.
func TestScanProjectCheckHoldsBesideDeployerValues(t *testing.T) {
	t.Parallel()
	release := func(name, spec string) string {
		return "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata: {name: " + name + ", namespace: monitoring}\nspec:\n" + spec
	}
	argo := func(name, spec string) string {
		return "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata: {name: " + name + ", namespace: argocd}\nspec:\n" + spec
	}
	k3s := func(name, values string) string {
		return "apiVersion: helm.cattle.io/v1\nkind: HelmChartConfig\nmetadata: {name: " + name + ", namespace: kube-system}\nspec:\n  valuesContent: |\n" + indent(values, 4)
	}
	const off = "grafana.ini:\n  alerting:\n    enabled: false\n"
	for name, beside := range map[string]string{
		"helm release values":      release("grafana", "  values:\n"+indent(off, 4)),
		"umbrella chart values":    release("monitoring", "  values:\n    grafana:\n"+indent(off, 6)),
		"values from elsewhere":    release("monitoring", "  valuesFrom:\n  - {kind: ConfigMap, name: common}\n"),
		"argo parameters":          argo("dashboards", "  source:\n    chart: grafana\n    helm:\n      parameters:\n      - {name: 'grafana\\.ini.alerting.enabled', value: \"false\"}\n"),
		"argo values string":       argo("grafana", "  source:\n    chart: x\n    helm:\n      values: |\n"+indent(off, 8)),
		"argo values object":       argo("a", "  sources:\n  - chart: x\n    helm:\n      valuesObject:\n        grafana.ini: {alerting: {enabled: false}}\n"),
		"argo value files":         argo("a", "  source:\n    path: charts/x\n    helm:\n      valueFiles: [prod.yaml]\n"),
		"k3s chart values content": k3s("grafana", off),
	} {
		t.Run(name, func(t *testing.T) {
			requireUnread(t, projectScan(t, map[string]string{"a.yaml": grafanaBundle(grafanaLegacyINI), "b.yaml": beside}, grafanaUpgrade...), notRendered, grafanaCommand)
		})
	}
	for name, beside := range map[string]string{
		"values of another release":   release("podinfo", "  values: {replicaCount: 2}\n"),
		"argo values of another":      argo("podinfo", "  source:\n    chart: podinfo\n    helm:\n      values: \"replicaCount: 2\"\n"),
		"a release without values":    release("grafana", "  interval: 5m\n"),
		"argo helm without values":    argo("grafana", "  source:\n    chart: grafana\n    helm: {releaseName: grafana}\n"),
		"k3s values of another chart": k3s("traefik", "replicas: 2\n"),
	} {
		t.Run("kept beside "+name, func(t *testing.T) {
			requireBlocked(t, projectScan(t, map[string]string{"a.yaml": grafanaBundle(grafanaLegacyINI), "b.yaml": beside}, grafanaUpgrade...), grafanaBlockRule)
		})
	}
}
