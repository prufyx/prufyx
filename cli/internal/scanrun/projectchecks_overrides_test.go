// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A project check blocks only when the whole input is read and is of kinds it
// knows. Most tests here put one thing beside an input that blocks alone.

const (
	grafanaCommand = "prufyx check project --project grafana --effective-config FILE"
	mariaCommand   = "--mariadb-resource FILE"
)

var mariaUpgrade = []string{"--from", "mariadb-operator=25.8.4", "--to", "mariadb-operator=25.10.4"}

// plainObjects are built-in objects that decide nothing the checks read.
const plainObjects = `apiVersion: v1
kind: Service
metadata: {name: app, namespace: monitoring}
spec: {ports: [{port: 80}]}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: app, namespace: monitoring}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: app, namespace: monitoring}
rules: [{apiGroups: [""], resources: [configmaps], verbs: [get]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: app, namespace: monitoring}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: app}
subjects: [{kind: ServiceAccount, name: app}]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: app, namespace: monitoring}
spec: {rules: [{host: app.example.com}]}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: app, namespace: monitoring, creationTimestamp: null}
spec: {accessModes: [ReadWriteOnce], resources: {requests: {storage: 1Gi}}}
`

func mariaResource(spec string) string {
	return "apiVersion: k8s.mariadb.com/v1alpha1\nkind: MariaDB\nmetadata: {name: db, namespace: data}\nspec: " + spec + "\n"
}

// overrideScan scans a directory with the grafana bundle, which blocks alone,
// and one more file.
func overrideScan(t *testing.T, name, content string) Result {
	t.Helper()
	return directoryScan(t, func(dir string) {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	})
}

func TestScanProjectCheckBlocksOnAPlainDirectory(t *testing.T) {
	t.Parallel()
	requireBlocked(t, overrideScan(t, "objects.yaml", plainObjects), grafanaBlockRule)
	loki := projectScan(t, map[string]string{"a.yaml": lokiBundle(lokiArgs, lokiConfig("filesystem", "true")), "b.yaml": plainObjects}, lokiUpgrade...)
	requireBlocked(t, loki, lokiSharedRule, lokiSchemaRule)
	maria := projectScan(t, map[string]string{"a.yaml": mariaResource("{maxScale: {enabled: true}}"), "b.yaml": plainObjects}, mariaUpgrade...)
	requireBlocked(t, maria, mariaMaxScaleRule)
}

// Anything that was not read holds the checks, and the gap names it.
func TestScanProjectCheckHoldsBesideAFileNotRead(t *testing.T) {
	t.Parallel()
	const text = "data:\n  grafana.ini: other\n"
	for _, name := range []string{
		"configmap.yaml.j2", "configmap.yaml.tpl", "configmap.yaml.gotmpl", "main.tf", "grafana.jsonnet",
		"grafana-8.0.0.tgz", "notes.txt", "README.md", ".helmignore", ".deploy/a.yaml",
		"values.yaml", "prod-values.yaml", "override.yaml", "Kustomization.yaml", "Kustomization.yml",
	} {
		t.Run(name, func(t *testing.T) {
			want := filepath.Base(name)
			if filepath.Dir(name) != "." {
				want = filepath.Dir(name)
			}
			requireUnread(t, overrideScan(t, name, text), notRendered, want, grafanaCommand)
		})
	}
	for name, content := range map[string]string{
		"variable.yaml":   "data:\n  grafana.ini: ${GRAFANA_INI}\n",
		"deleting.yaml":   "data:\n  grafana.ini: null\n",
		"images.yaml":     "images:\n- {name: grafana/grafana, newTag: 10.4.0}\n",
		"comment.yaml":    "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: other, namespace: monitoring}\n# {{ toYaml .x }}\n",
		"directive.yaml":  "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: other, namespace: monitoring}\nspec: {template: {spec: {containers: [{name: main, $patch: delete}]}}}\n",
		"values-eu.yaml":  "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: other, namespace: monitoring}\n",
		"legacy.yaml":     "apiVersion: extensions/v1beta1\nkind: Deployment\nmetadata: {name: grafana, namespace: monitoring}\n",
		"chart-kind.yaml": "apiVersion: v2\nkind: Chart\nname: x\nversion: 1.0.0\n",
	} {
		t.Run(name, func(t *testing.T) {
			requireUnread(t, overrideScan(t, name, content), notRendered, name, grafanaCommand)
		})
	}
	t.Run("Chart.yaml with a kind", func(t *testing.T) {
		requireUnread(t, overrideScan(t, "Chart.yaml", "apiVersion: v1\nkind: Chart\nname: x\nversion: 1.0.0\n"), notRendered, "Chart.yaml")
	})
}

// A deployer object, or any custom resource that is not the component's own,
// may set the version or the configuration that runs.
func TestScanProjectCheckHoldsBesideAForeignObject(t *testing.T) {
	t.Parallel()
	object := func(api, kind, spec string) string {
		return "apiVersion: " + api + "\nkind: " + kind + "\nmetadata: {name: grafana, namespace: monitoring}\nspec: " + spec + "\n"
	}
	release := func(spec string) string { return object("helm.toolkit.fluxcd.io/v2", "HelmRelease", spec) }
	argo := func(source string) string {
		return object("argoproj.io/v1alpha1", "Application", "{source: "+source+"}")
	}
	for name, beside := range map[string]string{
		"helm release tag":           release("{values: {image: {tag: 10.4.0}}}"),
		"helm release values from":   release("{valuesFrom: [{kind: ConfigMap, name: common}]}"),
		"helm release images":        release("{postRenderers: [{kustomize: {images: [{name: grafana/grafana, newTag: 10.4.0}]}}]}"),
		"helm release plain":         release("{interval: 5m}"),
		"flux components":            object("kustomize.toolkit.fluxcd.io/v1", "Kustomization", "{path: ./apps, components: [../x]}"),
		"argo kustomize images":      argo("{path: a, kustomize: {images: ['grafana/grafana:10.4.0']}}"),
		"argo strategic merge":       argo("{path: a, kustomize: {patchesStrategicMerge: []}}"),
		"argo json 6902":             argo("{path: a, kustomize: {patchesJson6902: []}}"),
		"argo helm parameters":       argo("{chart: x, helm: {parameters: [{name: image.tag, value: 10.4.0}]}}"),
		"argo helm values":           argo("{chart: x, helm: {values: 'a: b'}}"),
		"argo value files":           argo("{chart: x, helm: {valueFiles: [prod.yaml]}}"),
		"application set":            object("argoproj.io/v1alpha1", "ApplicationSet", "{}"),
		"k3s chart config":           object("helm.cattle.io/v1", "HelmChartConfig", "{valuesContent: 'a: b'}"),
		"service monitor":            object("monitoring.coreos.com/v1", "ServiceMonitor", "{}"),
		"mariadb beside grafana":     mariaResource("{replicas: 3}"),
		"kustomize config":           object("kustomize.config.k8s.io/v1beta1", "Kustomization", "{}"),
		"an unknown custom resource": object("example.com/v1", "Thing", "{}"),
	} {
		t.Run(name, func(t *testing.T) {
			requireUnread(t, projectScan(t, map[string]string{"a.yaml": grafanaBundle(grafanaLegacyINI), "b.yaml": beside}, grafanaUpgrade...), notRendered, "b.yaml", grafanaCommand)
		})
	}
}

// --redact hides the name of the file that holds a check.
func TestScanProjectCheckRedactsTheFileItNames(t *testing.T) {
	t.Parallel()
	manifests := map[string]string{"a.yaml": grafanaBundle(grafanaLegacyINI), "private-name.yaml": "a: b\n"}
	result := projectScan(t, manifests, append(append([]string{}, grafanaUpgrade...), "--redact")...)
	requireUnread(t, result, notRendered+" or not read whole")
	if text := projectGapText(result.Report); strings.Contains(text, "private-name") {
		t.Fatalf("the file is named under --redact:\n%s", text)
	}
}

// The API server applies stringData and binaryData of a ConfigMap too, so the
// value of data alone is not what is read.
func TestScanProjectCheckHoldsAConfigMapKeyGivenTwice(t *testing.T) {
	t.Parallel()
	const elsewhere = "also gives that key in stringData or binaryData"
	workload := grafanaWorkload(grafanaContainer, grafanaVolume) + "---\n"
	for name, test := range map[string]struct{ data, other string }{
		"stringData over a false": {grafanaDisabledINI, "stringData:\n  grafana.ini: \"[alerting]\\nenabled = true\\n\"\n"},
		"stringData over a true":  {grafanaLegacyINI, "stringData:\n  grafana.ini: \"[alerting]\\nenabled = false\\n\"\n"},
		"binaryData":              {grafanaLegacyINI, "binaryData:\n  grafana.ini: W2FsZXJ0aW5nXQo=\n"},
	} {
		t.Run(name, func(t *testing.T) {
			manifest := workload + configMapYAML("grafana", "monitoring", "grafana.ini", test.data) + test.other
			requireUnread(t, projectScan(t, map[string]string{"a.yaml": manifest}, grafanaUpgrade...), elsewhere, grafanaCommand)
		})
	}
	t.Run("stringData alone", func(t *testing.T) {
		manifest := workload + "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: grafana, namespace: monitoring}\nstringData:\n  grafana.ini: \"[alerting]\\nenabled = true\\n\"\n"
		requireUnread(t, projectScan(t, map[string]string{"a.yaml": manifest}, grafanaUpgrade...), elsewhere)
	})
}

// The API server drops a null from a field that is not nullable, so it is not a
// field that is set; a patch directive removes one.
func TestScanProjectCheckDoesNotBlockADeletedSetting(t *testing.T) {
	t.Parallel()
	for name, spec := range map[string]string{
		"null":                 "{maxScale: null}",
		"tilde":                "{maxScale: ~}",
		"null below the field": "{galera: {primary: {automaticFailover: null}}}",
		"patch directive":      "{maxScale: {$patch: delete}}",
	} {
		t.Run(name, func(t *testing.T) {
			requireUnread(t, projectScan(t, map[string]string{"a.yaml": mariaResource(spec)}, mariaUpgrade...), mariaCommand)
		})
	}
	t.Run("a set field beside a null one", func(t *testing.T) {
		requireBlocked(t, projectScan(t, map[string]string{"a.yaml": mariaResource("{maxScale: {enabled: true}, podAnnotations: null}")}, mariaUpgrade...), mariaMaxScaleRule)
	})
}
