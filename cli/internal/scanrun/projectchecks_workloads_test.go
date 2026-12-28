// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	otherImageRuns  = "runs an image of the project that scan does not read"
	grafanaCommand  = "prufyx check project --project grafana --effective-config FILE"
	lokiCommand     = "--loki-schema-config FILE"
	operatorCommand = "--mariadb-resource FILE"
)

// secondWorkload is a workload of another name whose one container, or one
// init container, runs image.
func secondWorkload(apiVersion, kind, image string, init bool) string {
	list := "containers"
	if init {
		list = "initContainers"
	}
	pod := list + ":\n- {name: main, image: \"" + image + "\"}\n"
	head := "apiVersion: " + apiVersion + "\nkind: " + kind + "\nmetadata: {name: old, namespace: monitoring}\nspec:\n"
	switch kind {
	case "Pod":
		return head + indent(pod, 2)
	case "CronJob":
		return head + "  schedule: \"0 0 * * *\"\n  jobTemplate:\n    spec:\n      template:\n        spec:\n" + indent(pod, 10)
	}
	return head + "  template:\n    spec:\n" + indent(pod, 6)
}

// otherImageCases are workloads that run an image of the project and are not
// read.
func otherImageCases(repository, reviewed, other string) map[string]string {
	digest := "@sha256:" + strings.Repeat("a", 64)
	return map[string]string{
		"another tag":        secondWorkload("apps/v1", "Deployment", repository+":"+other, false),
		"floating tag":       secondWorkload("apps/v1", "Deployment", repository+":latest", false),
		"no tag":             secondWorkload("apps/v1", "Deployment", repository, false),
		"digest only":        secondWorkload("apps/v1", "StatefulSet", repository+digest, false),
		"suffixed tag":       secondWorkload("apps/v1", "DaemonSet", repository+":"+reviewed+"-ubuntu", false),
		"quay":               secondWorkload("apps/v1", "Deployment", "quay.io/"+repository+":"+reviewed, false),
		"mirror":             secondWorkload("apps/v1", "Deployment", "registry.example.com/mirror/"+repository+":"+reviewed, false),
		"CronJob":            secondWorkload("batch/v1", "CronJob", repository+":"+reviewed, false),
		"Job":                secondWorkload("batch/v1", "Job", repository+":"+reviewed, false),
		"Pod":                secondWorkload("v1", "Pod", repository+":"+reviewed, false),
		"ReplicaSet":         secondWorkload("apps/v1", "ReplicaSet", repository+":"+reviewed, false),
		"init container":     secondWorkload("apps/v1", "Deployment", repository+":"+reviewed, true),
		"CronJob init":       secondWorkload("batch/v1", "CronJob", repository+":"+other, true),
		"old workload group": secondWorkload("extensions/v1beta1", "Deployment", repository+":"+reviewed, false),
	}
}

// A workload of the project that is not read may run what the check is about:
// the check names its file and decides nothing, also beside a workload that
// would block.
func TestScanProjectCheckHoldsBesideAWorkloadOfTheProjectItDoesNotRead(t *testing.T) {
	t.Parallel()
	for _, project := range []struct {
		name, repository, reviewed, other, command string
		beside                                     map[string]string
		upgrade                                    []string
	}{
		{"grafana blocking", "grafana/grafana", "10.4.0", "10.4", grafanaCommand, map[string]string{"a.yaml": grafanaBundle(grafanaLegacyINI)}, grafanaUpgrade},
		{"grafana quiet", "grafana/grafana", "10.4.0", "10.4", grafanaCommand, map[string]string{"a.yaml": grafanaBundle(grafanaDisabledINI)}, grafanaUpgrade},
		{"loki", "grafana/loki", "3.0.0", "2.9", lokiCommand, map[string]string{"a.yaml": lokiBundle(lokiArgs, lokiConfig("filesystem", "true"))}, lokiUpgrade},
		{"mariadb-operator", "ghcr.io/mariadb-operator/mariadb-operator", "25.8.4", "25.8", operatorCommand, map[string]string{"a.yaml": mariaResource("{maxScale: {enabled: true}}")}, mariaUpgrade},
	} {
		cases := otherImageCases(project.repository, project.reviewed, project.other)
		if project.name == "mariadb-operator" {
			delete(cases, "quay")
			cases["mirror"] = secondWorkload("apps/v1", "Deployment", "registry.example.com/mariadb-operator/mariadb-operator:25.8.4", false)
		}
		for name, workload := range cases {
			t.Run(project.name+" "+name, func(t *testing.T) {
				manifests := map[string]string{"a.yaml": project.beside["a.yaml"], "b.yaml": workload}
				result := projectScan(t, manifests, project.upgrade...)
				requireUnread(t, result, otherImageRuns, "b.yaml\"", project.command)
				if strings.Contains(projectGapText(result.Report), "found nothing to block") {
					t.Fatalf("gaps:\n%s", projectGapText(result.Report))
				}
			})
		}
	}
}

// A second container or an init container of the read workload is held too.
func TestScanProjectCheckHoldsBesideAContainerOfTheProjectItDoesNotRead(t *testing.T) {
	t.Parallel()
	configMap := configMapYAML("grafana", "monitoring", "grafana.ini", grafanaLegacyINI)
	workload := grafanaWorkload(grafanaContainer, grafanaVolume)
	for name, manifest := range map[string]string{
		"second container": strings.Replace(workload, "      volumes:\n", "      - {name: old, image: \"grafana/grafana:10.4\"}\n      volumes:\n", 1),
		"init container":   strings.Replace(workload, "      volumes:\n", "      initContainers:\n      - {name: old, image: \"grafana/grafana:11.0.0\"}\n      volumes:\n", 1),
	} {
		t.Run(name, func(t *testing.T) {
			requireUnread(t, projectScan(t, map[string]string{"a.yaml": manifest + "---\n" + configMap}, grafanaUpgrade...), otherImageRuns, "a.yaml\"")
		})
	}
}

// Another project's image holds nothing, and neither do the workloads the check
// reads or an image a resource of the checked operator names.
func TestScanProjectCheckStillBlocksBesideOtherImages(t *testing.T) {
	t.Parallel()
	for name, workload := range map[string]string{
		"init of another project":    secondWorkload("apps/v1", "Deployment", "busybox:1.36", true),
		"sidecar of another project": secondWorkload("batch/v1", "CronJob", "quay.io/kiwigrid/k8s-sidecar:1.27.4", false),
		"the image renderer":         secondWorkload("apps/v1", "Deployment", "grafana/grafana-image-renderer:3.10.0", false),
		"a read workload":            secondWorkload("apps/v1", "Deployment", "docker.io/grafana/grafana-oss:10.4.0", false),
	} {
		t.Run(name, func(t *testing.T) {
			manifests := map[string]string{"a.yaml": grafanaBundle(grafanaLegacyINI), "b.yaml": workload}
			// The added read workload mounts nothing: it is left open beside the
			// blocker of the other one.
			requireBlocked(t, projectScan(t, manifests, grafanaUpgrade...), grafanaBlockRule)
		})
	}
	resource := mariaResource("{maxScale: {enabled: true}, galera: {agent: {image: \"docker-registry3.mariadb.com/mariadb-operator/mariadb-operator:0.0.30\"}}}")
	operator := secondWorkload("apps/v1", "Deployment", "ghcr.io/mariadb-operator/mariadb-operator:25.8.4", false)
	requireBlocked(t, projectScan(t, map[string]string{"a.yaml": resource, "b.yaml": operator}, mariaUpgrade...), mariaMaxScaleRule)
}

func mariaResource(spec string) string {
	return "apiVersion: k8s.mariadb.com/v1alpha1\nkind: MariaDB\nmetadata: {name: db, namespace: data}\nspec: " + spec + "\n"
}

// With only the target given, a project check is not run, also when the
// manifests show the current version.
func TestScanProjectCheckIsNotRunOnADetectedVersion(t *testing.T) {
	t.Parallel()
	labels := "metadata: {name: grafana, namespace: monitoring, labels: {app.kubernetes.io/name: grafana, app.kubernetes.io/version: \"10.4.0\"}}"
	bundle := strings.Replace(grafanaBundle(grafanaLegacyINI), "metadata: {name: grafana, namespace: monitoring}", labels, 1)
	bundle = strings.Replace(bundle, "grafana/grafana:11.0.0", "grafana/grafana:10.4.0", 1)
	for name, knowledge := range map[string]Knowledge{"not listed": nil, "listed": knownKnowledge{embeddedKnowledge(t)}} {
		t.Run(name, func(t *testing.T) {
			_, paths := files(t, map[string]string{"a.yaml": bundle})
			result, err := scan(t, knowledge, append(append([]string{}, paths...), "--now", projectCheckNow, "--to", "grafana=11.0.0")...)
			if err != nil {
				t.Fatal(err)
			}
			checkInvariants(t, result.Report)
			requireUnread(t, result, "was not run, because the current version is not declared", "--from grafana=VERSION")
			text := projectGapText(result.Report)
			if strings.Contains(text, "only the project checks") || strings.Contains(text, grafanaBlockRule) {
				t.Fatalf("gaps:\n%s", text)
			}
			// The version was detected, or the test shows nothing.
			if len(result.Report.Inventory) != 1 || result.Report.Inventory[0].Current != "10.4.0" {
				t.Fatalf("inventory: %+v", result.Report.Inventory)
			}
		})
	}
}

// Grafana skips a byte order mark at the start of grafana.ini.
func TestScanGrafanaCheckReadsPastAByteOrderMark(t *testing.T) {
	t.Parallel()
	configMap := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: grafana, namespace: monitoring}\ndata:\n  grafana.ini: \"\\uFEFF[alerting]\\nenabled = true\\n\"\n"
	manifest := grafanaWorkload(grafanaContainer, grafanaVolume) + "---\n" + configMap
	requireBlocked(t, projectScan(t, map[string]string{"a.yaml": manifest}, grafanaUpgrade...), grafanaBlockRule)
}

func TestScanProjectCheckReasonsSayWhatIsMissing(t *testing.T) {
	t.Parallel()
	monitor := "apiVersion: monitoring.coreos.com/v1\nkind: ServiceMonitor\nmetadata: {name: grafana, namespace: monitoring}\nspec: {}\n"
	requireUnread(t, projectScan(t, map[string]string{"a.yaml": grafanaBundle(grafanaLegacyINI), "b.yaml": monitor}, grafanaUpgrade...),
		"holds something this check does not read, is not rendered, or is not read whole", "b.yaml\"")
	requireUnread(t, projectScan(t, map[string]string{"a.yaml": configMapYAML("grafana", "monitoring", "grafana.ini", grafanaLegacyINI)}, grafanaUpgrade...),
		"runs the reviewed image tagged exactly with the current or the target version")
	items := "- name: config\n  configMap:\n    name: grafana\n    items:\n    - {key: grafana.ini, path: other.ini}\n"
	manifest := grafanaWorkload(grafanaContainer, items) + "---\n" + configMapYAML("grafana", "monitoring", "grafana.ini", grafanaLegacyINI)
	result := projectScan(t, map[string]string{"a.yaml": manifest}, grafanaUpgrade...)
	requireUnread(t, result, "the items of the ConfigMap volume do not list the configuration file")
	if strings.Contains(projectGapText(result.Report), "is not in the input with that key") {
		t.Fatalf("gaps:\n%s", projectGapText(result.Report))
	}
}

// A plain directory of an application still blocks: its Service, RBAC, Ingress
// and PersistentVolumeClaim hold nothing back.
func TestScanProjectCheckBlocksOnAPlainDirectory(t *testing.T) {
	t.Parallel()
	beside := func(name string) map[string]string {
		meta := "metadata: {name: " + name + ", namespace: monitoring}\n"
		return map[string]string{
			"service.yaml": "apiVersion: v1\nkind: Service\n" + meta + "spec:\n  ports: [{port: 80}]\n",
			"rbac.yaml": "apiVersion: v1\nkind: ServiceAccount\n" + meta + "---\napiVersion: rbac.authorization.k8s.io/v1\nkind: Role\n" + meta +
				"rules: [{apiGroups: [\"\"], resources: [configmaps], verbs: [get]}]\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\n" + meta +
				"roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: " + name + "}\nsubjects: [{kind: ServiceAccount, name: " + name + "}]\n",
			"ingress.yaml": "apiVersion: networking.k8s.io/v1\nkind: Ingress\n" + meta + "spec:\n  rules: [{host: x.example.com}]\n",
			"pvc.yaml":     "apiVersion: v1\nkind: PersistentVolumeClaim\n" + meta + "spec:\n  accessModes: [ReadWriteOnce]\n",
		}
	}
	for _, test := range []struct {
		name, main string
		upgrade    []string
		rules      []string
	}{
		{"grafana", grafanaBundle(grafanaLegacyINI), grafanaUpgrade, []string{grafanaBlockRule}},
		{"loki", lokiBundle(lokiArgs, lokiConfig("filesystem", "true")), lokiUpgrade, []string{lokiSharedRule, lokiSchemaRule}},
		{"mariadb-operator", mariaResource("{maxScale: {enabled: true}}") + "---\n" + secondWorkload("apps/v1", "Deployment", "ghcr.io/mariadb-operator/mariadb-operator:25.8.4", false), mariaUpgrade, []string{mariaMaxScaleRule}},
	} {
		t.Run(test.name, func(t *testing.T) {
			manifests := beside(test.name)
			manifests["workload.yaml"] = test.main
			dir := t.TempDir()
			for name, content := range manifests {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			result, err := scan(t, nil, append([]string{dir, "--now", projectCheckNow}, test.upgrade...)...)
			if err != nil {
				t.Fatal(err)
			}
			checkInvariants(t, result.Report)
			requireBlocked(t, result, test.rules...)
		})
	}
}
