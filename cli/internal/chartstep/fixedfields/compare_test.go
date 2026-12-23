// SPDX-License-Identifier: AGPL-3.0-only

package fixedfields

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// obj writes one manifest. body is YAML at the top level of the object.
func obj(apiVersion, kind, name, body string) string {
	return fmt.Sprintf("apiVersion: %s\nkind: %s\nmetadata:\n  name: %s\n%s", apiVersion, kind, name, body)
}

func deployment(selector string) string {
	return obj("apps/v1", "Deployment", "web", "spec:\n  replicas: 1\n  selector:\n    matchLabels:\n      app: "+selector+"\n")
}

func statefulSet(spec string) string {
	return obj("apps/v1", "StatefulSet", "db", "spec:\n"+spec)
}

func job(spec string) string { return obj("batch/v1", "Job", "migrate", "spec:\n"+spec) }

func service(spec string) string { return obj("v1", "Service", "svc", "spec:\n"+spec) }

func pvc(spec string) string { return obj("v1", "PersistentVolumeClaim", "data", "spec:\n"+spec) }

func pv(spec string) string { return obj("v1", "PersistentVolume", "vol", "spec:\n"+spec) }

func pod(spec string) string { return obj("v1", "Pod", "p", "spec:\n"+spec) }

func storageClass(body string) string {
	return obj("storage.k8s.io/v1", "StorageClass", "fast", body)
}

func csi(spec string) string { return obj("storage.k8s.io/v1", "CSIDriver", "d", "spec:\n"+spec) }

func claims(storage, extra string) string {
	return "  volumeClaimTemplates:\n  - metadata:\n      name: data\n    spec:\n      resources:\n        requests:\n          storage: " + storage + "\n" + extra
}

func crd(group, scope, versions string) string {
	return obj("apiextensions.k8s.io/v1", "CustomResourceDefinition", "things.example.com",
		"spec:\n  group: "+group+"\n  scope: "+scope+"\n  names:\n    plural: things\n    kind: Thing\n  versions:\n"+versions)
}

type compareCase struct {
	name     string
	old, new string
	target   string // default 1.33
	// findings are "Kind path rule"; gaps are "Kind path reason".
	findings []string
	gaps     []string
}

func run(t *testing.T, c compareCase) Result {
	t.Helper()
	target := c.target
	if target == "" {
		target = "1.33"
	}
	result, err := Compare(Input{Old: []byte(c.old), OldAgain: []byte(c.old), New: []byte(c.new), Target: target, RenderedFor: target})
	if err != nil {
		t.Fatalf("Compare: %v", err)
	}
	return result
}

func findingKeys(r Result) []string {
	keys := []string{}
	for _, f := range r.Findings {
		keys = append(keys, f.Object.Kind+" "+f.Path+" "+f.Rule)
	}
	slices.Sort(keys)
	return keys
}

func gapKeys(gaps []Gap) []string {
	keys := []string{}
	for _, g := range gaps {
		keys = append(keys, g.Object.Kind+" "+g.Path+" "+string(g.Reason))
	}
	slices.Sort(keys)
	return keys
}

func check(t *testing.T, cases []compareCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := run(t, c)
			want := append([]string{}, c.findings...)
			slices.Sort(want)
			if got := findingKeys(r); !slices.Equal(got, want) {
				t.Errorf("findings = %q, want %q", got, want)
			}
			wantGaps := append([]string{}, c.gaps...)
			slices.Sort(wantGaps)
			if got := gapKeys(r.NotChecked); !slices.Equal(got, wantGaps) {
				t.Errorf("not checked = %q, want %q", got, wantGaps)
			}
			for _, f := range r.Findings {
				e := f.Evidence
				if e.File == "" || e.Line == "" || len(e.Commit) != 40 || e.Tag == "" {
					t.Errorf("finding %s %s has incomplete evidence %+v", f.Rule, f.Path, e)
				}
			}
		})
	}
}

func TestWorkloadSelectors(t *testing.T) {
	ds := func(v string) string {
		return obj("apps/v1", "DaemonSet", "a", "spec:\n  selector:\n    matchLabels:\n      app: "+v+"\n")
	}
	rs := func(v string) string {
		return obj("apps/v1", "ReplicaSet", "a", "spec:\n  selector:\n    matchLabels:\n      app: "+v+"\n")
	}
	check(t, []compareCase{
		{name: "deployment changed", old: deployment("a"), new: deployment("b"), findings: []string{"Deployment spec.selector deployment.selector"}},
		{name: "deployment label added", old: deployment("a"), new: deployment("a\n      tier: x"), findings: []string{"Deployment spec.selector deployment.selector"}},
		{name: "deployment same", old: deployment("a"), new: deployment("a")},
		{name: "deployment replicas only", old: deployment("a"), new: strings.Replace(deployment("a"), "replicas: 1", "replicas: 3", 1)},
		{name: "daemonset changed", old: ds("a"), new: ds("b"), findings: []string{"DaemonSet spec.selector daemonset.selector"}},
		{name: "daemonset same", old: ds("a"), new: ds("a")},
		{name: "replicaset changed", old: rs("a"), new: rs("b"), findings: []string{"ReplicaSet spec.selector replicaset.selector"}},
		{name: "replicaset same", old: rs("a"), new: rs("a")},
		{name: "old apiVersion", old: strings.Replace(deployment("a"), "apps/v1", "apps/v1beta1", 1), new: deployment("b"),
			gaps: []string{"Deployment  API_VERSION_NOT_IN_TABLES"}},
	})
}

func TestStatefulSet(t *testing.T) {
	base := "  serviceName: db\n  replicas: 1\n"
	finding := func(path, rule string) []string { return []string{"StatefulSet spec." + path + " statefulset." + rule} }
	check(t, []compareCase{
		{name: "serviceName", old: statefulSet(base), new: statefulSet("  serviceName: other\n"), findings: finding("serviceName", "serviceName")},
		{name: "serviceName one side", old: statefulSet(base), new: statefulSet("  replicas: 1\n"), gaps: []string{"StatefulSet spec.serviceName DEFAULT_NOT_CITED"}},
		{name: "selector", old: statefulSet("  selector:\n    matchLabels:\n      a: x\n"), new: statefulSet("  selector:\n    matchLabels:\n      a: z\n"), findings: finding("selector", "selector")},
		{name: "claim size", old: statefulSet(claims("1Gi", "")), new: statefulSet(claims("2Gi", "")), findings: finding("volumeClaimTemplates", "volumeClaimTemplates")},
		{name: "claim size spelled differently", old: statefulSet(claims("1Gi", "")), new: statefulSet(claims("1024Mi", ""))},
		{name: "claim added", old: statefulSet(base), new: statefulSet(base + claims("1Gi", "")), findings: finding("volumeClaimTemplates", "volumeClaimTemplates")},
		{name: "claim storage class added", old: statefulSet(claims("1Gi", "")), new: statefulSet(claims("1Gi", "      storageClassName: fast\n")), findings: finding("volumeClaimTemplates", "volumeClaimTemplates")},
		{name: "claim volumeMode written out", old: statefulSet(claims("1Gi", "")), new: statefulSet(claims("1Gi", "      volumeMode: Filesystem\n")),
			gaps: []string{"StatefulSet spec.volumeClaimTemplates DEFAULT_NOT_CITED"}},
		{name: "policy default written out", old: statefulSet(base), new: statefulSet(base + "  podManagementPolicy: OrderedReady\n")},
		{name: "policy default removed", old: statefulSet(base + "  podManagementPolicy: OrderedReady\n"), new: statefulSet(base)},
		{name: "policy from default", old: statefulSet(base), new: statefulSet(base + "  podManagementPolicy: Parallel\n"), findings: finding("podManagementPolicy", "podManagementPolicy")},
		{name: "history limit 1.32", target: "1.32", old: statefulSet(base), new: statefulSet(base + "  revisionHistoryLimit: 3\n"), findings: finding("revisionHistoryLimit", "revisionHistoryLimit")},
		{name: "history limit default 1.32", target: "1.32", old: statefulSet(base), new: statefulSet(base + "  revisionHistoryLimit: 10\n")},
		{name: "history limit 1.33", old: statefulSet(base), new: statefulSet(base + "  revisionHistoryLimit: 3\n")},
		{name: "allowed fields", old: statefulSet(base), new: statefulSet("  serviceName: db\n  replicas: 4\n  minReadySeconds: 3\n  template:\n    metadata:\n      labels:\n        a: b\n")},
		{name: "minReadySeconds 1.22", target: "1.22", old: statefulSet(base), new: statefulSet(base + "  minReadySeconds: 3\n"), gaps: []string{"StatefulSet spec.minReadySeconds FEATURE_GATE"}},
		{name: "ordinals before they exist", target: "1.25", old: statefulSet(base), new: statefulSet(base + "  ordinals:\n    start: 2\n"), gaps: []string{"StatefulSet spec.ordinals FIELD_NOT_IN_TABLES"}},
		{name: "unknown spec field", old: statefulSet(base), new: statefulSet(base + "  somethingNew: 1\n"), gaps: []string{"StatefulSet spec.somethingNew FIELD_NOT_IN_TABLES"}},
	})
}

func TestJob(t *testing.T) {
	finding := func(path, rule string) []string { return []string{"Job spec." + path + " job." + rule} }
	tmpl := func(image string) string {
		return "  template:\n    spec:\n      containers:\n      - name: c\n        image: " + image + "\n"
	}
	check(t, []compareCase{
		{name: "template is never a finding", old: job(tmpl("a:1")), new: job(tmpl("a:2")), gaps: []string{"Job spec.template LIVING_STATE"}},
		{name: "template same", old: job(tmpl("a:1")), new: job(tmpl("a:1"))},
		{name: "completions", old: job("  completions: 2\n"), new: job("  completions: 3\n"), findings: finding("completions", "completions")},
		{name: "completions default written out", old: job("  backoffLimit: 1\n"), new: job("  completions: 1\n")},
		{name: "completions from default", old: job("  backoffLimit: 1\n"), new: job("  completions: 3\n"), findings: finding("completions", "completions")},
		{name: "indexed tandem", old: job("  completionMode: Indexed\n  completions: 2\n  parallelism: 2\n"), new: job("  completionMode: Indexed\n  completions: 3\n  parallelism: 3\n")},
		{name: "indexed tandem behind a gate", target: "1.30", old: job("  completionMode: Indexed\n  completions: 2\n"), new: job("  completionMode: Indexed\n  completions: 3\n  parallelism: 3\n"),
			gaps: []string{"Job spec.completions FEATURE_GATE"}},
		{name: "indexed not tandem", old: job("  completionMode: Indexed\n  completions: 2\n"), new: job("  completionMode: Indexed\n  completions: 3\n  parallelism: 2\n"), findings: finding("completions", "completions")},
		{name: "tandem with no mode written", old: job("  completions: 2\n"), new: job("  completions: 3\n  parallelism: 3\n"), gaps: []string{"Job spec.completions DEFAULT_NOT_CITED"}},
		{name: "completion mode", old: job("  completionMode: Indexed\n"), new: job("  completionMode: NonIndexed\n"), findings: finding("completionMode", "completionMode")},
		{name: "completion mode 1.20", target: "1.20", old: job("  completionMode: Indexed\n"), new: job("  completionMode: NonIndexed\n"), gaps: []string{"Job spec.completionMode FIELD_NOT_IN_TABLES"}},
		{name: "selector", old: job("  selector:\n    matchLabels:\n      a: x\n"), new: job("  selector:\n    matchLabels:\n      a: z\n"), findings: finding("selector", "selector")},
		{name: "selector generated", old: job("  backoffLimit: 1\n"), new: job("  selector:\n    matchLabels:\n      a: z\n"), gaps: []string{"Job spec.selector DEFAULT_NOT_CITED"}},
		{name: "failure policy", old: job("  podFailurePolicy:\n    rules:\n    - action: Ignore\n"), new: job("  podFailurePolicy:\n    rules:\n    - action: FailJob\n"), findings: finding("podFailurePolicy", "podFailurePolicy")},
		{name: "failure policy added", old: job("  backoffLimit: 1\n"), new: job("  podFailurePolicy:\n    rules: []\n"), gaps: []string{"Job spec.podFailurePolicy DEFAULT_NOT_CITED"}},
		{name: "per index limit", old: job("  backoffLimitPerIndex: 1\n"), new: job("  backoffLimitPerIndex: 2\n"), findings: finding("backoffLimitPerIndex", "backoffLimitPerIndex")},
		{name: "managedBy", old: job("  managedBy: a.example/x\n"), new: job("  managedBy: b.example/x\n"), findings: finding("managedBy", "managedBy")},
		{name: "success policy", old: job("  successPolicy:\n    rules:\n    - succeededCount: 1\n"), new: job("  successPolicy:\n    rules:\n    - succeededCount: 2\n"), findings: finding("successPolicy", "successPolicy")},
		{name: "managedBy before it exists", target: "1.29", old: job("  managedBy: a.example/x\n"), new: job("  managedBy: b.example/x\n"), gaps: []string{"Job spec.managedBy FIELD_NOT_IN_TABLES"}},
		{name: "scheduling gate", target: "1.37", old: job("  scheduling: {}\n"), new: job("  scheduling:\n    disruptionMode: x\n"), gaps: []string{"Job spec.scheduling FEATURE_GATE"}},
		{name: "job that removes itself", old: job("  ttlSecondsAfterFinished: 5\n  completions: 2\n"), new: job("  ttlSecondsAfterFinished: 5\n  completions: 3\n"), gaps: []string{"Job spec.completions LIVING_STATE"}},
		{name: "cronjob may change", old: obj("batch/v1", "CronJob", "c", "spec:\n  schedule: a\n  jobTemplate:\n    spec:\n      completions: 1\n"), new: obj("batch/v1", "CronJob", "c", "spec:\n  schedule: b\n  jobTemplate:\n    spec:\n      completions: 2\n")},
	})
}

func TestService(t *testing.T) {
	ip := func(v string) string { return "  clusterIP: " + v + "\n" }
	lb := func(extra string) string { return "  type: LoadBalancer\n" + extra }
	finding := func(path, rule string) []string { return []string{"Service spec." + path + " service." + rule} }
	check(t, []compareCase{
		{name: "cluster IP", old: service(ip("10.0.0.1")), new: service(ip("10.0.0.2")), findings: finding("clusterIP", "clusterIP")},
		{name: "headless to address", old: service(ip("None")), new: service(ip("10.0.0.2")), findings: finding("clusterIP", "clusterIP")},
		{name: "server assigned address", old: service("  ports: []\n"), new: service(ip("None")), gaps: []string{"Service spec.clusterIP LIVING_STATE"}},
		{name: "address left out", old: service(ip("10.0.0.1")), new: service("  ports: []\n")},
		{name: "external name", old: service(ip("10.0.0.1")), new: service("  type: ExternalName\n" + ip("10.0.0.2"))},
		{name: "secondary address", old: service("  clusterIPs: [10.0.0.1, 'fd::1']\n"), new: service("  clusterIPs: [10.0.0.1, 'fd::2']\n"), findings: finding("clusterIPs", "clusterIP")},
		{name: "family", old: service("  ipFamilies: [IPv4]\n"), new: service("  ipFamilies: [IPv6]\n"), findings: finding("ipFamilies", "ipFamilies")},
		{name: "family added", old: service("  ipFamilies: [IPv4]\n"), new: service("  ipFamilies: [IPv4, IPv6]\n")},
		{name: "family headless", old: service(ip("None") + "  ipFamilies: [IPv4]\n"), new: service(ip("None") + "  ipFamilies: [IPv6]\n")},
		{name: "family 1.20", target: "1.20", old: service("  ipFamilies: [IPv4]\n"), new: service("  ipFamilies: [IPv6]\n"), gaps: []string{"Service spec.ipFamilies FEATURE_GATE"}},
		{name: "class", old: service(lb("  loadBalancerClass: a\n")), new: service(lb("  loadBalancerClass: b\n")), findings: finding("loadBalancerClass", "loadBalancerClass")},
		{name: "class added", old: service(lb("")), new: service(lb("  loadBalancerClass: b\n")), findings: finding("loadBalancerClass", "loadBalancerClass")},
		{name: "class while not balancer", old: service("  loadBalancerClass: a\n"), new: service(lb("  loadBalancerClass: b\n"))},
		{name: "class 1.20", target: "1.20", old: service(lb("  loadBalancerClass: a\n")), new: service(lb("  loadBalancerClass: b\n")), gaps: []string{"Service spec.loadBalancerClass FIELD_NOT_IN_TABLES"}},
		{name: "health port", old: service(lb("  externalTrafficPolicy: Local\n  healthCheckNodePort: 30001\n")), new: service(lb("  externalTrafficPolicy: Local\n  healthCheckNodePort: 30002\n")), findings: finding("healthCheckNodePort", "healthCheckNodePort")},
		{name: "health port not needed", old: service(lb("  externalTrafficPolicy: Local\n  healthCheckNodePort: 30001\n")), new: service(lb("  externalTrafficPolicy: Cluster\n  healthCheckNodePort: 30002\n"))},
	})
}

func TestVolumes(t *testing.T) {
	claim := func(path, rule string) []string {
		return []string{"PersistentVolumeClaim spec." + path + " pvc." + rule}
	}
	volume := func(path, rule string) []string { return []string{"PersistentVolume spec." + path + " pv." + rule} }
	size := func(v string) string { return "  resources:\n    requests:\n      storage: " + v + "\n" }
	check(t, []compareCase{
		{name: "access modes", old: pvc("  accessModes: [ReadWriteOnce]\n"), new: pvc("  accessModes: [ReadWriteMany]\n"), findings: claim("accessModes", "spec")},
		{name: "claim selector", old: pvc("  selector:\n    matchLabels:\n      a: x\n"), new: pvc("  selector:\n    matchLabels:\n      a: z\n"), findings: claim("selector", "spec")},
		{name: "storage class", old: pvc("  storageClassName: a\n"), new: pvc("  storageClassName: b\n"), findings: claim("storageClassName", "storageClassName")},
		{name: "storage class removed", old: pvc("  storageClassName: a\n"), new: pvc("  accessModes: []\n"), findings: claim("storageClassName", "storageClassName")},
		{name: "storage class set", old: pvc("  volumeName: v\n"), new: pvc("  volumeName: v\n  storageClassName: a\n"), gaps: []string{"PersistentVolumeClaim spec.storageClassName LIVING_STATE"}},
		{name: "volume name set once", old: pvc(size("1Gi")), new: pvc(size("1Gi") + "  volumeName: v\n"), gaps: []string{"PersistentVolumeClaim spec.volumeName LIVING_STATE"}},
		{name: "volume name", old: pvc("  volumeName: a\n"), new: pvc("  volumeName: b\n"), findings: claim("volumeName", "spec")},
		{name: "size", old: pvc(size("2Gi")), new: pvc(size("1Gi")), gaps: []string{"PersistentVolumeClaim spec.resources.requests.storage LIVING_STATE"}},
		{name: "size spelled differently", old: pvc(size("1")), new: pvc(size("'1000m'"))},
		{name: "claim mode", old: pvc("  volumeMode: Block\n"), new: pvc("  volumeMode: Filesystem\n"), findings: claim("volumeMode", "volumeMode")},
		{name: "attributes class", old: pvc("  volumeAttributesClassName: a\n"), new: pvc("  storageClassName: s\n"),
			gaps: []string{"PersistentVolumeClaim spec.volumeAttributesClassName LIVING_STATE", "PersistentVolumeClaim spec.storageClassName LIVING_STATE"}},
		{name: "old storage annotation", old: obj("v1", "PersistentVolumeClaim", "d", "  annotations:\n    volume.beta.kubernetes.io/storage-class: a\n"), new: obj("v1", "PersistentVolumeClaim", "d", "  annotations:\n    volume.beta.kubernetes.io/storage-class: b\n"),
			findings: []string{`PersistentVolumeClaim metadata.annotations["volume.beta.kubernetes.io/storage-class"] pvc.storageClassAnnotation`}},
		{name: "source", old: pv("  hostPath:\n    path: /a\n"), new: pv("  hostPath:\n    path: /b\n"), findings: volume("hostPath", "source")},
		{name: "source kind", old: pv("  hostPath:\n    path: /a\n"), new: pv("  nfs:\n    path: /a\n"), findings: volume("hostPath", "source")},
		{name: "expand secret added", old: pv("  csi:\n    driver: d\n"), new: pv("  csi:\n    driver: d\n    controllerExpandSecretRef:\n      name: s\n")},
		{name: "other source", old: pv("  local:\n    path: /a\n"), new: pv("  local:\n    path: /b\n"), gaps: []string{"PersistentVolume spec.local FIELD_NOT_IN_TABLES"}},
		{name: "mode", old: pv("  volumeMode: Block\n"), new: pv("  volumeMode: Filesystem\n"), findings: volume("volumeMode", "volumeMode")},
		{name: "node affinity", old: pv("  nodeAffinity:\n    required: a\n"), new: pv("  nodeAffinity:\n    required: b\n"), findings: volume("nodeAffinity", "nodeAffinity")},
		{name: "node affinity 1.35", target: "1.35", old: pv("  nodeAffinity:\n    required: a\n"), new: pv("  nodeAffinity:\n    required: b\n"), gaps: []string{"PersistentVolume spec.nodeAffinity FEATURE_GATE"}},
		{name: "node affinity set", old: pv("  capacity: {}\n"), new: pv("  capacity: {}\n  nodeAffinity:\n    required: a\n")},
		{name: "attributes class removed 1.34", target: "1.34", old: pv("  volumeAttributesClassName: a\n"), new: pv("  capacity: {}\n"), findings: volume("volumeAttributesClassName", "volumeAttributesClassName")},
		{name: "attributes class removed 1.33", old: pv("  volumeAttributesClassName: a\n"), new: pv("  capacity: {}\n"), gaps: []string{"PersistentVolume spec.volumeAttributesClassName FEATURE_GATE"}},
	})
}

func TestPod(t *testing.T) {
	c := func(image, extra string) string {
		return "  containers:\n  - name: c\n    image: " + image + "\n" + extra
	}
	f := func(path, rule string) []string { return []string{"Pod spec." + path + " pod." + rule} }
	check(t, []compareCase{
		{name: "image", old: pod(c("a", "")), new: pod(c("b", ""))},
		{name: "container added", old: pod(c("a", "")), new: pod(c("a", "  - name: d\n    image: x\n")), findings: f("containers", "containerCount")},
		{name: "other field", old: pod(c("a", "    workingDir: /a\n")), new: pod(c("a", "    workingDir: /b\n")), findings: f("containers[0].workingDir", "spec")},
		{name: "resources in place gate", target: "1.30", old: pod(c("a", "    resources:\n      limits:\n        cpu: 1\n")), new: pod(c("a", "    resources:\n      limits:\n        cpu: 2\n")), gaps: []string{"Pod spec.containers[0].resources FEATURE_GATE"}},
		{name: "resources", old: pod(c("a", "    resources:\n      limits:\n        cpu: 1\n")), new: pod(c("a", "    resources:\n      limits:\n        cpu: 2\n")), findings: f("containers[0].resources", "spec")},
		{name: "resources spelled differently", old: pod(c("a", "    resources:\n      limits:\n        cpu: 1\n")), new: pod(c("a", "    resources:\n      limits:\n        cpu: 1000m\n"))},
		{name: "deadline raised", old: pod("  activeDeadlineSeconds: 5\n"), new: pod("  activeDeadlineSeconds: 6\n"), findings: f("activeDeadlineSeconds", "activeDeadlineSeconds")},
		{name: "deadline lowered", old: pod("  activeDeadlineSeconds: 6\n"), new: pod("  activeDeadlineSeconds: 5\n")},
		{name: "toleration removed", old: pod("  tolerations:\n  - key: a\n    operator: Exists\n"), new: pod("  tolerations: []\n"), findings: f("tolerations", "tolerations")},
		{name: "toleration added", old: pod("  tolerations: []\n"), new: pod("  tolerations:\n  - key: a\n")},
		{name: "toleration default written", old: pod("  tolerations:\n  - key: a\n"), new: pod("  tolerations:\n  - key: a\n    operator: Equal\n"), gaps: []string{"Pod spec.tolerations DEFAULT_NOT_CITED"}},
		{name: "gate added", old: pod("  nodeName: n\n"), new: pod("  nodeName: n\n  schedulingGates:\n  - name: g\n"), findings: f("schedulingGates", "schedulingGates")},
		{name: "grace period", old: pod("  terminationGracePeriodSeconds: 5\n"), new: pod("  terminationGracePeriodSeconds: 6\n"), findings: f("terminationGracePeriodSeconds", "spec")},
		{name: "node selector", old: pod("  nodeName: n\n"), new: pod("  nodeName: n\n  nodeSelector:\n    a: b\n"), gaps: []string{"Pod spec.nodeSelector LIVING_STATE"}},
	})
}

func TestConfigAndSecret(t *testing.T) {
	cm := func(body string) string { return obj("v1", "ConfigMap", "c", body) }
	sec := func(body string) string { return obj("v1", "Secret", "s", body) }
	check(t, []compareCase{
		{name: "mutable map", old: cm("data:\n  a: x\n"), new: cm("data:\n  a: z\n")},
		{name: "immutable data", old: cm("immutable: true\ndata:\n  a: x\n"), new: cm("immutable: true\ndata:\n  a: z\n"), findings: []string{"ConfigMap data configmap.data"}},
		{name: "immutable binary data", old: cm("immutable: true\n"), new: cm("immutable: true\nbinaryData:\n  a: eQ==\n"), findings: []string{"ConfigMap binaryData configmap.binaryData"}},
		{name: "immutable only new", old: cm("data:\n  a: x\n"), new: cm("immutable: true\ndata:\n  a: z\n")},
		{name: "flag removed", old: cm("immutable: true\n"), new: cm("data: {}\n"), findings: []string{"ConfigMap immutable configmap.immutable"}},
		{name: "secret type", old: sec("type: Opaque\n"), new: sec("type: kubernetes.io/tls\n"), findings: []string{"Secret type secret.type"}},
		{name: "secret type one side", old: sec("data: {}\n"), new: sec("type: Opaque\n"), gaps: []string{"Secret type DEFAULT_NOT_CITED"}},
		{name: "secret payload", old: sec("immutable: true\ndata:\n  a: eA==\n"), new: sec("immutable: true\ndata:\n  a: eQ==\n"), gaps: []string{"Secret data SECRET_PAYLOAD_NOT_READ"}},
		{name: "secret flag", old: sec("immutable: true\n"), new: sec("immutable: false\n"), findings: []string{"Secret immutable secret.immutable"},
			gaps: []string{"Secret data SECRET_PAYLOAD_NOT_READ"}},
	})
}

func TestClusterKinds(t *testing.T) {
	binding := func(kind, role string) string {
		return obj("rbac.authorization.k8s.io/v1", kind, "b", "roleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: "+role+"\n")
	}
	ingc := func(v string) string {
		return obj("networking.k8s.io/v1", "IngressClass", "i", "spec:\n  controller: "+v+"\n")
	}
	pc := func(v, p string) string {
		return obj("scheduling.k8s.io/v1", "PriorityClass", "p", "value: "+v+"\npreemptionPolicy: "+p+"\n")
	}
	sc := func(path, rule string) string { return "StorageClass " + path + " storageclass." + rule }
	v1 := "  - name: v1\n"
	v2 := "  - name: v1\n  - name: v2\n"
	check(t, []compareCase{
		{name: "storage class", old: storageClass("provisioner: a\nreclaimPolicy: Delete\nvolumeBindingMode: Immediate\nparameters:\n  t: x\n"), new: storageClass("provisioner: b\nreclaimPolicy: Retain\nvolumeBindingMode: WaitForFirstConsumer\nparameters:\n  t: z\n"),
			findings: []string{sc("provisioner", "provisioner"), sc("parameters", "parameters"), sc("reclaimPolicy", "reclaimPolicy"), sc("volumeBindingMode", "volumeBindingMode")}},
		{name: "parameters added", old: storageClass("provisioner: a\n"), new: storageClass("provisioner: a\nparameters:\n  t: z\n"), findings: []string{sc("parameters", "parameters")}},
		{name: "reclaim written out", old: storageClass("provisioner: a\n"), new: storageClass("provisioner: a\nreclaimPolicy: Delete\n"), gaps: []string{"StorageClass reclaimPolicy DEFAULT_NOT_CITED"}},
		{name: "expansion may change", old: storageClass("provisioner: a\n"), new: storageClass("provisioner: a\nallowVolumeExpansion: true\n")},
		{name: "attach required", old: csi("  attachRequired: true\n"), new: csi("  attachRequired: false\n"), findings: []string{"CSIDriver spec.attachRequired csidriver.attachRequired"}},
		{name: "lifecycle modes", old: csi("  volumeLifecycleModes: [Persistent]\n"), new: csi("  volumeLifecycleModes: [Ephemeral]\n"), findings: []string{"CSIDriver spec.volumeLifecycleModes csidriver.volumeLifecycleModes"}},
		{name: "fs group policy 1.29", target: "1.29", old: csi("  fsGroupPolicy: File\n  podInfoOnMount: true\n"), new: csi("  fsGroupPolicy: None\n  podInfoOnMount: false\n"),
			findings: []string{"CSIDriver spec.fsGroupPolicy csidriver.fsGroupPolicy", "CSIDriver spec.podInfoOnMount csidriver.podInfoOnMount"}},
		{name: "fs group policy 1.30", target: "1.30", old: csi("  fsGroupPolicy: File\n"), new: csi("  fsGroupPolicy: None\n")},
		{name: "capacity 1.22", target: "1.22", old: csi("  storageCapacity: true\n"), new: csi("  storageCapacity: false\n"), findings: []string{"CSIDriver spec.storageCapacity csidriver.storageCapacity"}},
		{name: "capacity 1.23", target: "1.23", old: csi("  storageCapacity: true\n"), new: csi("  storageCapacity: false\n")},
		{name: "whole driver spec 1.20", target: "1.20", old: csi("  requiresRepublish: true\n"), new: csi("  requiresRepublish: false\n"), findings: []string{"CSIDriver spec csidriver.spec"}},
		{name: "ingress class", old: ingc("a/x"), new: ingc("b/x"), findings: []string{"IngressClass spec.controller ingressclass.controller"}},
		{name: "role binding", old: binding("RoleBinding", "a"), new: binding("RoleBinding", "b"), findings: []string{"RoleBinding roleRef rolebinding.roleRef"}},
		{name: "cluster role binding", old: binding("ClusterRoleBinding", "a"), new: binding("ClusterRoleBinding", "b"), findings: []string{"ClusterRoleBinding roleRef clusterrolebinding.roleRef"}},
		{name: "binding same", old: binding("RoleBinding", "a"), new: binding("RoleBinding", "a")},
		{name: "priority class", old: pc("1", "Never"), new: pc("2", "PreemptLowerPriority"), findings: []string{"PriorityClass value priorityclass.value", "PriorityClass preemptionPolicy priorityclass.preemptionPolicy"}},
		{name: "definition group", old: crd("a.example.com", "Namespaced", v1), new: crd("b.example.com", "Namespaced", v1), findings: []string{"CustomResourceDefinition spec.group crd.group"}},
		{name: "definition scope", old: crd("a.example.com", "Namespaced", v1), new: crd("a.example.com", "Cluster", v1), gaps: []string{"CustomResourceDefinition spec.scope LIVING_STATE"}},
		{name: "definition version removed", old: crd("a.example.com", "Namespaced", v2), new: crd("a.example.com", "Namespaced", v1), gaps: []string{"CustomResourceDefinition spec.versions LIVING_STATE"}},
		{name: "definition version added", old: crd("a.example.com", "Namespaced", v1), new: crd("a.example.com", "Namespaced", v2)},
		{name: "built-in kind outside the tables", old: obj("autoscaling/v2", "HorizontalPodAutoscaler", "h", "spec:\n  maxReplicas: 1\n"), new: obj("autoscaling/v2", "HorizontalPodAutoscaler", "h", "spec:\n  maxReplicas: 2\n"), gaps: []string{"HorizontalPodAutoscaler  KIND_NOT_IN_TABLES"}},
		{name: "kinds with nothing fixed", old: obj("v1", "ServiceAccount", "a", "") + "---\n" + obj("policy/v1", "PodDisruptionBudget", "b", "spec:\n  minAvailable: 1\n"),
			new: obj("v1", "ServiceAccount", "a", "automountServiceAccountToken: false\n") + "---\n" + obj("policy/v1", "PodDisruptionBudget", "b", "spec:\n  minAvailable: 2\n")},
	})
}

// A changed custom resource is named as not covered. It is not one of the
// things that could not be checked about the built-in objects.
func TestCustomResources(t *testing.T) {
	widget := func(name, size string) string {
		return obj("example.com/v1", "Widget", name, "spec:\n  size: "+size+"\n")
	}
	gateway := func(v string) string {
		return obj("gateway.networking.k8s.io/v1", "Gateway", "g", "spec:\n  gatewayClassName: "+v+"\n")
	}
	old := strings.Join([]string{deployment("a"), widget("changed", "1"), widget("same", "1"), widget("gone", "1"), gateway("a")}, "---\n")
	next := strings.Join([]string{deployment("b"), widget("changed", "2"), widget("same", "1"), widget("new", "1"), gateway("b")}, "---\n")
	r := run(t, compareCase{old: old, new: next})
	names := func(objects []Object) []string {
		out := []string{}
		for _, o := range objects {
			out = append(out, o.Kind+" "+o.Name)
		}
		return out
	}
	if got := names(r.NotCovered); !slices.Equal(got, []string{"Widget changed", "Gateway g"}) {
		t.Errorf("not covered = %q", got)
	}
	if got := names(r.Checked); !slices.Equal(got, []string{"Deployment web"}) {
		t.Errorf("checked = %q", got)
	}
	if len(r.NotChecked) != 0 || len(r.Findings) != 1 {
		t.Errorf("not checked = %q, findings = %q", gapKeys(r.NotChecked), findingKeys(r))
	}
	if got, gone := names(r.Added), names(r.Removed); !slices.Equal(got, []string{"Widget new"}) || !slices.Equal(gone, []string{"Widget gone"}) {
		t.Errorf("added = %q, removed = %q", got, gone)
	}

	// Renders of the old version that differ by themselves, a render that
	// writes the object twice and a namespace written on one side still name
	// the custom resource.
	r, err := Compare(Input{Old: []byte(widget("w", "1")), OldAgain: []byte(widget("w", "9")), New: []byte(widget("w", "2")), Target: "1.33", RenderedFor: "1.33"})
	if err != nil || !slices.Equal(names(r.NotCovered), []string{"Widget w"}) || len(r.NotChecked) != 0 {
		t.Errorf("differing renders: %v %+v", err, r)
	}
	r = run(t, compareCase{old: widget("w", "1") + "---\n" + widget("w", "3"), new: widget("w", "2")})
	if !slices.Equal(names(r.NotCovered), []string{"Widget w"}) || len(r.NotChecked) != 0 {
		t.Errorf("written twice: %+v", r)
	}
	moved := strings.Replace(widget("w", "1"), "name: w\n", "name: w\n  namespace: x\n", 1)
	r = run(t, compareCase{old: widget("w", "1"), new: moved})
	if !slices.Equal(names(r.NotCovered), []string{"Widget w"}) || len(r.NotChecked) != 0 {
		t.Errorf("namespace on one side: %+v", r)
	}

	// A group the project does not ship always has a dot. Without one the
	// object stays among those not checked.
	bare := obj("widgets/v1", "Widget", "w", "")
	r = run(t, compareCase{old: bare, new: bare})
	if len(r.NotCovered) != 0 || !slices.Equal(gapKeys(r.NotChecked), []string{"Widget  KIND_NOT_IN_TABLES"}) {
		t.Errorf("dotless group: %+v", r)
	}
}

// unfixed writes one object of each kind that has no fixed field, in the
// stable version of its group.
func unfixed(v string) []string {
	rules := "rules:\n- verbs: [" + v + "]\n"
	hooks := "webhooks:\n- name: " + v + "\n"
	return []string{
		obj("rbac.authorization.k8s.io/v1", "ClusterRole", "cr", rules),
		obj("rbac.authorization.k8s.io/v1", "Role", "ro", rules),
		obj("admissionregistration.k8s.io/v1", "MutatingWebhookConfiguration", "mw", hooks),
		obj("admissionregistration.k8s.io/v1", "ValidatingWebhookConfiguration", "vw", hooks),
		obj("admissionregistration.k8s.io/v1", "ValidatingAdmissionPolicy", "vp", "spec:\n  failurePolicy: "+v+"\n"),
		obj("admissionregistration.k8s.io/v1", "ValidatingAdmissionPolicyBinding", "vb", "spec:\n  policyName: "+v+"\n"),
		obj("resource.k8s.io/v1", "DeviceClass", "dc", "spec:\n  selectors:\n  - cel:\n      expression: "+v+"\n"),
	}
}

func TestKindsWithoutFixedFields(t *testing.T) {
	old, next := strings.Join(unfixed("a"), "---\n"), strings.Join(unfixed("b"), "---\n")
	for target, want := range map[string]int{"1.20": 4, "1.29": 4, "1.30": 6, "1.33": 6, "1.34": 7, "1.37": 7} {
		t.Run(target, func(t *testing.T) {
			r := run(t, compareCase{old: old, new: next, target: target})
			if len(r.Checked) != want || len(r.NoFixedField) != want || len(r.Findings)+len(r.NotCovered) != 0 {
				t.Fatalf("checked %d, without fixed field %d, want %d: %+v", len(r.Checked), len(r.NoFixedField), want, r)
			}
			// A version the source does not show at this minor stays unchecked.
			if len(r.NotChecked) != 7-want {
				t.Fatalf("not checked = %q", gapKeys(r.NotChecked))
			}
			for _, g := range r.NotChecked {
				if g.Reason != APIVersionNotInTables {
					t.Fatalf("not checked = %q", gapKeys(r.NotChecked))
				}
			}
			for _, u := range r.NoFixedField {
				if u.Evidence.File == "" || u.Evidence.Line == "" || len(u.Evidence.Commit) != 40 {
					t.Fatalf("%s has no evidence: %+v", u.Object.Kind, u.Evidence)
				}
			}
		})
	}
	// Other versions of these groups are not claimed.
	for _, other := range [][2]string{
		{"admissionregistration.k8s.io/v1beta1", "ValidatingAdmissionPolicy"},
		{"resource.k8s.io/v1beta2", "DeviceClass"},
		{"rbac.authorization.k8s.io/v1beta1", "Role"},
	} {
		body := obj(other[0], other[1], "x", "")
		r := run(t, compareCase{old: body, new: body, target: "1.37"})
		if got := gapKeys(r.NotChecked); len(r.Checked) != 0 || !slices.Equal(got, []string{other[1] + "  API_VERSION_NOT_IN_TABLES"}) {
			t.Errorf("%s: %q %+v", other[0], got, r.Checked)
		}
	}
}

func TestObjectsOnOneSide(t *testing.T) {
	renamed := strings.Replace(deployment("b"), "name: web", "name: web2", 1)
	r := run(t, compareCase{old: deployment("a"), new: renamed})
	if len(r.Findings) != 0 || len(r.Added) != 1 || r.Added[0].Name != "web2" || len(r.Removed) != 1 || r.Removed[0].Name != "web" {
		t.Fatalf("renamed object: %+v", r)
	}
	moved := strings.Replace(deployment("b"), "name: web\n", "name: web\n  namespace: x\n", 1)
	r = run(t, compareCase{old: deployment("a"), new: moved})
	if got := gapKeys(r.NotChecked); len(r.Findings) != 0 || !slices.Contains(got, "Deployment  NAMESPACE_STATED_ON_ONE_SIDE") {
		t.Fatalf("namespace on one side: %q %+v", got, r.Findings)
	}
}

func TestLeftOut(t *testing.T) {
	for name, annotation := range map[string]string{
		"helm hook":  "helm.sh/hook: pre-upgrade",
		"argo hook":  "argocd.argoproj.io/hook: PreSync",
		"argo force": "argocd.argoproj.io/sync-options: Force=true,Replace=true",
	} {
		t.Run(name, func(t *testing.T) {
			plain := job("  completions: 2\n")
			marked := strings.Replace(job("  completions: 3\n"), "name: migrate\n", "name: migrate\n  annotations:\n    "+annotation+"\n", 1)
			for _, pair := range [][2]string{{plain, marked}, {marked, plain}} {
				r := run(t, compareCase{old: pair[0], new: pair[1]})
				if len(r.Findings) != 0 || len(r.LeftOut) != 1 || r.LeftOut[0].Reason != Hook || r.LeftOut[0].Object.Name != "migrate" {
					t.Fatalf("%+v", r)
				}
			}
		})
	}
}

func TestSecondOldRender(t *testing.T) {
	old, again, next := deployment("r1"), deployment("r2"), deployment("r3")
	r, err := Compare(Input{Old: []byte(old), OldAgain: []byte(again), New: []byte(next), Target: "1.33", RenderedFor: "1.33"})
	if err != nil {
		t.Fatal(err)
	}
	differing := []string{"Deployment spec.selector OLD_RENDERS_DIFFER", "Deployment spec.selector.matchLabels.app OLD_RENDERS_DIFFER"}
	if got := gapKeys(r.NotChecked); len(r.Findings) != 0 || !slices.Equal(got, differing) {
		t.Fatalf("differing renders: %q %+v", got, r.Findings)
	}
	r, err = Compare(Input{Old: []byte(old), New: []byte(next), Target: "1.33", RenderedFor: "1.33"})
	if err != nil {
		t.Fatal(err)
	}
	if got := gapKeys(r.NotChecked); len(r.Findings) != 1 || r.Findings[0].Repeated || !slices.Equal(got, []string{"  NO_SECOND_OLD_RENDER"}) {
		t.Fatalf("no second render: %q %+v", got, r.Findings)
	}
	r = run(t, compareCase{old: old, new: next})
	if len(r.Findings) != 1 || !r.Findings[0].Repeated {
		t.Fatalf("equal renders: %+v", r)
	}
}

func TestPositionsAndEvidence(t *testing.T) {
	list := "# comment\n---\n---\napiVersion: v1\nkind: List\nitems:\n- apiVersion: apps/v1\n  kind: Deployment\n  metadata:\n    name: web\n  spec:\n    selector:\n      matchLabels:\n        app: a\n"
	r := run(t, compareCase{old: list, new: "\n" + deployment("b")})
	if len(r.Findings) != 1 {
		t.Fatalf("%+v", r)
	}
	f := r.Findings[0]
	if f.Old != (Position{Present: true, Document: 0, Item: 0, Line: 12}) || f.New != (Position{Present: true, Document: 0, Item: -1, Line: 8}) {
		t.Fatalf("positions old=%+v new=%+v", f.Old, f.New)
	}
	want := Evidence{File: "pkg/registry/apps/deployment/strategy.go", Line: "151", Tag: "v1.33.13", Commit: "c029d48d28322ad0369aabdcf8b656fd3195cd30"}
	if f.Evidence != want || f.Object != (Object{APIVersion: "apps/v1", Kind: "Deployment", Name: "web"}) {
		t.Fatalf("evidence %+v object %+v", f.Evidence, f.Object)
	}
}

// goldenEvidence reads testdata/evidence.golden: minor, then rule, to the
// file and line.
func goldenEvidence(t *testing.T) map[int]map[string]string {
	t.Helper()
	raw, err := os.ReadFile("testdata/evidence.golden")
	if err != nil {
		t.Fatal(err)
	}
	golden := map[int]map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rule, rest, _ := strings.Cut(line, "|")
		file, entries, _ := strings.Cut(rest, "|")
		for _, entry := range strings.Fields(entries) {
			minors, at, _ := strings.Cut(entry, "=")
			low, high, ranged := strings.Cut(minors, "-")
			if !ranged {
				high = low
			}
			first, errFirst := strconv.Atoi(low)
			last, errLast := strconv.Atoi(high)
			if errFirst != nil || errLast != nil || at == "" {
				t.Fatalf("bad golden entry %q of %s", entry, rule)
			}
			for minor := first; minor <= last; minor++ {
				if golden[minor] == nil {
					golden[minor] = map[string]string{}
				}
				if golden[minor][rule] != "" {
					t.Fatalf("golden lists %s twice at 1.%d", rule, minor)
				}
				golden[minor][rule] = file + ":" + at
			}
		}
	}
	return golden
}

// Every rule reports the listed source file and line at every minor, and no
// rule reports at a minor it has no line for.
func TestEvidenceAtEveryMinor(t *testing.T) {
	golden := goldenEvidence(t)
	selector := func(kind, name string) string {
		return obj("apps/v1", kind, name, "spec:\n  selector:\n    matchLabels:\n      app: a\n")
	}
	old := strings.Join([]string{
		deployment("a"),
		selector("DaemonSet", "ds"),
		selector("ReplicaSet", "rs"),
		strings.Join(unfixed("kept"), "---\n"),
		obj("v1", "PersistentVolumeClaim", "annotated", "  annotations:\n    volume.beta.kubernetes.io/storage-class: a\n"),
		statefulSet("  serviceName: a\n  podManagementPolicy: Parallel\n  revisionHistoryLimit: 1\n  selector:\n    matchLabels:\n      a: x\n" + claims("1Gi", "")),
		job("  completions: 2\n  completionMode: Indexed\n  podFailurePolicy: a\n  backoffLimitPerIndex: 1\n  managedBy: a\n  successPolicy: a\n  selector:\n    matchLabels:\n      a: x\n"),
		service("  type: LoadBalancer\n  externalTrafficPolicy: Local\n  healthCheckNodePort: 1\n  loadBalancerClass: a\n  clusterIP: 10.0.0.1\n  ipFamilies: [IPv4]\n"),
		pv("  hostPath:\n    path: /a\n  volumeMode: Block\n  nodeAffinity: a\n  volumeAttributesClassName: a\n"),
		pvc("  accessModes: [a]\n  storageClassName: a\n  volumeMode: Block\n"),
		pod("  activeDeadlineSeconds: 1\n  tolerations:\n  - key: a\n  terminationGracePeriodSeconds: 1\n  nodeName: a\n  containers:\n  - name: a\n  schedulingGates: []\n"),
		obj("v1", "ConfigMap", "c", "immutable: true\ndata:\n  a: x\nbinaryData:\n  b: eA==\n"),
		obj("v1", "Secret", "s", "immutable: true\ntype: a\n"),
		storageClass("provisioner: a\nreclaimPolicy: a\nvolumeBindingMode: a\nparameters:\n  a: x\n"),
		csi("  attachRequired: true\n  volumeLifecycleModes: [a]\n  fsGroupPolicy: a\n  podInfoOnMount: true\n  storageCapacity: true\n"),
		obj("networking.k8s.io/v1", "IngressClass", "i", "spec:\n  controller: a\n"),
		obj("rbac.authorization.k8s.io/v1", "RoleBinding", "b", "roleRef:\n  name: a\n"),
		obj("rbac.authorization.k8s.io/v1", "ClusterRoleBinding", "b", "roleRef:\n  name: a\n"),
		obj("scheduling.k8s.io/v1", "PriorityClass", "p", "value: 1\npreemptionPolicy: a\n"),
		crd("a", "Namespaced", "  - name: v1\n"),
	}, "---\n")
	replacer := strings.NewReplacer(
		"app: a", "app: b", "serviceName: a", "serviceName: b", "Parallel", "Other", "revisionHistoryLimit: 1", "revisionHistoryLimit: 2",
		"a: x", "a: z", "storage: 1Gi", "storage: 2Gi", "completions: 2", "completions: 3", "completionMode: Indexed", "completionMode: NonIndexed",
		"podFailurePolicy: a", "podFailurePolicy: b", "backoffLimitPerIndex: 1", "backoffLimitPerIndex: 2", "managedBy: a", "managedBy: b",
		"successPolicy: a", "successPolicy: b", "healthCheckNodePort: 1", "healthCheckNodePort: 2", "loadBalancerClass: a", "loadBalancerClass: b",
		"10.0.0.1", "10.0.0.2", "[IPv4]", "[IPv6]", "path: /a", "path: /b", "volumeMode: Block", "volumeMode: Filesystem",
		"nodeAffinity: a", "nodeAffinity: b", "volumeAttributesClassName: a", "other: a", "[a]", "[b]", "storageClassName: a", "storageClassName: b",
		"activeDeadlineSeconds: 1", "activeDeadlineSeconds: 2", "- key: a", "- key: b", "terminationGracePeriodSeconds: 1", "terminationGracePeriodSeconds: 2",
		"nodeName: a", "nodeName: b", "schedulingGates: []", "schedulingGates: [{name: g}]", "  - name: a\n", "  - name: a\n  - name: b\n",
		"immutable: true", "immutable: false", "type: a", "type: b", "provisioner: a", "provisioner: b", "reclaimPolicy: a", "reclaimPolicy: b",
		"volumeBindingMode: a", "volumeBindingMode: b", "attachRequired: true", "attachRequired: false", "fsGroupPolicy: a", "fsGroupPolicy: b",
		"podInfoOnMount: true", "podInfoOnMount: false", "storageCapacity: true", "storageCapacity: false", "controller: a", "controller: b",
		"  name: a\n", "  name: b\n", "value: 1", "value: 2", "preemptionPolicy: a", "preemptionPolicy: b", "group: a", "group: b", "plural: things", "plural: others",
		"b: eA==", "b: eQ==", "storage-class: a", "storage-class: b",
	)
	// The replacer must not rename objects.
	next := replacer.Replace(old)
	for minor := 20; minor <= 37; minor++ {
		r := run(t, compareCase{old: old, new: next, target: fmt.Sprintf("1.%d", minor)})
		reported := map[string]bool{}
		for _, f := range r.Findings {
			reported[f.Rule] = true
			if got, want := f.Evidence.File+":"+f.Evidence.Line, golden[minor][f.Rule]; got != want {
				t.Errorf("1.%d: %s cites %s, want %q", minor, f.Rule, got, want)
			}
		}
		for _, u := range r.NoFixedField {
			rule := "nofixed." + u.Object.Kind
			reported[rule] = true
			if got, want := u.Evidence.File+":"+u.Evidence.Line, golden[minor][rule]; got != want {
				t.Errorf("1.%d: %s cites %s, want %q", minor, rule, got, want)
			}
		}
		for rule := range golden[minor] {
			if !reported[rule] {
				t.Errorf("1.%d: %s reported nothing", minor, rule)
			}
		}
	}
}

// Completions is one only when parallelism is left out as well.
func TestJobCompletionDefaults(t *testing.T) {
	finding := []string{"Job spec.completions job.completions"}
	indexed := func(spec string) string { return job("  completionMode: Indexed\n" + spec) }
	both := indexed("  completions: 2\n  parallelism: 2\n")
	check(t, []compareCase{
		{name: "tandem with default parallelism", old: both, new: indexed("  completions: 1\n")},
		{name: "tandem with both left out", old: both, new: indexed("")},
		{name: "work queue loses the default", old: job("  completions: 1\n"), new: job("  parallelism: 3\n"), findings: finding},
		{name: "work queue gains a count", old: job("  parallelism: 3\n"), new: job("  completions: 1\n"), findings: finding},
		{name: "work queue unchanged", old: job("  parallelism: 3\n"), new: job("  parallelism: 4\n")},
	})
}

// A null entry of a string map is the empty string on the server.
func TestNullEntries(t *testing.T) {
	cm := func(data string) string { return obj("v1", "ConfigMap", "c", "immutable: true\ndata:"+data) }
	added := []string{"ConfigMap data configmap.data"}
	check(t, []compareCase{
		{name: "null and empty", old: cm("\n  a:\n"), new: cm("\n  a: \"\"\n")},
		{name: "empty and null", old: cm("\n  a: \"\"\n"), new: cm("\n  a:\n")},
		{name: "null entry added", old: cm(" {}\n"), new: cm("\n  a:\n"), findings: added},
		{name: "null entry removed", old: cm("\n  a:\n"), new: cm(" {}\n"), findings: added},
		{name: "selector label without value added", old: deployment("a"), new: deployment("a\n      tier:"), findings: []string{"Deployment spec.selector deployment.selector"}},
	})
}

func TestVolumeName(t *testing.T) {
	name := func(v string) string { return pvc("  accessModes: [a]\n  volumeName: " + v + "\n") }
	unset := pvc("  accessModes: [a]\n")
	living := []string{"PersistentVolumeClaim spec.volumeName LIVING_STATE"}
	check(t, []compareCase{
		{name: "set", old: unset, new: name("pv-b"), gaps: living},
		{name: "set from empty", old: name(`""`), new: name("pv-b"), gaps: living},
		{name: "removed", old: name("pv-b"), new: unset, gaps: living},
		{name: "empty written out", old: unset, new: name(`""`)},
	})
}

// Entries named status or creationTimestamp are user data like any other.
func TestUserKeysNamedLikeSystemFields(t *testing.T) {
	cm := func(body string) string { return obj("v1", "ConfigMap", "c", "immutable: true\n"+body) }
	check(t, []compareCase{
		{name: "selector label", old: deployment("a"), new: deployment("a\n      status: x"), findings: []string{"Deployment spec.selector deployment.selector"}},
		{name: "map key", old: cm("data: {}\n"), new: cm("data:\n  creationTimestamp: x\n"), findings: []string{"ConfigMap data configmap.data"}},
		{name: "claim template status", old: statefulSet(claims("1Gi", "")), new: statefulSet(claims("1Gi", "    status:\n      labels:\n        a: b\n")),
			gaps: []string{"StatefulSet spec.volumeClaimTemplates DEFAULT_NOT_CITED"}},
	})
}

func TestLegacyExtensionsGroup(t *testing.T) {
	legacy := func(v string) string { return strings.Replace(deployment(v), "apps/v1", "extensions/v1beta1", 1) }
	for name, pair := range map[string][2]string{"from": {legacy("a"), deployment("b")}, "to": {deployment("a"), legacy("b")}} {
		t.Run(name, func(t *testing.T) {
			r := run(t, compareCase{old: pair[0], new: pair[1]})
			want := []string{"Deployment  API_VERSION_NOT_IN_TABLES"}
			if got := gapKeys(r.NotChecked); !slices.Equal(got, want) || len(r.Findings)+len(r.Added)+len(r.Removed) != 0 {
				t.Fatalf("not checked = %q, result %+v", got, r)
			}
		})
	}
}

func TestSpellingsTheServerReadsDifferently(t *testing.T) {
	cpu := func(v string) string {
		return pod("  containers:\n  - name: c\n    resources:\n      limits:\n        cpu: " + v + "\n")
	}
	deadline := func(v string) string { return pod("  activeDeadlineSeconds: " + v + "\n") }
	binary := func(v string) string {
		return obj("v1", "ConfigMap", "c", "immutable: true\nbinaryData:\n  a: "+v+"\n")
	}
	attribute := func(v string) string {
		return pv("  csi:\n    driver: d\n    volumeAttributes:\n      storage: " + v + "\n")
	}
	check(t, []compareCase{
		{name: "octal quantity", old: cpu("010"), new: cpu("8"), gaps: []string{"Pod spec.containers[0].resources DEFAULT_NOT_CITED"}},
		{name: "octal deadline", old: deadline("8"), new: deadline("010"), gaps: []string{"Pod spec.activeDeadlineSeconds DEFAULT_NOT_CITED"}},
		{name: "line breaks in binary data", old: binary("eHl6eHl6"), new: binary(`"eHl6\r\neHl6\n"`)},
		{name: "string attribute that looks like a quantity", old: attribute("1Gi"), new: attribute("1024Mi"), findings: []string{"PersistentVolume spec.csi pv.source"}},
	})
}

func TestBetaNodeLabels(t *testing.T) {
	affinity := func(key string) string { return pv("  nodeAffinity:\n    required:\n      key: " + key + "\n") }
	beta, stable := affinity("beta.kubernetes.io/os"), affinity("kubernetes.io/os")
	check(t, []compareCase{
		{name: "rewrite allowed", old: beta, new: stable, gaps: []string{"PersistentVolume spec.nodeAffinity DEFAULT_NOT_CITED"}},
		{name: "before the exception", target: "1.26", old: beta, new: stable, findings: []string{"PersistentVolume spec.nodeAffinity pv.nodeAffinity"}},
	})
}

// Only a field that differs between the two old renders is left out.
func TestSecondOldRenderPerField(t *testing.T) {
	annotated := func(sum, selector string) string {
		return strings.Replace(deployment(selector), "name: web\n", "name: web\n  annotations:\n    checksum: "+sum+"\n", 1)
	}
	r, err := Compare(Input{Old: []byte(annotated("one", "a")), OldAgain: []byte(annotated("two", "a")), New: []byte(annotated("three", "b")), Target: "1.33", RenderedFor: "1.33"})
	if err != nil {
		t.Fatal(err)
	}
	if got := findingKeys(r); !slices.Equal(got, []string{"Deployment spec.selector deployment.selector"}) || !r.Findings[0].Repeated {
		t.Errorf("findings = %q", got)
	}
	if got := gapKeys(r.NotChecked); !slices.Equal(got, []string{"Deployment metadata.annotations.checksum OLD_RENDERS_DIFFER"}) {
		t.Errorf("not checked = %q", got)
	}
	if len(r.Checked) != 1 {
		t.Errorf("checked = %+v", r.Checked)
	}

	// A hook written by one old render only leaves the object out.
	hook := strings.Replace(deployment("a"), "name: web\n", "name: web\n  annotations:\n    helm.sh/hook: test\n", 1)
	r, err = Compare(Input{Old: []byte(deployment("a")), OldAgain: []byte(hook), New: []byte(deployment("b")), Target: "1.33", RenderedFor: "1.33"})
	if err != nil || len(r.Findings) != 0 || len(r.LeftOut) != 1 {
		t.Errorf("hook in one render: %v %+v", err, r)
	}
}

func TestRefusedInput(t *testing.T) {
	good := []byte(deployment("a"))
	for name, c := range map[string]struct {
		in   Input
		want error
	}{
		"minor below":        {Input{Old: good, New: good, Target: "1.19", RenderedFor: "1.19"}, ErrTarget},
		"minor above":        {Input{Old: good, New: good, Target: "1.38", RenderedFor: "1.38"}, ErrTarget},
		"patch version":      {Input{Old: good, New: good, Target: "1.33.1", RenderedFor: "1.33.1"}, ErrTarget},
		"leading zero":       {Input{Old: good, New: good, Target: "1.033", RenderedFor: "1.033"}, ErrTarget},
		"rendered not told":  {Input{Old: good, New: good, Target: "1.33"}, ErrRenderedFor},
		"rendered other":     {Input{Old: good, New: good, Target: "1.33", RenderedFor: "1.32"}, ErrRenderedFor},
		"no old":             {Input{New: good, Target: "1.33", RenderedFor: "1.33"}, ErrInput},
		"empty second":       {Input{Old: good, OldAgain: []byte{}, New: good, Target: "1.33", RenderedFor: "1.33"}, ErrInput},
		"duplicate key":      {Input{Old: good, New: []byte("apiVersion: v1\nkind: ConfigMap\nkind: Secret\n"), Target: "1.33", RenderedFor: "1.33"}, ErrInput},
		"alias of itself":    {Input{Old: good, New: []byte("a: &x [*x]\n"), Target: "1.33", RenderedFor: "1.33"}, ErrInput},
		"merge key":          {Input{Old: good, New: []byte("a: &x {b: 1}\nc:\n  <<: *x\n"), Target: "1.33", RenderedFor: "1.33"}, ErrInput},
		"template source":    {Input{Old: good, New: []byte("a: {{ .Values.x }\n  - ["), Target: "1.33", RenderedFor: "1.33"}, ErrInput},
		"too large":          {Input{Old: good, New: make([]byte, MaxRenderBytes+1), Target: "1.33", RenderedFor: "1.33"}, ErrInput},
		"too many documents": {Input{Old: good, New: []byte(strings.Repeat("a: 1\n---\n", 300)), Target: "1.33", RenderedFor: "1.33"}, ErrInput},
	} {
		t.Run(name, func(t *testing.T) {
			r, err := Compare(c.in)
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			if len(r.Findings)+len(r.NotChecked)+len(r.Added)+len(r.Removed) != 0 {
				t.Fatalf("a refused input must give an empty result: %+v", r)
			}
		})
	}
}

func TestUnreadAndUnpaired(t *testing.T) {
	templated := obj("v1", "ConfigMap", "c", "data:\n  a: ${X}\n")
	r := run(t, compareCase{old: deployment("a") + "---\n" + templated, new: deployment("a")})
	if got := gapKeys(r.NotChecked); !slices.Equal(got, []string{"  DOCUMENT_NOT_READ", "  DOCUMENT_NOT_READ"}) {
		t.Fatalf("unread: %q", got)
	}
	r = run(t, compareCase{old: deployment("a") + "---\n" + deployment("z"), new: deployment("b")})
	if got := gapKeys(r.NotChecked); len(r.Findings) != 0 || !slices.Equal(got, []string{"Deployment  DUPLICATE_OBJECT"}) {
		t.Fatalf("duplicate: %q %+v", got, r.Findings)
	}
	nameless := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  generateName: a-\n"
	r = run(t, compareCase{old: nameless, new: nameless})
	if got := gapKeys(r.NotChecked); !slices.Contains(got, "Deployment  NAME_MISSING") {
		t.Fatalf("nameless: %q", got)
	}
}

// Spellings that may mean the same value to the server are never a finding.
func TestUncertainSpellings(t *testing.T) {
	labels := func(v string) string { return deployment(v) }
	check(t, []compareCase{
		{name: "yaml 1.1 boolean word", old: labels("on"), new: labels("true"), gaps: []string{"Deployment spec.selector DEFAULT_NOT_CITED"}},
		{name: "number and text", old: labels("1"), new: labels(`"1"`), gaps: []string{"Deployment spec.selector DEFAULT_NOT_CITED"}},
		{name: "octal spelling", old: pod("  terminationGracePeriodSeconds: 010\n"), new: pod("  terminationGracePeriodSeconds: 8\n"), gaps: []string{"Pod spec.terminationGracePeriodSeconds DEFAULT_NOT_CITED"}},
		{name: "equal label with no value", old: labels("a\n      empty:"), new: labels("a\n      empty:")},
	})
}

func TestResultHoldsNoValues(t *testing.T) {
	old := obj("v1", "ConfigMap", "c", "immutable: true\ndata:\n  a: canary-old\n")
	next := obj("v1", "ConfigMap", "c", "immutable: true\ndata:\n  a: canary-new\n")
	r := run(t, compareCase{old: old, new: next})
	if len(r.Findings) != 1 || strings.Contains(fmt.Sprintf("%+v", r), "canary") {
		t.Fatalf("%+v", r)
	}
}

func FuzzCompare(f *testing.F) {
	f.Add([]byte(deployment("a")), []byte(deployment("b")))
	f.Add([]byte(statefulSet(claims("1Gi", ""))), []byte(statefulSet("  volumeClaimTemplates: 3\n")))
	f.Add([]byte(service("  clusterIPs: x\n  ipFamilies: [1]\n")), []byte(service("  clusterIPs: [[]]\n  ipFamilies: {}\n")))
	f.Add([]byte(pod("  containers: [1]\n  tolerations: [2]\n")), []byte(pod("  containers: [{}]\n  tolerations: x\n  schedulingGates: [3]\n")))
	f.Add([]byte("kind: List\napiVersion: v1\nitems:\n- 1\n- apiVersion: v1\n  kind: ConfigMap\n  metadata: 1\n"), []byte("---\n~\n---\n[]\n"))
	f.Fuzz(func(t *testing.T, old, next []byte) {
		first, err := Compare(Input{Old: old, OldAgain: old, New: next, Target: "1.30", RenderedFor: "1.30"})
		if err != nil {
			return
		}
		second, err := Compare(Input{Old: old, OldAgain: old, New: next, Target: "1.30", RenderedFor: "1.30"})
		if err != nil || fmt.Sprintf("%+v", first) != fmt.Sprintf("%+v", second) {
			t.Fatalf("not repeatable: %v", err)
		}
		same, err := Compare(Input{Old: old, OldAgain: old, New: old, Target: "1.30", RenderedFor: "1.30"})
		if err == nil && len(same.Findings) != 0 {
			t.Fatalf("equal inputs gave findings: %+v", same.Findings)
		}
	})
}
