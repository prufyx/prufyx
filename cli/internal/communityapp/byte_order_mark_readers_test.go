// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/projectcheck"
)

// readerCase is one input reader behind check project or check cncf: a command
// line in which @name stands for the path of the file of that name, the files,
// and the exit status of the command on them.
type readerCase struct {
	name  string
	line  string
	files map[string]string
	want  int
}

func lifecycleConfig(version, last string) string {
	return `{"architecture":"arm64","config":{"Labels":{"io.buildpacks.builder.metadata":"{\"lifecycle\":{\"version\":\"` + version + `\"}}","io.buildpacks.lifecycle.apis":"{\"buildpack\":{\"deprecated\":[],\"supported\":[\"0.9\"]},\"platform\":{\"deprecated\":[\"0.3\",\"0.4\",\"0.5\",\"0.6\"],\"supported\":[\"0.3\",\"0.4\",\"0.5\",\"0.6\",\"0.7\",\"0.8\",\"0.9\",\"0.10\",\"0.11\"` + last + `]}}","io.buildpacks.lifecycle.version":"` + version + `"}}}`
}

// argoCDDefaultExclusions is the exclusion list the Argo CD route recognises as
// the 3.0 default.
const argoCDDefaultExclusions = `[{"apiGroups":["","discovery.k8s.io"],"kinds":["Endpoints","EndpointSlice"]},{"apiGroups":["coordination.k8s.io"],"kinds":["Lease"]},{"apiGroups":["authentication.k8s.io","authorization.k8s.io"],"kinds":["SelfSubjectReview","TokenReview","LocalSubjectAccessReview","SelfSubjectAccessReview","SelfSubjectRulesReview","SubjectAccessReview"]},{"apiGroups":["certificates.k8s.io"],"kinds":["CertificateSigningRequest"]},{"apiGroups":["cert-manager.io"],"kinds":["CertificateRequest"]},{"apiGroups":["cilium.io"],"kinds":["CiliumIdentity","CiliumEndpoint","CiliumEndpointSlice"]},{"apiGroups":["kyverno.io","reports.kyverno.io","wgpolicyk8s.io"],"kinds":["PolicyReport","ClusterPolicyReport","EphemeralReport","ClusterEphemeralReport","AdmissionReport","ClusterAdmissionReport","BackgroundScanReport","ClusterBackgroundScanReport","UpdateRequest"]}]`

// byteOrderMarkCases holds, for each reader, an input that is BLOCKED where the
// embedded rules can block it, and otherwise the input of that reader's own
// test.
func byteOrderMarkCases() []readerCase {
	one := func(name, line, text string) readerCase {
		return readerCase{name, line, map[string]string{"in": text}, ExitBlocked}
	}
	undecided := func(name, line, text string) readerCase {
		return readerCase{name, line, map[string]string{"in": text}, ExitUnknown}
	}
	const project = "check project --effective-config-complete --precedence-resolved --effective-config @in "
	return []readerCase{
		one("grafana", project+"--project grafana --from 10.4.0 --to 11.0.0 --now 2026-12-19T09:11:51Z", "[alerting]\nenabled=true\n"),
		one("kibana", project+"--project kibana --from 8.18.0 --to 9.0.0 --now 2026-12-19T09:11:51Z", "xpack.reporting.roles.allow: [a]\n"),
		one("kibana status page", project+"--project kibana --from 9.0.8 --to 9.5.3 --full-status-without-monitor-required --now 2026-12-19T09:11:51Z", "server.host: localhost\n"),
		one("loki", project+"--project loki --from 2.9.8 --to 3.0.0 --now 2026-12-07T11:45:46Z", "compactor:\n  shared_store: private-store\n"),
		one("loki schema", "check project --project loki --loki-schema-config @in --from 2.9.8 --to 3.0.0 --effective-config-complete --precedence-resolved --now 2026-12-07T11:45:46Z", "limits_config:\n  allow_structured_metadata: true\nschema_config:\n  configs:\n    - from: 2024-01-01\n      store: boltdb-shipper\n      schema: v12\n"),
		one("mariadb", project+"--project mariadb --from 10.11.8 --to 11.4.2 --upstream-distribution --require-innodb-defragmentation true --now 2026-11-18T10:58:00Z", "[server]\nmax_connections=17\n"),
		one("airflow", project+"--project airflow --from 3.0.6 --to 3.1.0 --now 2026-12-19T09:11:51Z", "[api]\nenable_xcom_deserialize_support = True\n"),
		undecided("opensearch", project+"--project opensearch --from 2.19.0 --to 3.0.0 --now 2026-12-19T09:11:51Z", "gateway.expected_nodes: 3\n"),
		one("fluent-bit", "check project --project fluent-bit --effective-config @in --from 4.2.8 --to 5.1.2 --effective-config-complete --require-http2 --now 2026-12-19T09:11:51Z", "[OUTPUT]\n  Name opentelemetry\n  http2 off\n"),
		one("argo-workflows", "check project --project argo-workflows --workload @in --from 4.0.11 --to 4.1.3 --workload-complete --now 2026-12-19T09:11:51Z", `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"argo-server","namespace":"argo"},"spec":{"template":{"spec":{"containers":[{"name":"argo-server","image":"quay.io/argoproj/argocli:v4.1.3","args":["server","--basehref","/argo"],"env":[]}]}}}}`),
		one("ceph", "check project --project ceph --selected-osd-metadata @in --selected-osd-id 7 --from 17.2.7 --to 18.2.0 --selected-osd-metadata-complete --now 2026-12-19T09:11:51Z", `{"id":7,"osd_objectstore":"filestore"}`),
		one("mariadb-operator", "check project --project mariadb-operator --mariadb-resource @in --from 25.8.4 --to 25.10.4 --resource-complete --now 2026-12-19T09:11:51Z", `{"apiVersion":"k8s.mariadb.com/v1alpha1","kind":"MariaDB","metadata":{"name":"a"},"spec":{"maxScale":{}}}`),

		one("declared input", "check cncf --project opa --input @in --now 2026-09-12T09:34:00Z", `{"schema":"prufyx.io/operator-declared-constraint-input/v1alpha1","authority":"OPERATOR_DECLARED_MINIMIZED","current":{"components":[{"component":"pkg:github/open-policy-agent/opa","version":"1.15.2","facts":[]}]},"proposed":{"components":[{"component":"pkg:github/open-policy-agent/opa","version":"1.20.2","facts":[{"id":"component.opa.modules_use_rego_v1_import","state":"declared","boolValue":false},{"id":"component.opa.producer_v0_compatible","state":"declared","boolValue":false},{"id":"component.opa.v0_consumers_remain","state":"declared","boolValue":true}]}]}}`),
		one("argo-cd config map", "check cncf --project argo-cd --config-map @in --from 2.14.0 --to 3.0.0 --requires-inherited-application-permissions true --now 2026-12-19T09:11:51Z", `{"apiVersion":"v1","data":{"server.rbac.disableApplicationFineGrainedRBACInheritance":"true"},"kind":"ConfigMap","metadata":{"name":"argocd-cm","namespace":"a"}}`),
		one("argo-cd resource exclusions", "check cncf --project argo-cd --resource-exclusions-config-map @in --from 2.14.0 --to 3.0.0 --resource-exclusions-config-complete --resource-exclusions-precedence-resolved --requires-v2-visibility-of-v3-default-excluded-resources true --now 2026-09-12T01:23:59Z", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: argocd-cm\ndata:\n  resource.exclusions: '"+argoCDDefaultExclusions+"'\n"),
		one("argo-cd repository", "check cncf --project argo-cd --repository-secret @in --from 3.4.8 --to 3.5.2 --repository-distribution official_upstream --repository-settings-resolved true --repository-uses-plain-http true --now 2026-12-19T09:11:51Z", `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"a","labels":{"argocd.argoproj.io/secret-type":"repository"}},"stringData":{"type":"helm","enableOCI":"true","url":"charts.example.invalid/team","insecureOCIForceHttp":"false","insecure":"false"}}`),
		{"buildpacks", "check cncf --project buildpacks --current-lifecycle-config @current --proposed-lifecycle-config @proposed --from 0.16.5 --to 0.17.7 --current-platform-api 0.11 --proposed-platform-api 0.13 --now 2026-11-18T10:49:59Z", map[string]string{"current": lifecycleConfig("0.16.5", ""), "proposed": lifecycleConfig("0.17.7", `,\"0.12\"`)}, ExitBlocked},
		one("cilium config map", "check cncf --project cilium --cilium-config-map @in --from 1.16.19 --to 1.17.18 --cilium-distribution official_upstream --cilium-config-complete --cilium-config-precedence-resolved --now 2026-11-18T10:49:59Z", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cilium-config\ndata:\n  cluster-name: Mesh\n"),
		undecided("cilium policy", "check cncf --project cilium --cilium-policy @in --from 1.18.6 --to 1.19.0 --complete-cnp-ccnp-set true --now 2026-09-19T00:00:00Z", `{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"a"},"spec":{"ingress":[{"fromRequires":[{}]}]}}`),
		one("cloud-custodian", "check cncf --project cloud-custodian --native-resource @in --from 0.9.50 --to 0.9.51 --now 2026-12-19T09:11:51Z", `{"policies":[{"name":"a","resource":"iam-access-key","filters":[{"type":"json-diff","selector":"previous"}]}]}`),
		{"cloudnativepg", "check cncf --project cloudnativepg --current-resource @current --resource @proposed --from 1.29.0 --to 1.30.0 --now 2026-11-24T06:04:00Z", map[string]string{"current": `{"apiVersion":"postgresql.cnpg.io/v1","kind":"Database","metadata":{"name":"app","namespace":"db"},"spec":{"cluster":{"name":"old"}}}`, "proposed": `{"apiVersion":"postgresql.cnpg.io/v1","kind":"Database","metadata":{"name":"app","namespace":"db"},"spec":{"cluster":{"name":"new"}}}`}, ExitBlocked},
		one("cni", "check cncf --project container-network-interface-cni --cni-configuration @in --from 0.4.0 --to 1.0.0 --operation configuration-spec-migration --now 2026-11-24T06:04:40Z", `{"cniVersion":"1.0.0","name":"a","type":"bridge","bridge":"b"}`),
		one("containerd", "check cncf --project containerd --containerd-config @in --runtime-handler selected --from 1.7.28 --to 2.0.0 --containerd-config-complete --containerd-config-precedence-resolved --containerd-official-upstream --containerd-official-bundled-runtimes-only --now 2026-11-24T06:06:00Z", "version = 2\n\n[plugins.\"io.containerd.grpc.v1.cri\".containerd.runtimes.\"selected\"]\nruntime_type = \"io.containerd.runc.v1\"\n"),
		one("coredns", "check cncf --project coredns --coredns-corefile @in --coredns-corefile-complete --coredns-distribution official --from 1.13.2 --to 1.14.7 --now 2026-12-27T07:16:00Z", ".:53 {\n health\n federation\n}\n"),
		one("cortex", "check cncf --project cortex --native-resource @in --from 1.16.1 --to 1.21.1 --now 2026-12-27T07:16:00Z", `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"a","namespace":"b"},"spec":{"template":{"spec":{"containers":[{"name":"cortex","image":"quay.io/cortexproject/cortex:v1.21.1","args":["--querier.at-modifier-enabled=true"]}]}}}}`),
		undecided("cri-o", "check cncf --project cri-o --image-status-request @in --from 1.34.0 --to 1.35.0 --artifact-operation named-reference-resolution --now 2026-09-11T03:00:00Z", `{"image":{"image":"private-repository/widget:v1"}}`),
		one("crossplane", "check cncf --project crossplane --composition @in --crossplane-distribution official_upstream --crossplane-schema-validation-required --from 1.20.0 --to 2.0.0 --now 2026-12-27T07:16:00Z", `{"apiVersion":"apiextensions.crossplane.io/v1","kind":"Composition","metadata":{"name":"a"},"spec":{"mode":"Resources","compositeTypeRef":{"apiVersion":"private.example/v1","kind":"PrivateClaim"}}}`),
		one("cubefs", "check cncf --project cubefs --metanode-config @in --from 3.2.1 --to 3.3.2 --phase metanode-upgrade --now 2026-11-18T10:49:59Z", `{"role":"metanode","raftSyncSnapFormatVersion":1}`),
		{"custom resources", "check cncf --project strimzi --custom-resources @in --from 0.51.0 --to 1.0.0 --custom-resources-complete --now 2026-12-19T16:15:00Z", map[string]string{"in": "apiVersion: kafka.strimzi.io/v1beta2\nkind: Kafka\nmetadata:\n  name: a\n  namespace: b\n"}, ExitBlocked},
		one("distribution", "check cncf --project distribution --image-manifest @in --from 2.8.3 --to 3.0.0 --now 2026-11-18T10:49:59Z", `{"schemaVersion":1,"name":"private/example","tag":"latest","architecture":"amd64","fsLayers":[{"blobSum":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"history":[{"v1Compatibility":"{}"}]}`),
		one("emissary", "check cncf --project emissary-ingress --diagd-argv @in --from 3.10.0 --to 4.0.1 --now 2026-11-18T10:49:59Z", `["diagd","--metrics-endpoint","https://example.invalid/metrics"]`),
		one("envoy", "check cncf --project envoy --envoy-bootstrap @in --envoy-bootstrap-selected --from 1.38.4 --to 1.39.1 --now 2026-12-19T09:11:51Z", `{"dynamic_resources":{"ads_config":{"api_type":"GRPC","transport_api_version":"V2"}}}`),
		one("etcd", "check cncf --project etcd --native-resource @in --from 3.2.32 --to 3.7.1 --now 2026-11-24T06:14:40Z", `{"apiVersion":"prufyx.io/etcd-effective-argv/v1alpha1","kind":"EtcdEffectiveArguments","effectiveArgvDeclared":true,"argv":["--name=a"]}`),
		one("falco", "check cncf --project falco --falco-argv @in --falco-distribution official_upstream --from 0.40.0 --to 0.41.0 --now 2026-12-27T07:16:00Z", `["falco","-A"]`),
		one("fluentd", "check cncf --project fluentd --native-resource @in --from 1.18.0 --to 1.19.3 --now 2026-12-27T07:16:00Z", `{"distribution":"official_upstream","rubyVersion":"3.1.0"}`),
		one("flux", "check cncf --project flux --native-resource @in --from 2.4.0 --to 2.9.5 --now 2026-11-24T06:20:00Z", `{"apiVersion":"source.toolkit.fluxcd.io/v1beta2","kind":"GitRepository","metadata":{"name":"app"}}`),
		one("harbor", "check cncf --project harbor --native-resource @in --from 2.7.0 --to 2.8.0 --now 2026-12-19T09:11:51Z", `{"apiVersion":"prufyx.io/harbor-installer-argv/v1alpha1","kind":"HarborInstallerArguments","effectiveArgvDeclared":true,"argv":["--with-chartmuseum"]}`),
		one("in-toto", "check cncf --project in-toto --in-toto-run-argv @in --from 2.2.0 --to 3.0.0 --now 2026-12-19T09:11:51Z", `["in-toto-run","--step-name","a","--key","/private/key","--","command"]`),
		undecided("jaeger", "check cncf --project jaeger --jaeger-argv @in --from 1.76.0 --to 2.20.0 --non-memory-storage-required true --official-jaeger-distribution true --now 2026-09-18T10:00:00Z", string(jaegerNativeDeclaration(""))),
		one("karmada", "check cncf --project karmada --karmada-resource @in --from 1.18.3 --to 1.19.0 --karmada-distribution official_upstream --target-policy-crd-admission required --now 2026-12-27T07:16:00Z", `{"apiVersion":"policy.karmada.io/v1alpha1","kind":"PropagationPolicy","metadata":{"name":"a"},"spec":{"failover":{"application":{"purgeMode":"Immediately"}}}}`),
		one("keda", "check cncf --project keda --keda-scaled-object @in --keda-scaled-object-complete --from 2.16.0 --to 2.17.0 --keda-legacy-tls-transport-required true --now 2026-11-18T09:59:00Z", `{"apiVersion":"keda.sh/v1alpha1","kind":"ScaledObject","metadata":{"name":"a"},"spec":{"scaleTargetRef":{"name":"b"},"triggers":[{"type":"external","metadata":{"scalerAddress":"a.svc:9090","tlsCertFile":"/etc/certs/tls.crt"}}]}}`),
		one("knative", "check cncf --project knative --service @in --from 1.22.0 --to 1.23.0 --now 2026-11-18T10:50:12Z", `{"apiVersion":"serving.knative.dev/v1","kind":"Service","metadata":{"name":"a","namespace":"b"},"spec":{"template":{"metadata":{"annotations":{"autoscaling.knative.dev/min-scale":"1"}},"spec":{"containers":[{"image":"private.registry.invalid/a:b","name":"user-container","ports":[{"containerPort":8080,"name":"h2c"}],"startupProbe":{"httpGet":{"path":"/health","port":"http1"}}}]}}}}`),
		one("kubeedge", "check cncf --project kubeedge --keadm-init-argv @in --from 1.18.0 --to 1.19.0 --kubeedge-distribution official_upstream --keadm-argv-complete true --now 2026-11-24T06:17:20Z", `["keadm","init","--profile=version=v1.19.0"]`),
		one("kubeflow", "check cncf --project kubeflow --python-source @in --from 1.8.22 --to 2.0.0 --now 2026-11-24T06:18:00Z", "from kfp.components import create_component_from_func\n@create_component_from_func\ndef a():\n    pass\n"),
		// No published rule reads what these two files say, so it is UNKNOWN.
		{"kubernetes component config", "check cncf --project kubernetes --component-config @selection --from 1.23.17 --to 1.24.0 --distribution official_upstream --now 2027-01-11T00:00:00Z", map[string]string{
			"selection": "apiVersion: prufyx.io/kubernetes-component-config/v1alpha1\nkind: ComponentConfigSelection\ncomplete: [kubelet]\nsources:\n- {scope: kubelet, format: kubelet-env, path: @env}\n",
			"env":       "# generated\nKUBELET_KUBEADM_ARGS=\"--network-plugin=cni\"\n",
		}, ExitUnknown},
		one("kubernetes manifests", "check cncf --project kubernetes --native-resource @in --from 1.31.0 --to 1.32.0 --distribution official_upstream --target-api-apply-required --resource-scope-complete --now 2027-01-11T00:00:00Z", `{"apiVersion":"flowcontrol.apiserver.k8s.io/v1beta3","kind":"FlowSchema","metadata":{"name":"a"}}`),
		one("kubevirt", "check cncf --project kubevirt --native-resource @in --from 1.8.4 --to 1.9.0 --now 2026-11-18T10:50:12Z", `{"apiVersion":"kubevirt.io/v1","kind":"VirtualMachineInstance","metadata":{"name":"vm","namespace":"compute"},"spec":{"domain":{"devices":{"interfaces":[{"name":"default"}]}}}}`),
		one("kuma", "check cncf --project kuma --kumactl-argv @in --kuma-distribution official_upstream --from 2.8.0 --to 2.9.0 --now 2026-12-27T07:16:00Z", `["kumactl","install","transparent-proxy","--exclude-outbound-udp-ports-for-uids","53:1000"]`),
		undecided("kyverno", "check cncf --project kyverno --kyverno-resource @in --container selected --kyverno-distribution official_upstream --from 1.12.5 --to 1.13.0 --now 2026-09-18T10:00:00Z", `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"a"},"spec":{"template":{"spec":{"containers":[{"name":"selected","image":"a","command":["reports-controller"],"args":["--reportsChunkSize=16"]}]}}}}`),
		one("linkerd", "check cncf --project linkerd --linkerd-resource @in --from 2.13.7 --to 2.14.0 --linkerd-distribution official_upstream --schema-validation required --now 2026-11-18T10:50:12Z", `{"apiVersion":"policy.linkerd.io/v1alpha1","kind":"MeshTLSAuthentication","metadata":{"name":"a","namespace":"b"},"spec":{"identities":[]}}`),
		one("metallb", "check cncf --project metallb --native-resource @in --from 0.12.1 --to 0.13.2 --now 2026-11-24T06:19:20Z", `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"config","namespace":"metallb-system"},"data":{"config":"address-pools: []"}}`),
		one("nats", "check cncf --project nats --nats-config @in --from 2.12.15 --to 2.14.6 --now 2026-12-19T09:11:51Z", `{"cluster":{"name":"edge cluster"}}`),
		one("opencost", "check cncf --project opencost --native-resource @in --from 1.119.0 --to 1.120.0 --now 2026-12-27T07:16:00Z", `{"schema":"prufyx.io/opencost-cloud-cost-source-selection/v1alpha1","current":{"cloudCostEnabled":true,"sourceSelectionComplete":true,"selectedSource":"provider_derived"},"proposed":{"cloudCostEnabled":true,"sourceSelectionComplete":true,"selectedSource":"provider_derived","cloudIntegrationConfigSource":"absent"}}`),
		one("openfga", "check cncf --project openfga --effective-config @in --effective-config-complete --from 1.17.1 --to 1.18.0 --now 2026-12-27T07:16:00Z", `{"authn":{"method":"oidc","oidc":{"audience":"aud"}}}`),
		one("opentelemetry", "check cncf --project opentelemetry --otel-collector-config @in --otel-distribution official --otel-config-complete --otel-config-precedence-resolved --from 0.110.0 --to 0.111.0 --now 2026-12-27T07:16:00Z", "exporters:\n  logging: {}\n"),
		one("prometheus alertmanager", "check cncf --project prometheus --alertmanager-config @in --alertmanager-config-complete --alertmanager-config-precedence-resolved --from 2.55.1 --to 3.14.0 --now 2026-12-27T07:16:00Z", "api_version: v1\nscheme: http\n"),
		one("prometheus remote write", "check cncf --project prometheus --prometheus-config @in --prometheus-config-complete --prometheus-config-precedence-resolved --prometheus-rule remote-write-http2-default --prometheus-remote-write-name selected --prometheus-remote-write-http2-required true --from 2.55.1 --to 3.14.0 --now 2026-12-27T07:16:00Z", "remote_write:\n  - name: selected\n    enable_http2: false\n"),
		one("prometheus scrape", "check cncf --project prometheus --scrape-config @in --scrape-job j --scrape-config-complete --scrape-config-precedence-resolved --from 2.55.1 --to 3.14.0 --now 2026-12-27T07:16:00Z", "job_name: j\nscrape_classic_histograms: true\n"),
		one("spire", "check cncf --project spire --spire-entry-argv @in --spire-distribution official_upstream --from 1.10.4 --to 1.11.0 --now 2026-12-19T09:11:51Z", `["spire-server","entry","create","-ttl=3600"]`),
		one("strimzi", "check cncf --project strimzi --kafka-resource @in --strimzi-distribution official_upstream --target-kafka-crd-admission-required --from 0.51.0 --to 1.0.0 --now 2026-12-19T16:15:00Z", `{"apiVersion":"kafka.strimzi.io/v1beta2","kind":"Kafka","metadata":{"name":"a","namespace":"b"},"spec":{"kafka":{"replicas":3}}}`),
		one("tekton", "check cncf --project tekton --tekton-config-observability @in --from 1.9.0 --to 1.10.0 --tekton-distribution official_upstream --tekton-system-namespace a --tekton-config-observability-complete true --retain-prometheus-metrics-required true --now 2026-11-18T10:50:12Z", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: config-observability\n  namespace: a\ndata:\n  runtime-profiling: disabled\n"),
		one("thanos", "check cncf --project thanos --native-resource @in --from 0.41.0 --to 0.42.3 --now 2026-12-28T12:25:00Z", `{"apiVersion":"apps/v1","kind":"StatefulSet","metadata":{"name":"a","namespace":"b"},"spec":{"template":{"spec":{"containers":[{"name":"thanos","image":"quay.io/thanos/thanos:v0.42.3","args":["receive","--shipper.ignore-unequal-block-size"]}]}}}}`),
		one("tuf", "check cncf --project the-update-framework-tuf --python-source @in --from 6.0.0 --to 7.0.0 --now 2026-11-18T09:59:00Z", "from tuf.ngclient import Updater\nUpdater('/a', 'https://private.invalid/')\n"),
		one("velero", "check cncf --project velero --upgrade-plan @in --velero-server-deployment a --velero-plan-order-declared --from 1.16.2 --to 1.18.0 --now 2026-12-19T10:09:16Z", `{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"backups.velero.io"},"spec":{"group":"velero.io","scope":"Namespaced"}},{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"a","namespace":"b"},"spec":{"replicas":1}}]}`),
	}
}

// valueFlags are the check cncf selector flags that do not name an input file.
var valueFlags = strings.Fields(`via requires-inherited-application-permissions resource-exclusions-config-complete resource-exclusions-precedence-resolved requires-v2-visibility-of-v3-default-excluded-resources repository-distribution repository-settings-resolved repository-uses-plain-http linkerd-distribution schema-validation karmada-distribution target-policy-crd-admission complete-cnp-ccnp-set kubeedge-distribution keadm-argv-complete tekton-distribution tekton-system-namespace tekton-config-observability-complete retain-prometheus-metrics-required current-platform-api proposed-platform-api phase artifact-operation resource-scope-complete distribution target-api-apply-required cilium-config-complete cilium-config-precedence-resolved cilium-distribution strimzi-distribution target-kafka-crd-admission-required falco-distribution kuma-distribution crossplane-distribution crossplane-schema-validation-required velero-server-deployment velero-plan-order-declared spire-distribution keda-scaled-object-complete keda-legacy-tls-transport-required otel-distribution otel-config-complete otel-config-precedence-resolved scrape-job scrape-config-complete scrape-config-precedence-resolved alertmanager-config-complete alertmanager-config-precedence-resolved operation containerd-config-complete containerd-config-precedence-resolved containerd-official-upstream containerd-official-bundled-runtimes-only runtime-handler effective-config-complete non-memory-storage-required official-jaeger-distribution custom-resources-complete`)

// A byte order mark in front of an input must never turn an answer into PASS.
func TestNoReaderPassesBehindAByteOrderMark(t *testing.T) {
	t.Parallel()
	for _, tc := range byteOrderMarkCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			args := strings.Fields(tc.line)
			write := func(marked string) {
				for name, body := range tc.files {
					for other := range tc.files {
						body = strings.ReplaceAll(body, "@"+other, filepath.Join(dir, other))
					}
					if name == marked {
						body = "\ufeff" + body
					}
					if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			for i, arg := range args {
				if name, ok := strings.CutPrefix(arg, "@"); ok {
					args[i] = filepath.Join(dir, name)
				}
			}
			run := func() (int, string) {
				var stdout, stderr bytes.Buffer
				code := Run(t.Context(), floorNowArgs(append(slices.Clone(args), "--format", "json")), &stdout, &stderr, "test")
				return code, stdout.String() + stderr.String()
			}
			write("")
			if code, out := run(); code != tc.want {
				t.Fatalf("plain: exit=%d want=%d %s", code, tc.want, out)
			}
			for name := range tc.files {
				write(name)
				// A plain PASS has no verdict to lose.
				if code, out := run(); code == ExitOK && tc.want != ExitOK {
					t.Fatalf("mark on %s: PASS %s", name, out)
				}
			}
		})
	}
}

// A new reader must bring its case: every input file flag of check cncf and
// every project of check project.
func TestEveryReaderHasAByteOrderMarkCase(t *testing.T) {
	t.Parallel()
	covered := map[string]bool{}
	for _, tc := range byteOrderMarkCases() {
		args := strings.Fields(tc.line)
		for i, arg := range args {
			if flag, ok := strings.CutPrefix(arg, "--"); ok {
				covered[flag] = true
				if flag == "project" && args[1] == "project" {
					covered["project "+args[i+1]] = true
				}
			}
		}
	}
	for _, flag := range cncfModeInputFlags {
		if !strings.HasSuffix(flag, "-digest") && !slices.Contains(valueFlags, flag) && !covered[flag] {
			t.Errorf("no byte order mark case for check cncf --%s", flag)
		}
	}
	projects, err := projectcheck.Projects()
	if err != nil {
		t.Fatal(err)
	}
	for _, project := range projects {
		if !covered["project "+project] {
			t.Errorf("no byte order mark case for check project --project %s", project)
		}
	}
}
