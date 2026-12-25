// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"strings"
	"testing"
)

// Names, commands, script variables, mentions and added objects: each change
// that passes stands beside one that looks like it and fails.

// valuesEdit is a change of one YAML file of values.
func valuesEdit(name string, code int, before, after string) ordinary {
	return ordinary{name: name, args: []string{"--to", to134}, code: code,
		files: map[string][2]string{"settings.yaml": {before, after}}}
}

func TestRevisionAndImageSelectorNames(t *testing.T) {
	key := func(k string, code int) ordinary { return valuesEdit(k, code, k+": a-1\n", k+": a-2\n") }
	runOrdinary(t, []ordinary{
		key("istio.io/rev", 11),
		key("rev", 11),
		key("reverse", 0),
		key("preview", 0),
		valuesEdit("below rev", 11, "rev: {name: a}\n", "rev: {name: b}\n"),
		valuesEdit("ami terms", 11, "amiSelectorTerms: [{id: ami-a}]\n", "amiSelectorTerms: [{id: ami-b}]\n"),
		valuesEdit("subnet terms", 0, "subnetSelectorTerms: [{id: a}]\n", "subnetSelectorTerms: [{id: b}]\n"),
	})
}

func TestNamesThatHoldNoVersion(t *testing.T) {
	var out []ordinary
	for _, key := range []string{"refreshInterval", "secretKeyRef", "secretRef", "configMapKeyRef", "secretStoreRef", "remoteRef",
		"issuerRef", "parentRefs", "backendRefs", "preferredDuringSchedulingIgnoredDuringExecution", "prefix", "keyPrefix", "shared", "sharding"} {
		out = append(out, valuesEdit(key, 0, key+": {name: a}\n", key+": {name: b}\n"))
	}
	for _, key := range []string{"ref", "targetRevision", "version", "imagePrefix", "sharedImage", "shardingSha", "gitRemoteRef", "secretRefs"} {
		out = append(out, valuesEdit(key, 11, key+": a\n", key+": b\n"))
	}
	out = append(out,
		valuesEdit("version below remoteRef", 11, "remoteRef: {version: a}\n", "remoteRef: {version: b}\n"),
		valuesEdit("image below backendRefs", 11, "backendRefs: [{image: a}]\n", "backendRefs: [{image: b}]\n"),
		valuesEdit("dotted value below secretRef", 11, "secretRef: {name: a-1.0}\n", "secretRef: {name: a-2.0}\n"),
	)
	runOrdinary(t, out)
}

func TestProvisioningCommandsInScripts(t *testing.T) {
	var out []ordinary
	for _, command := range []string{"eksctl upgrade cluster", "gcloud container clusters upgrade a", "gcloud beta --quiet container clusters upgrade a",
		"az aks upgrade -n a", "az --only-show-errors aks upgrade", "aws eks update-cluster-version", "aws --region r eks update-nodegroup-version",
		"talosctl upgrade", "clusterctl upgrade apply", "linkerd upgrade", "velero install", "curl -sfL a | INSTALL_K3S_VERSION=$V sh -", "export INSTALL_RKE2_VERSION"} {
		out = append(out, fails(command, "hack/up.sh", [2]string{"echo\n", command + "\n"}))
	}
	for _, command := range []string{"az login", "aws s3 ls", "gcloud auth login", "echo container aks eks", "linkerd-proxy --help", "./myvelero.sh"} {
		out = append(out, passes(command, "hack/up.sh", [2]string{"echo\n", command + "\n"}))
	}
	runOrdinary(t, out)
}

func TestScriptVersionVariables(t *testing.T) {
	var out []ordinary
	for _, line := range []string{"K8S_VERSION=", "export APP_VERSION=", "version=", "IMAGE_TAG=", "TAG=", "BASE_IMAGE=", "local image=", "TOOL_VERSION+=",
		": \"${TOOL_VERSION:-", ": \"${TOOL_VERSION-", "set -x APP_VERSION ", "set APP_VERSION=", "$AppVersion = ", "IMAGE_TAG[0]=", "make X_VERSION:="} {
		out = append(out, fails("changed "+line, "hack/x.sh", [2]string{line + "a\n", line + "b\n"}))
	}
	out = append(out,
		fails("removed", "hack/x.sh", [2]string{"A_VERSION=a\necho\n", "echo\n"}),
		fails("added", "hack/x.sh", [2]string{"echo\n", "echo\nA_VERSION=a\n"}),
		fails("new script", "hack/x.sh", [2]string{"", "A_VERSION=a\n"}),
		fails("reordered", "hack/x.sh", [2]string{"A_VERSION=a\nA_VERSION=b\n", "A_VERSION=b\nA_VERSION=a\n"}),
		fails("continued", "hack/x.sh", [2]string{"A_VERSION=\\\na\n", "A_VERSION=\\\nb\n"}),
		fails("shebang source", "hack/x.py", [2]string{"#!/usr/bin/python3\nA_VERSION = 'a'\n", "#!/usr/bin/python3\nA_VERSION = 'b'\n"}),
		passes("another line changed", "hack/x.sh", [2]string{"A_VERSION=a\necho 1\n", "A_VERSION=a\necho 2\n"}),
		passes("use of a variable", "hack/x.sh", [2]string{"echo $A_VERSION\n", "echo \"$A_VERSION\" b\n"}),
		passes("other names", "hack/x.sh", [2]string{"TAGLINE=a HASHTAG=a IMAGES_DIR=a\n", "TAGLINE=b HASHTAG=b IMAGES_DIR=b\n"}),
		passes("comment", "hack/x.sh", [2]string{"# A_VERSION=a\n", "# A_VERSION=b\n"}),
	)
	runOrdinary(t, out)
}

func TestMentionsOfReadmeChangelogAndLicense(t *testing.T) {
	var out []ordinary
	for _, file := range []string{"README.md", "CHANGELOG.md", "LICENSE"} {
		for by, text := range map[string]string{
			"pyproject.toml":          "readme = \"" + file + "\"\n",
			".github/workflows/a.yml": "on: {push: {paths-ignore: [" + file + "]}}\n",
			".pre-commit-config.yaml": "repos: [{hooks: [{id: a, files: " + file + "}]}]\n",
			".releaserc.json":         "{\"assets\": [\"" + file + "\"]}\n",
			"release-please.yaml":     "extra-files: [" + file + "]\n",
		} {
			out = append(out, passes(file+" named by "+by, file, changed(), by, text))
		}
		for by, text := range map[string]string{
			"hack/up.sh":    "cat " + file + "\n",
			"Makefile":      "a:\n\tcat " + file + "\n",
			"values.yaml":   "file: " + file + "\n",
			"m/cm.yaml":     configMap + "  annotations: {a: " + file + "}\n",
			"infra/main.tf": "a = file(\"../" + file + "\")\n",
		} {
			out = append(out, fails(file+" named by "+by, file, changed(), by, text))
		}
	}
	out = append(out, fails("another document named by pyproject", "docs/notes.md", changed(), "pyproject.toml", "readme = \"docs/notes.md\"\n"))
	runOrdinary(t, out)
}

func TestReadmeChangelogAndLicenseReadByDeployingCI(t *testing.T) {
	var out []ordinary
	for _, file := range []string{"README.md", "CHANGELOG.md", "LICENSE"} {
		for _, by := range []string{".github/workflows/a.yml", "Taskfile.yml", "Jenkinsfile", ".gitlab-ci.yml"} {
			for _, command := range []string{"helm upgrade a ./c --version $V", "kubectl set image deploy/a a=a:$V"} {
				text := "run: |\n  V=$(head -n1 " + file + ")\n  " + command + "\n"
				out = append(out, fails(file+" read by "+by+" that runs "+command, file, changed(), by, text))
			}
		}
		out = append(out, passes(file+" read by a workflow with a commented command", file, changed(),
			".github/workflows/a.yml", "# helm upgrade a ./c\nrun: cat "+file+"\n"))
	}
	runOrdinary(t, out)
}

func TestAddedServedObjects(t *testing.T) {
	object := func(api, kind, rest string) string {
		return "apiVersion: " + api + "\nkind: " + kind + "\nmetadata: {name: a}\n" + rest
	}
	const rbac = "rbac.authorization.k8s.io/v1"
	service := object("v1", "Service", "spec: {selector: {app: a}, ports: [{port: 80, targetPort: http}]}\n")
	ingress := object("networking.k8s.io/v1", "Ingress", "spec: {rules: [{host: a.example.com, http: {paths: [{path: /, pathType: Prefix, backend: {service: {name: a, port: {number: 80}}}}]}}]}\n")
	role := object(rbac, "Role", "rules: [{apiGroups: [\"\"], resources: [pods], verbs: [get]}]\n")
	binding := object(rbac, "RoleBinding", "roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: a}\nsubjects: [{kind: ServiceAccount, name: a, namespace: b}]\n")
	budget := object("policy/v1", "PodDisruptionBudget", "spec: {minAvailable: 1, selector: {matchLabels: {app: a}}}\n")
	scaler := object("autoscaling/v2", "HorizontalPodAutoscaler", "spec: {maxReplicas: 2, scaleTargetRef: {apiVersion: apps/v1, kind: Deployment, name: a}}\n")

	add := func(name, text string, code int, to string) ordinary {
		one := ordinary{name: name, code: code, files: map[string][2]string{"m/a.yaml": {"", text}}}
		if to != "" {
			one.args = []string{"--to", to}
		}
		return one
	}
	var out []ordinary
	for name, text := range map[string]string{"service": service, "ingress": ingress, "role": role, "role binding": binding, "budget": budget, "autoscaler": scaler} {
		out = append(out, add(name, text, 0, to134), add(name+" without a target", text, 11, ""),
			add(name+" with a version label", strings.Replace(text, "{name: a}\n", "{name: a, labels: {app.kubernetes.io/version: a}}\n", 1), 11, to134),
			add(name+" with a dotted annotation", strings.Replace(text, "{name: a}\n", "{name: a, annotations: {a: \"1.2\"}}\n", 1), 11, to134),
			add(name+" with an owner", strings.Replace(text, "{name: a}\n", "{name: a, ownerReferences: [{name: a}]}\n", 1), 11, to134))
	}
	out = append(out,
		add("autoscaler before it is served", scaler, 11, "kubernetes=1.22.0"),
		add("ingress before it is served", ingress, 11, "kubernetes=1.18.0"),
		add("autoscaler v1", strings.Replace(scaler, "autoscaling/v2", "autoscaling/v1", 1), 11, to134),
		add("budget v1beta1", strings.Replace(budget, "policy/v1", "policy/v1beta1", 1), 11, to134),
		add("cluster role", strings.Replace(role, "kind: Role", "kind: ClusterRole", 1), 11, to134),
		add("cluster role binding", strings.Replace(binding, "kind: RoleBinding", "kind: ClusterRoleBinding", 1), 11, to134),
		add("network policy", object("networking.k8s.io/v1", "NetworkPolicy", "spec: {podSelector: {}}\n"), 11, to134),
		add("service of another group", strings.Replace(service, "apiVersion: v1", "apiVersion: example.com/v1", 1), 11, to134),
		add("bound role that names a version", strings.Replace(binding, "name: a}\nsubjects", "name: a-1.2}\nsubjects", 1), 11, to134),
		add("subject that names a version", strings.Replace(binding, "name: a, namespace", "name: a-1.2, namespace", 1), 11, to134),
		add("scaled target that names a version", strings.Replace(scaler, "Deployment, name: a}", "Deployment, name: a-1.2}", 1), 11, to134),
		add("scaled target with another field", strings.Replace(scaler, "Deployment, name: a}", "Deployment, name: a, tag: a}", 1), 11, to134),
		add("role reference in another kind", service+"roleRef: {kind: Role, name: a}\n", 11, to134),
		add("service that selects a version", strings.Replace(service, "{app: a}", "{version: a}", 1), 11, to134),
	)
	runOrdinary(t, out)
}
