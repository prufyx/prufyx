// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"strings"
	"testing"
)

// Each way a change passed that must not, beside the changes that still pass.

// runOrdinary runs each case as a check job does, under --fail-on blocked.
func runOrdinary(t *testing.T, cases []ordinary) {
	t.Helper()
	for _, one := range cases {
		t.Run(one.name, func(t *testing.T) {
			c := twoFolders(t, "flux", nil)
			for name, sides := range one.files {
				c.sides(t, name, sides[0], sides[1])
			}
			args := append([]string{"compare", "--before", c.before, "--after", c.after, "--fail-on", "blocked"}, one.args...)
			report, note, code := runArgs(args...)
			if code != one.code || !strings.Contains(report, one.want) || strings.Contains(report, noStepLine) != (one.code == 0) {
				t.Errorf("exit %d, want %d and %q\n%s\n%s", code, one.code, one.want, report, note)
			}
		})
	}
}

func changed() [2]string { return [2]string{"one\n", "two\n"} }

// fails is a change of one unread file, beside others that stay.
func fails(name, file string, sides [2]string, more ...string) ordinary {
	files := map[string][2]string{file: sides}
	for i := 0; i+1 < len(more); i += 2 {
		files[more[i]] = same(more[i+1])
	}
	return ordinary{name: name, args: []string{"--to", to134}, code: 11, files: files}
}

func passes(name, file string, sides [2]string, more ...string) ordinary {
	one := fails(name, file, sides, more...)
	one.code = 0
	return one
}

// A changed unread file fails unless it is known to be harmless.
func TestUnreadFileFailsUnlessHarmless(t *testing.T) {
	var out []ordinary
	for _, file := range []string{"m/a.yaml.j2", "m/a.template", "m/a.yml.in", "m/a.erb", "m/a.star", "m/a.yaml.bak", ".env", ".env.production",
		"VERSION", ".tool-versions", "a.lock", "env/a.cue", "env/a.libsonnet", "a.properties", "a.toml", "data/a.json", "a.ini", "a.csv", "bin/tool"} {
		out = append(out, fails("unknown "+file, file, changed()))
	}
	out = append(out,
		fails("file a script sources", "hack/lib.sh", changed(), "hack/up.sh", "source ./lib.sh\n"),
		fails("file a script names", "hack/a.py", changed(), "hack/up.sh", "python3 hack/a.py\n"),
		fails("file a workflow names", "hack/gen.py", changed(), ".github/workflows/a.yml", "jobs: {a: {steps: [{run: python hack/gen.py}]}}\n"),
		fails("requirements a script installs", "requirements.txt", changed(), "hack/up.sh", "pip install -r requirements.txt\n"),
		fails("text a source file reads", "versions.txt", changed(), "src/a.py", "open(\"versions.txt\")\n"),
		fails("readme a script reads", "README.md", changed(), "hack/up.sh", "cat README.md\n"),
		fails("readme a jsonnet file imports", "docs/notes.md", changed(), "env/a.jsonnet", "importstr \"../docs/notes.md\"\n"),
		fails("source in a cdk8s project", "p/src/a.py", changed(), "p/cdk8s.yaml", "language: python\n"),
		fails("source that imports cdk8s", "p/a.py", [2]string{"from cdk8s import App\n", "from cdk8s import App, Chart\n"}),
		fails("go that imports pulumi", "p/a.go", [2]string{"import (\n\t\"github.com/pulumi/pulumi/sdk\"\n)\n", "import (\n\t\"github.com/pulumi/pulumi/sdk/v3\"\n)\n"}),
		fails("source that runs helm", "p/a.py", [2]string{"run(\"helm upgrade a b\")\n", "run(\"helm upgrade a c\")\n"}),
		fails("dockerfile that applies", "Dockerfile", [2]string{"RUN echo\n", "RUN kubectl apply -f a.yaml\n"}),
		fails("package script that deploys", "package.json", [2]string{"{}\n", "{\"scripts\": {\"d\": \"helm upgrade a b\"}}\n"}),
		fails("removed deploy command", "hack/up.sh", [2]string{"helmfile sync\n", "echo\n"}),
		fails("continued command", "hack/up.sh", [2]string{"echo\n", "kubectl \\\n  replace -f a\n"}),
		fails("command after a comment that ends in a backslash", "hack/up.sh", [2]string{"echo\n", "# a \\\nhelm sync\n"}),
		fails("command in a case branch", "hack/up.sh", [2]string{"echo\n", "*) helm upgrade a b ;;\n"}),
		fails("make variable", "Makefile", [2]string{"a:\n", "a:\n\t$(HELM) upgrade a b\n"}),
		fails("shebang python", "hack/d.py", [2]string{"#!/usr/bin/env python3\n", "#!/usr/bin/env python3\nsubprocess.run([\"helm\", \"upgrade\"])\n"}),
	)
	for _, command := range []string{"helm repo add a b", "helmfile apply", "kubectl create -f a", "kubectl -n a set image d/a a=b", "kubectl patch d a",
		"kustomize build .", "istioctl upgrade", "cilium upgrade", "kubeadm upgrade apply", "flux reconcile", "argocd app sync a", "terraform apply", "pulumi up", "cdk8s synth"} {
		out = append(out, fails("command "+command, "hack/up.sh", [2]string{"echo\n", command + "\n"}))
	}
	for _, file := range []string{"src/a.go", "web/a.tsx", "a/b.java", "a.rs", "Dockerfile", "build/api.Dockerfile", ".dockerignore", "docs/logo.png",
		"renovate.json", ".editorconfig", ".golangci.toml", "go.mod", "Cargo.toml", "hack/x.sh"} {
		out = append(out, passes("harmless "+file, file, changed()))
	}
	out = append(out,
		passes("source with a comment that names helm", "src/a.go", [2]string{"// run helm upgrade after this\npackage a\n", "// run helm install after this\npackage a\n"}),
		passes("go.sum that names pulumi and helm", "go.sum", [2]string{"github.com/pulumi/pulumi v1.0.0 h1:a\n", "github.com/pulumi/pulumi v1.1.0 h1:b\nhelm.sh/helm/v3 v3.0.0 h1:c\n"}),
		passes("script with a comment that names helm", "hack/x.sh", [2]string{"# helm upgrade\necho 1\n", "# helm upgrade\necho 2\n"}),
		passes("dockerfile a workflow builds", "Dockerfile", changed(), ".github/workflows/a.yml", "jobs: {a: {steps: [{run: docker build -f Dockerfile .}]}}\n"),
		passes("readme that a readme links", "docs/notes.md", changed(), "README.md", "see [notes](docs/notes.md)\n"),
		passes("readme named in an address", "README.md", changed(), "m/cm.yaml", configMap+"  annotations: {a: \"https://example.com/README.md\"}\n"),
		passes("helm-docs template of a chart", "c/README.md.gotmpl", changed(), chartFile, ownChart),
		passes("snapshot of a chart", "c/tests/__snapshot__/a_test.yaml.snap", changed(), chartFile, ownChart),
		fails("snapshot in templates", "c/templates/tests/__snapshot__/a.snap", changed(), chartFile, ownChart),
		fails("helm-docs template a template reads", "c/README.md.gotmpl", changed(), chartFile, ownChart, "c/templates/cm.yaml", "{{ .Files.Get \"README.md.gotmpl\" }}\n"),
		fails("script in a chart", "c/hack.sh", changed(), chartFile, ownChart),
	)
	runOrdinary(t, out)
}

// An apiVersion alone passes only between versions whose meaning is the same.
func TestAPIVersionPairs(t *testing.T) {
	object := func(api, kind, spec string) string {
		return "apiVersion: " + api + "\nkind: " + kind + "\nmetadata: {name: a}\n" + spec
	}
	move := func(name, kind, from, to, spec string, code int) ordinary {
		return ordinary{name: name, args: []string{"--to", to134}, code: code,
			files: map[string][2]string{"m/a.yaml": {object(from, kind, spec), object(to, kind, spec)}}}
	}
	hpa := "spec: {maxReplicas: 2, scaleTargetRef: {apiVersion: apps/v1, kind: Deployment, name: a}}\n"
	rules := "rules: []\n"
	runOrdinary(t, []ordinary{
		move("autoscaler v2beta2", "HorizontalPodAutoscaler", "autoscaling/v2beta2", "autoscaling/v2", hpa, 0),
		move("role", "Role", "rbac.authorization.k8s.io/v1beta1", "rbac.authorization.k8s.io/v1", rules, 0),
		move("autoscaler v1", "HorizontalPodAutoscaler", "autoscaling/v1", "autoscaling/v2", hpa, 11),
		move("disruption budget", "PodDisruptionBudget", "policy/v1beta1", "policy/v1", "spec: {minAvailable: 1, selector: {}}\n", 11),
		move("deployment", "Deployment", "apps/v1beta2", "apps/v1", "spec: {replicas: 1}\n", 11),
		move("backwards", "Role", "rbac.authorization.k8s.io/v1", "rbac.authorization.k8s.io/v1beta1", rules, 11),
	})
}

// A field whose name can hold a version fails, but for a few names that cannot.
func TestVersionKeys(t *testing.T) {
	var out []ordinary
	add := func(key string, code int) {
		out = append(out, ordinary{name: key, args: []string{"--to", to134}, code: code,
			files: map[string][2]string{"settings.yaml": {key + ": 1\n", key + ": 2\n"}}})
	}
	for _, key := range []string{"stage", "staging", "percentage", "percent", "imagePullPolicy", "imagePullSecrets", "revisionHistoryLimit", "replicaCount"} {
		add(key, 0)
	}
	for _, key := range []string{"gitsha", "sha", "gitRef", "hash", "commitHash", "semverRange", "digests", "imageversion", "stageImageTag", "tagged", "chartname", "releasename"} {
		add(key, 11)
	}
	runOrdinary(t, out)
}

// The chart's own version passes only when no template takes it up.
func TestOwnChartVersionAndTemplates(t *testing.T) {
	next := strings.Replace(ownChart, "version: 1.0.0\nappVersion", "version: 1.1.0\nappVersion", 1)
	one := func(name, template string, code int) ordinary {
		return ordinary{name: name, args: []string{"--to", to134}, code: code, files: map[string][2]string{chartFile: {ownChart, next},
			"c/values.yaml": {"replicaCount: 1\n", "replicaCount: 2\n"}, "c/templates/_helpers.tpl": same(template)}}
	}
	helper := "{{- define \"c.chart\" -}}\n{{- printf \"%s-%s\" .Chart.Name .Chart.Version | replace \"+\" \"_\" | trunc 63 | trimSuffix \"-\" }}\n{{- end }}\n"
	labels := "{{- define \"c.labels\" -}}\nhelm.sh/chart: {{ include \"c.chart\" . }}\n{{- if .Chart.AppVersion }}\napp.kubernetes.io/version: {{ .Chart.AppVersion | quote }}\n{{- end }}\napp.kubernetes.io/name: {{ .Chart.Name }}\n{{- end }}\n"
	runOrdinary(t, []ordinary{
		one("standard labels", helper+labels, 0),
		one("plain label", "helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}\n", 0),
		one("annotation", "checksum: {{ .Chart.Version }}\n", 11),
		one("variable", "{{- $v := .Chart.Version }}\n", 11),
		one("whole object", "{{ toYaml .Chart }}\n", 11),
		one("index", "{{ index . \"Chart\" }}\n", 11),
		one("root", "name: {{ $.Chart.Version }}\n", 11),
		one("helper used elsewhere", helper+"name: a-{{ include \"c.chart\" . }}\n", 11),
		one("helper not seen", "{{ include \"common.image\" . }}\n", 11),
	})
}

// Only an object that does nothing by itself may be added.
func TestAddedObjects(t *testing.T) {
	add := func(name, text string, code int) ordinary {
		return ordinary{name: name, args: []string{"--to", to134}, code: code, files: map[string][2]string{"m/a.yaml": {"", text}}}
	}
	object := func(api, kind string) string {
		return "apiVersion: " + api + "\nkind: " + kind + "\nmetadata: {name: a}\n"
	}
	runOrdinary(t, []ordinary{
		add("config map", object("v1", "ConfigMap"), 0),
		add("service account", object("v1", "ServiceAccount"), 0),
		add("secret", object("v1", "Secret"), 0),
		add("namespace", object("v1", "Namespace"), 0),
		add("service", object("v1", "Service"), 0),
		add("persistent volume claim", object("v1", "PersistentVolumeClaim"), 11),
		add("role binding", object("rbac.authorization.k8s.io/v1", "ClusterRoleBinding"), 11),
		add("network policy", object("networking.k8s.io/v1", "NetworkPolicy"), 11),
		add("deployment", object("apps/v1", "Deployment"), 11),
		add("another group", object("example.com/v1", "ConfigMap"), 11),
	})
}

// A change with no upgrade step is held against the target too.
func TestNoStepOnARemovedAPI(t *testing.T) {
	budget := func(api, count string) string {
		return "apiVersion: " + api + "\nkind: PodDisruptionBudget\nmetadata: {name: a}\nspec: {minAvailable: " + count + "}\n"
	}
	c := twoFolders(t, "flux", nil)
	c.sides(t, "m/a.yaml", budget("policy/v1beta1", "1"), budget("policy/v1beta1", "2"))
	for _, failOn := range []string{"blocked", "unknown", "none"} {
		report, note, code := c.compareFolders(t, failOn)
		if (code != 10 && code != 11) || !strings.Contains(report, "not served by the target, m/a.yaml") || strings.Contains(report, noStepLine) {
			t.Errorf("%s: exit %d\n%s\n%s", failOn, code, report, note)
		}
	}
	served := twoFolders(t, "flux", nil)
	served.sides(t, "m/a.yaml", budget("policy/v1", "1"), budget("policy/v1", "2"))
	if report, note, code := served.compareFolders(t, "blocked"); code != 0 || !strings.Contains(report, noStepLine) {
		t.Errorf("exit %d\n%s\n%s", code, report, note)
	}
}
