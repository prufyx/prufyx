// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

func object3(kind, name, rest string) string {
	api := map[string]string{"ConfigMap": "v1", "Secret": "v1", "ClusterRole": "rbac.authorization.k8s.io/v1"}[kind]
	return "---\napiVersion: " + api + "\nkind: " + kind + "\nmetadata:\n  name: " + name + "\n" + rest
}

func workload3(name, containers, init string) string {
	out := "---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: " + name + "\n  namespace: shop\nspec:\n  selector:\n    matchLabels: {app: " + name +
		"}\n  template:\n    metadata:\n      labels: {app: " + name + "}\n    spec:\n      containers:\n" + containers
	if init != "" {
		out += "      initContainers:\n" + init
	}
	return out
}

func container3(name, image string, extra ...string) string {
	out := "      - name: " + name + "\n        image: " + image + "\n"
	for _, line := range extra {
		out += "        " + line + "\n"
	}
	return out
}

// The first line names a kind of label or annotation only where it differs.
func TestCompareNamesOnlyTheNamesThatDiffer(t *testing.T) {
	switchCompare(t)
	noted := func(chart, version, sum string) string {
		return object3("ConfigMap", "c", "  namespace: shop\n  labels:\n    helm.sh/chart: \""+chart+"\"\n    app.kubernetes.io/version: \""+version+
			"\"\n  annotations:\n    checksum/config: \""+sum+"\"\ndata: {k: v}\n")
	}
	for name, tc := range map[string]struct {
		next, want string
		never      []string
	}{
		"chart":    {noted("2", "1", "x"), "chart labels in 1 object", []string{"checksum", "version labels", "version and"}},
		"version":  {noted("1", "2", "x"), "version labels in 1 object", []string{"checksum", "chart labels"}},
		"checksum": {noted("1", "1", "y"), "checksum annotations in 1 object", []string{"version labels", "chart labels"}},
		"both":     {noted("2", "2", "x"), "version and chart labels in 1 object", []string{"checksum"}},
	} {
		first, stdout, _ := opening(t, compareDeployment+noted("1", "1", "x"), webImage("2.0.0")+tc.next)
		if !strings.Contains(first, tc.want) {
			t.Errorf("%s: %s", name, first)
		}
		for _, never := range tc.never {
			if strings.Contains(first, never) {
				t.Errorf("%s names %q: %s", name, never, first)
			}
		}
		if !strings.Contains(stdout, "\n- "+tc.want+"\n") {
			t.Errorf("%s is not under Changed:\n%s", name, stdout)
		}
	}
}

// A Secret written the same on both sides is no reason for a hedge.
func TestCompareNoHedgeForAnIdenticalSecret(t *testing.T) {
	switchCompare(t)
	secret := func(label, data string) string {
		return object3("Secret", "s", "  namespace: shop\n  labels:\n    team: "+label+"\ndata: {k: "+data+"}\n")
	}
	first, stdout, _ := opening(t, compareDeployment+secret("a", "YQ=="), webImage("2.0.0")+secret("a", "YQ=="))
	if strings.Contains(first, "Secret") || !strings.Contains(first, "this step changes only: ") {
		t.Errorf("%s\n%s", first, stdout)
	}
	// Another difference in it, with the same data.
	first, _, _ = opening(t, compareDeployment+secret("a", "YQ=="), webImage("2.0.0")+secret("b", "YQ=="))
	if strings.Contains(first, "data of") || !strings.Contains(first, "other changes in 1 object (Secret shop/s)") {
		t.Errorf("%s", first)
	}
}

// New and gone objects are called so however many others change, and every
// object the first line counts is under Changed.
func TestCompareChangedListHoldsEveryCountedObject(t *testing.T) {
	switchCompare(t)
	maps := func(value string) string {
		out := ""
		for _, name := range []string{"a1", "a2", "a3", "a4", "a5"} {
			out += object3("ConfigMap", name, "  namespace: shop\ndata: {k: "+value+"}\n")
		}
		return out
	}
	role := func(name string) string { return object3("ClusterRole", name, "rules: []\n") }
	first, stdout, _ := opening(t, compareDeployment+maps("a")+role("old-role"), webImage("2.0.0")+maps("b")+role("zz-admin"))
	for _, want := range []string{"1 new object (ClusterRole zz-admin)", "1 object gone (ClusterRole old-role)", "other changes in 5 objects ("} {
		if !strings.Contains(first, want) {
			t.Errorf("no %q in %s", want, first)
		}
	}
	for _, want := range []string{"\n- new ClusterRole zz-admin\n", "\n- gone ClusterRole old-role\n",
		"\n- other changes in ConfigMap shop/a1, ConfigMap shop/a2, ConfigMap shop/a3, ConfigMap shop/a4, ConfigMap shop/a5\n"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("no %q in\n%s", want, stdout)
		}
	}
}

// An image given in an argument, a variable or a custom resource is named by
// itself.
func TestCompareNamesAnImageGivenElsewhere(t *testing.T) {
	switchCompare(t)
	side := func(tag string) string {
		return workload3("operator", container3("operator", "quay.io/example/operator:v1.0.0",
			`args: ["--config-reloader=quay.io/example/reloader:`+tag+`", "--sidecar", "quay.io/example/sidecar:`+tag+`"]`,
			`env: [{name: PROXY_IMAGE, value: "quay.io/example/proxy:`+tag+`"}]`), "") +
			customResource("Gizmo", "one", "  image: quay.io/example/gizmo:"+tag+"\n")
	}
	others := ""
	for _, name := range []string{"a1", "a2", "a3", "a4"} {
		others += object3("ConfigMap", name, "  namespace: shop\ndata: {k: VALUE}\n")
	}
	first, stdout, _ := opening(t, side("v0.95.2")+strings.ReplaceAll(others, "VALUE", "a"), side("v0.96.0")+strings.ReplaceAll(others, "VALUE", "b"))
	for _, name := range []string{"reloader", "sidecar", "proxy", "gizmo"} {
		change := "quay.io/example/" + name + ":v0.95.2 becomes quay.io/example/" + name + ":v0.96.0"
		if !strings.Contains(first, change) {
			t.Errorf("first line without %s: %s", name, first)
		}
		if !strings.Contains(stdout, "quay.io/example/"+name+":v0.95.2 -> quay.io/example/"+name+":v0.96.0") {
			t.Errorf("Changed without %s:\n%s", name, stdout)
		}
	}
	for _, want := range []string{"argument --config-reloader", "argument --sidecar", "variable PROXY_IMAGE", "other changes in 4 objects"} {
		if !strings.Contains(first, want) {
			t.Errorf("no %q in %s", want, first)
		}
	}
}

// Under a name that speaks of something secret, and for a value that names no
// registry and version, nothing of an argument or a variable is printed.
func TestCompareNoImageFromASecretSetting(t *testing.T) {
	switchCompare(t)
	side := func(tag string) string {
		args := []string{"-p=quay.io/x/" + marker + ":" + tag, "--plain=user/" + marker + ":" + tag, "--other=quay.io/x/" + marker + tag}
		for _, flag := range []string{"password", "passwd", "pw", "db-pass", "requirepass", "auth", "api-token", "signing-key", "tls-cert", "client-ca", "certificate", "credential", "secret"} {
			args = append(args, "--"+flag+"=quay.io/x/"+marker+":"+tag)
		}
		env := []string{}
		for _, name := range []string{"DB_PASSWORD", "DB_PASS", "API_TOKEN", "SIGNING_KEY", "TLS_CERT", "DB_PW"} {
			env = append(env, "{name: "+name+", value: \"quay.io/x/"+marker+":"+tag+"\"}")
		}
		return workload3("web", container3("web", "quay.io/example/web:v1.0.0",
			"args: [\""+strings.Join(args, "\", \"")+"\"]", "env: ["+strings.Join(env, ", ")+"]"), "")
	}
	noMarker(t, "image-shaped settings", stepArgs(t, side("1.0.0"), side("2.0.0"), "--renders-include-crds"))
}

// A word that begins with a dash can be the value of the flag before it: it is
// not printed as the name of a flag.
func TestCompareNeverPrintsADashedValueAsAFlag(t *testing.T) {
	switchCompare(t)
	for name, words := range map[string]string{
		"value, then an image":    `"--token", "-` + marker + `", "quay.io/x/tool:TAG"`,
		"value holding an image":  `"--password", "-` + marker + `=quay.io/x/tool:TAG"`,
		"after a harmless flag":   `"--verbose", "-` + marker + `", "quay.io/x/tool:TAG"`,
		"joined, after a flag":    `"--verbose", "--` + marker + `=quay.io/x/tool:TAG"`,
		"after a flag of command": `"-` + marker + `", "quay.io/x/tool:TAG"`,
		// After "--" a word is no flag, however it begins.
		"after the end of the flags": `"--", "serve", "-` + marker + `=quay.io/x/tool:TAG"`,
	} {
		side := func(tag string) string {
			extra := "args: [" + strings.ReplaceAll(words, "TAG", tag) + "]"
			if name == "after a flag of command" {
				return workload3("web", container3("web", "quay.io/example/web:v1.0.0", `command: ["web", "--auth"]`, extra), "")
			}
			return workload3("web", container3("web", "quay.io/example/web:v1.0.0", extra), "")
		}
		noMarker(t, name, stepArgs(t, side("1.0.0"), side("2.0.0"), "--renders-include-crds"))
	}
}

// Applications are programs: an init helper is none, and images of one project
// that take the same step are one.
func TestCompareCountsPrograms(t *testing.T) {
	switchCompare(t)
	helper := func(tag string) string {
		return workload3("web", container3("web", "registry.example/team/web:"+tag), container3("wait", "busybox:1.36"))
	}
	_, stdout, _ := opening(t, helper("1.0.0"), helper("2.0.0"))
	if !strings.Contains(stdout, "1 of 1 application NOT checked.") || !strings.Contains(stdout, "applications 0 of 1.") {
		t.Errorf("helper:\n%s", stdout)
	}
	project := func(tag string) string {
		return workload3("cli", container3("cli", "quay.io/argoproj/argocli:"+tag), "") +
			workload3("controller", container3("controller", "quay.io/argoproj/workflow-controller:"+tag), "")
	}
	_, stdout, _ = opening(t, project("v4.0.17"), project("v4.1.8"))
	if !strings.Contains(stdout, "applications 0 of 1.") {
		t.Errorf("one project:\n%s", stdout)
	}
	// Other steps, other namespaces and images without one are not joined.
	apart := func(tag, other string) string {
		return workload3("a", container3("a", "quay.io/argoproj/argocli:"+tag), "") +
			workload3("b", container3("b", "quay.io/argoproj/argocd:"+other), "") +
			workload3("c", container3("c", "quay.io/other/tool:"+tag), "")
	}
	_, stdout, _ = opening(t, apart("v1.0.0", "v3.0.0"), apart("v1.1.0", "v3.1.0"))
	if !strings.Contains(stdout, "applications 0 of 3.") {
		t.Errorf("apart:\n%s", stdout)
	}
	// Where only a helper changes, it is what there is to count.
	only := func(tag string) string {
		return workload3("web", container3("web", "registry.example/team/web:1.0.0"), container3("wait", "busybox:"+tag))
	}
	_, stdout, _ = opening(t, only("1.36.0"), only("1.36.1"))
	if !strings.Contains(stdout, "applications 0 of 1.") {
		t.Errorf("only a helper:\n%s", stdout)
	}
}

// Nothing to compare is not a check left undone.
func TestCompareNothingToCompareIsNotUndone(t *testing.T) {
	switchCompare(t)
	_, stdout, _ := opening(t, compareDeployment, webImage("2.0.0"))
	if !strings.Contains(stdout, "Checks done: manifests 2 of 2 (no definitions to compare), ") || !strings.Contains(stdout, "None to compare: custom resource definitions") {
		t.Errorf("%s", stdout)
	}
	for _, line := range strings.Split(stdout, "\n") {
		if strings.HasPrefix(line, "Not done: ") && strings.Contains(line, "definitions") {
			t.Errorf("%s", line)
		}
	}
}

// A definition applied by hand is applied server-side, and no step deletes.
func TestCompareDefinitionStepFitsLargeDefinitions(t *testing.T) {
	switchCompare(t)
	old, next := compareCRD("x", compareOldVersion), compareCRD("x", "")
	old, next = strings.Replace(old, "# Source: demo/x/widgets.yaml\n", "", 1), strings.Replace(next, "# Source: demo/x/widgets.yaml\n", "", 1)
	for name, args := range map[string][]string{
		"plain files": {"--old", renderFile(t, "old.yaml", compareDeployment+old), "--new", renderFile(t, "new.yaml", webImage("2.0.0")+next), "--plain-files", "--to", "kubernetes=1.34.0"},
		"no source":   stepArgs(t, compareDeployment+old, webImage("2.0.0")+next, "--renders-include-crds"),
	} {
		_, stdout, _ := compareRun(t, args...)
		if !strings.Contains(stdout, "server-side apply (--server-side)") || strings.Contains(stdout, "kubectl delete") || strings.Contains(stdout, "kubectl replace") ||
			strings.Contains(stdout, "--force") {
			t.Errorf("%s:\n%s", name, stdout)
		}
	}
}

// Files no line says Helm wrote are told nothing of values or charts.
func TestCompareNoValuesWordsWithoutHelm(t *testing.T) {
	switchCompare(t)
	files := []string{"--old", renderFile(t, "old.yaml", compareDeployment), "--new", renderFile(t, "new.yaml", webImage("2.0.0")), "--to", "kubernetes=1.34.0"}
	for name, args := range map[string][]string{"plain": append(files, "--plain-files"), "no source": append(files, "--rendered-for", "1.34")} {
		_, stdout, _ := compareRun(t, args...)
		if stdout == "" || strings.Contains(stdout, "values you set") || strings.Contains(stdout, "comes with a chart") {
			t.Errorf("%s:\n%s", name, stdout)
		}
	}
}
