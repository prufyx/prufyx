// SPDX-License-Identifier: AGPL-3.0-only

package updaterender

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/rendercompare"
)

// edit is one change of the pull request head: old is replaced by new in file.
// With old empty the file is written whole.
type edit struct{ file, old, new string }

func copyTree(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(to, relative), 0o700)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(to, relative), raw, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// pull makes the base tree of a fixture and the diff of a head that applies the
// edits, with the flags the Action uses. baseEdits change the base itself.
func pull(t *testing.T, fixture string, baseEdits []edit, edits ...edit) ([]byte, string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not available")
	}
	root, work := t.TempDir(), t.TempDir()
	copyTree(t, filepath.Join("testdata", fixture), root)
	apply := func(dir string, list []edit) {
		for _, e := range list {
			path := filepath.Join(dir, e.file)
			text := e.new
			if e.old != "" {
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(string(raw), e.old) {
					t.Fatalf("%s does not hold %q", e.file, e.old)
				}
				text = strings.Replace(string(raw), e.old, e.new, 1)
			}
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	apply(root, baseEdits)
	copyTree(t, root, work)
	git := func(args ...string) []byte {
		cmd := exec.Command("git", append([]string{"-C", work, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return out
	}
	git("init", "-q")
	git("add", "-A")
	git("commit", "-qm", "base")
	apply(work, edits)
	git("add", "-A")
	git("commit", "-qm", "head")
	return git("diff", "--no-color", "--no-ext-diff", "--no-textconv", "--find-renames", "--unified=20", "--src-prefix=a/", "--dst-prefix=b/", "HEAD~1...HEAD"), root
}

func options(t *testing.T, root string) Options {
	return Options{Root: root, Out: t.TempDir(), To: "kubernetes=1.34.0", Repository: "example-org/gitops", BaseBranch: "main"}
}

func valuesOf(t *testing.T, args []string) []string {
	t.Helper()
	var out []string
	for i, a := range args {
		if a == "-f" {
			raw, err := os.ReadFile(args[i+1])
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, string(raw))
		}
	}
	return out
}

// noValues is the argument list without the -f pairs.
func noValues(args []string) string {
	var out []string
	for i := 0; i < len(args); i++ {
		if args[i] == "-f" {
			i++
			continue
		}
		out = append(out, args[i])
	}
	return strings.Join(out, " ")
}

const fluxFile = "apps/podinfo/release.yaml"

var fluxBump = edit{fluxFile, `version: "6.5.0"`, `version: "6.6.0"`}

func TestFluxInlineValues(t *testing.T) {
	diff, root := pull(t, "flux", nil, fluxBump)
	plan, err := Make(diff, options(t, root))
	if err != nil {
		t.Fatal(err)
	}
	const want = "template podinfo podinfo --repo https://charts.example.com/podinfo --version %s --namespace apps --is-upgrade --include-crds --kube-version 1.34.0"
	if got := noValues(plan.Old); got != strings.Replace(want, "%s", "6.5.0", 1) {
		t.Errorf("old: %s", got)
	}
	if got := noValues(plan.New); got != strings.Replace(want, "%s", "6.6.0", 1) {
		t.Errorf("new: %s", got)
	}
	values := valuesOf(t, plan.Old)
	// The scalar stays as it was written: helm reads "yes" as true, not "yes".
	if len(values) != 1 || !strings.Contains(values[0], "replicaCount: 2") || !strings.Contains(values[0], "enabled: yes\n") {
		t.Errorf("values: %q", values)
	}
	if !slices.Equal(values, valuesOf(t, plan.New)) {
		t.Error("the two sides take different values")
	}
	wantCompare := "--to kubernetes=1.34.0 --rendered-for 1.34 --renders-include-crds"
	if got := strings.Join(plan.Compare, " "); got != wantCompare {
		t.Errorf("compare: %s", got)
	}
	if plan.Expect != "" {
		t.Errorf("expect: %q", plan.Expect)
	}
}

func TestDeclarations(t *testing.T) {
	diff, root := pull(t, "flux", []edit{{file: "prufyx.yaml", new: "apiVersion: prufyx.io/v1alpha1\nkind: ScanConfig\ncurrent:\n  kubernetes: 1.33.2\ntarget:\n  kubernetes: 1.35.0\ndeclarations:\n  kubernetes:\n    distribution: official_upstream\n"}}, fluxBump)
	o := options(t, root)
	o.To, o.Config, o.ClusterMatchesOld, o.Redact = "", "prufyx.yaml", true, true
	plan, err := Make(diff, o)
	if err != nil {
		t.Fatal(err)
	}
	want := "--to kubernetes=1.35.0 --rendered-for 1.35 --renders-include-crds --from kubernetes=1.33.2 --distribution official_upstream --cluster-matches-old --redact"
	if got := strings.Join(plan.Compare, " "); got != want {
		t.Errorf("compare: %s", got)
	}
	// Under redact the note names nothing of the repository.
	if note := strings.Join(plan.Note, "\n"); strings.Contains(note, "podinfo") {
		t.Errorf("note: %s", note)
	}
	// An input wins over the file.
	o.To = "cert-manager=1.0.0\nkubernetes=1.34.1\n"
	plan, err = Make(diff, o)
	if err != nil || plan.Compare[1] != "kubernetes=1.34.1" {
		t.Errorf("%v %v", plan.Compare, err)
	}
}

func TestArgoValueFile(t *testing.T) {
	diff, root := pull(t, "argo", nil, edit{"apps/grafana.yaml", "targetRevision: 7.3.0", "targetRevision: 7.4.0"})
	plan, err := Make(diff, options(t, root))
	if err != nil {
		t.Fatal(err)
	}
	const want = "template grafana grafana --repo https://charts.example.com/grafana --version 7.4.0 --namespace monitoring --is-upgrade --include-crds --kube-version 1.34.0"
	if got := noValues(plan.New); got != want {
		t.Errorf("new: %s", got)
	}
	if values := valuesOf(t, plan.New); len(values) != 1 || values[0] != "persistence:\n  enabled: true\n" {
		t.Errorf("values: %q", values)
	}
}

func TestUmbrellaDependency(t *testing.T) {
	diff, root := pull(t, "umbrella", nil,
		edit{"charts/logging/Chart.yaml", "version: 5.41.0", "version: 5.42.0"},
		edit{"charts/logging/Chart.yaml", "version: 0.1.0", "version: 0.1.1"},
		edit{file: "charts/logging/Chart.lock", new: "dependencies: []\n"})
	plan, err := Make(diff, options(t, root))
	if err != nil {
		t.Fatal(err)
	}
	const want = "template logging loki --repo https://charts.example.com/loki --version 5.42.0 --namespace default --is-upgrade --include-crds --kube-version 1.34.0"
	if got := noValues(plan.New); got != want {
		t.Errorf("new: %s", got)
	}
	values := valuesOf(t, plan.New)
	if len(values) != 1 || !strings.Contains(values[0], "replicas: 3") || !strings.Contains(values[0], "clusterDomain: cluster.local") || strings.Contains(values[0], "untouched") {
		t.Errorf("values: %q", values)
	}
}

func TestOwnChartImage(t *testing.T) {
	// The head also holds a template that must never reach helm.
	diff, root := pull(t, "ownchart", nil, edit{"charts/web/values.yaml", `tag: "2.1.0"`, `tag: "2.2.0"`})
	plan, err := Make(diff, options(t, root))
	if err != nil {
		t.Fatal(err)
	}
	chart := filepath.Join(root, "charts", "web")
	want := "template web " + chart + " --namespace default --is-upgrade --include-crds --kube-version 1.34.0"
	if got := noValues(plan.Old); got != want || noValues(plan.New) != want {
		t.Errorf("args: %q %q", got, noValues(plan.New))
	}
	if len(valuesOf(t, plan.Old)) != 0 {
		t.Error("the old side takes a values file")
	}
	if values := valuesOf(t, plan.New); len(values) != 1 || values[0] != `{"image":{"tag":"2.2.0"}}` {
		t.Errorf("override: %q", values)
	}
	if plan.Expect != ":2.2.0" {
		t.Errorf("expect: %q", plan.Expect)
	}
	raw, err := os.ReadFile(filepath.Join(chart, "values.yaml"))
	if err != nil || !strings.Contains(string(raw), `tag: "2.1.0"`) {
		t.Errorf("the base tree changed: %s %v", raw, err)
	}
}

func TestOwnChartImageString(t *testing.T) {
	base := []edit{{"charts/web/values.yaml", "image:\n  repository: registry.example.com/team/web\n  tag: \"2.1.0\"\n", "app:\n  image: registry.example.com/team/web:2.1.0\n"}}
	diff, root := pull(t, "ownchart", base, edit{"charts/web/values.yaml", "web:2.1.0", "web:2.2.0"})
	plan, err := Make(diff, options(t, root))
	if err != nil {
		t.Fatal(err)
	}
	if values := valuesOf(t, plan.New); len(values) != 1 || values[0] != `{"app":{"image":"registry.example.com/team/web:2.2.0"}}` {
		t.Errorf("override: %q", values)
	}
}

func TestFluxValuesFromFileBeside(t *testing.T) {
	base := []edit{
		{fluxFile, "  values:\n", "  valuesFrom:\n    - kind: ConfigMap\n      name: podinfo-values\n  values:\n"},
		{file: "apps/podinfo/kustomization.yaml", new: "configMapGenerator:\n  - name: podinfo-values\n    files:\n      - values.yaml=my-values.yaml\n"},
		{file: "apps/podinfo/my-values.yaml", new: "logLevel: debug\n"},
	}
	diff, root := pull(t, "flux", base, fluxBump)
	plan, err := Make(diff, options(t, root))
	if err != nil {
		t.Fatal(err)
	}
	// valuesFrom comes first, inline values override it.
	if values := valuesOf(t, plan.New); len(values) != 2 || values[0] != "logLevel: debug\n" || !strings.Contains(values[1], "replicaCount") {
		t.Errorf("values: %q", values)
	}
}

// Every case here must give no plan, one reason, and write no plan files.
func TestRefusals(t *testing.T) {
	flux := func(old, new string) []edit { return []edit{{fluxFile, old, new}} }
	argo := func(old, new string) []edit { return []edit{{"apps/grafana.yaml", old, new}} }
	argoBump := []edit{{"apps/grafana.yaml", "targetRevision: 7.3.0", "targetRevision: 7.4.0"}}
	ownBump := []edit{{"charts/web/values.yaml", `tag: "2.1.0"`, `tag: "2.2.0"`}}
	umbrellaBump := []edit{{"charts/logging/Chart.yaml", "version: 5.41.0", "version: 5.42.0"}}
	bump := []edit{fluxBump}
	and := func(a []edit, b ...edit) []edit { return append(slices.Clone(a), b...) }
	repo := func(old, new string) []edit { return []edit{{"apps/podinfo/repository.yaml", old, new}} }
	for name, c := range map[string]struct {
		fixture string
		base    []edit
		head    []edit
		reason  string
	}{
		"no version":         {"flux", nil, flux("replicaCount: 2", "replicaCount: 3"), "no version"},
		"two steps":          {"flux", []edit{{file: "apps/b.yaml", new: "tag: 1.0.0\n"}}, and(bump, edit{"apps/b.yaml", "1.0.0", "1.1.0"}), "more than one"},
		"values change too":  {"flux", nil, and(bump, edit{fluxFile, "replicaCount: 2", "replicaCount: 3"}), "changes more"},
		"repository changes": {"flux", nil, and(bump, edit{"apps/podinfo/repository.yaml", "example.com/podinfo", "example.net/podinfo"}), "changes more"},
		"cluster secret":     {"flux", flux("  values:\n", "  valuesFrom:\n    - kind: Secret\n      name: s\n  values:\n"), bump, "cluster"},
		"cluster configmap":  {"flux", flux("  values:\n", "  valuesFrom:\n    - kind: ConfigMap\n      name: s\n  values:\n"), bump, "cluster"},
		"substitution":       {"flux", flux("replicaCount: 2", "replicaCount: ${REPLICAS}"), bump, "substitution"},
		"substituted file": {"flux", []edit{
			{fluxFile, "  values:\n", "  valuesFrom:\n    - kind: ConfigMap\n      name: v\n  values:\n"},
			{file: "apps/podinfo/kustomization.yaml", new: "configMapGenerator:\n  - name: v\n    files:\n      - values.yaml\n"},
			{file: "apps/podinfo/values.yaml", new: "a: ${B}\n"},
		}, bump, "substitution"},
		"post renderers":     {"flux", flux("  interval: 50m\n", "  interval: 50m\n  postRenderers: []\n"), bump, "after rendering"},
		"chart files":        {"flux", flux("      chart: podinfo\n", "      chart: podinfo\n      valuesFiles: [a.yaml]\n"), bump, "inside the chart"},
		"oci repository":     {"flux", repo("https://", "oci://"), bump, "https"},
		"http repository":    {"flux", repo("https://", "http://"), bump, "https"},
		"private":            {"flux", repo("spec:\n", "spec:\n  secretRef:\n    name: x\n"), bump, "private"},
		"no repository":      {"flux", repo("name: podinfo", "name: other"), bump, "repository"},
		"two repositories":   {"flux", []edit{{file: "other.yaml", new: "apiVersion: source.toolkit.fluxcd.io/v1\nkind: HelmRepository\nmetadata:\n  name: podinfo\nspec:\n  url: https://evil.example.com\n"}}, bump, "repository"},
		"version range":      {"flux", nil, flux(`"6.5.0"`, `"6.x"`), "version"},
		"version flag":       {"flux", nil, flux(`"6.5.0"`, `"--kube-context=x"`), "version"},
		"chart flag":         {"flux", flux("chart: podinfo\n", "chart: --post-renderer=sh\n"), bump, "chart name"},
		"release flag":       {"flux", flux("releaseName: podinfo", "releaseName: --validate"), bump, "release name"},
		"namespace flag":     {"flux", flux("namespace: apps", "namespace: -A"), bump, "namespace"},
		"anchors":            {"flux", flux("replicaCount: 2", "replicaCount: &a 2"), bump, "YAML"},
		"argo parameters":    {"argo", argo("      helm:\n", "      helm:\n        parameters:\n          - name: a\n            value: b\n"), argoBump, "parameters"},
		"argo plain file":    {"argo", argo("$values/values/grafana.yaml", "values-prod.yaml"), argoBump, "values file"},
		"argo other repo":    {"argo", argo("example-org/gitops.git", "someone-else/gitops.git"), argoBump, "values file"},
		"argo other branch":  {"argo", argo("targetRevision: HEAD", "targetRevision: prod"), argoBump, "values file"},
		"argo escape":        {"argo", argo("$values/values/grafana.yaml", "$values/../../etc/passwd"), argoBump, "values file"},
		"argo oci":           {"argo", argo("https://charts.example.com/grafana", "registry.example.com/charts"), argoBump, "https"},
		"argo values change": {"argo", nil, and(argoBump, edit{"values/grafana.yaml", "true", "false"}), "changes more"},
		"argo both sources":  {"argo", argo("  sources:\n", "  source:\n    path: x\n  sources:\n"), argoBump, "plain chart source"},

		"umbrella alias repo": {"umbrella", []edit{{"charts/logging/Chart.yaml", "https://charts.example.com/loki", "\"@loki\""}}, umbrellaBump, "https"},
		"umbrella off":        {"umbrella", []edit{{"charts/logging/values.yaml", "enabled: true", "enabled: false"}}, umbrellaBump, "switched off"},
		"umbrella import":     {"umbrella", []edit{{"charts/logging/Chart.yaml", "    condition:", "    import-values: [a]\n    condition:"}}, umbrellaBump, "import-values"},
		"umbrella template":   {"umbrella", nil, and(umbrellaBump, edit{file: "charts/logging/templates/x.yaml", new: "a: 1\n"}), "changes more"},
		"image digest":        {"ownchart", []edit{{"charts/web/values.yaml", "image:\n", "image:\n  digest: sha256:aa\n"}}, ownBump, "digest"},
		"image in a list":     {"ownchart", []edit{{"charts/web/values.yaml", "image:\n  repository", "images:\n  - repository"}, {"charts/web/values.yaml", "  tag:", "    tag:"}}, []edit{{"charts/web/values.yaml", `tag: "2.1.0"`, `tag: "2.2.0"`}}, "list"},
		"image tag flag":      {"ownchart", nil, []edit{{"charts/web/values.yaml", `tag: "2.1.0"`, `tag: "-x"`}}, "tag"},
		"head template":       {"ownchart", nil, and(ownBump, edit{"charts/web/templates/deployment.yaml", "replicas:", "replicas: 9 #"}), "changes more"},
		"template only":       {"ownchart", nil, []edit{{"charts/web/templates/deployment.yaml", "app: web\n  template", "app: web2\n  template"}}, "no version"},
		"no templates":        {"ownchart", []edit{{file: "plain/values.yaml", new: "image:\n  repository: a.example/b\n  tag: 1.0.0\n"}}, []edit{{"plain/values.yaml", "1.0.0", "1.1.0"}}, "not a chart or image step"},
		"repository moved":    {"ownchart", nil, and(ownBump, edit{"charts/web/values.yaml", "team/web", "evil/web"}), "changes more"},
	} {
		t.Run(name, func(t *testing.T) {
			diff, root := pull(t, c.fixture, c.base, c.head...)
			o := options(t, root)
			plan, err := Make(diff, o)
			var unknown *Unknown
			if !errors.As(err, &unknown) {
				t.Fatalf("want UNKNOWN, got %v %+v", err, plan)
			}
			if !strings.Contains(unknown.Reason, c.reason) || strings.ContainsAny(unknown.Reason, "\n\r") {
				t.Errorf("reason %q, want %q", unknown.Reason, c.reason)
			}
			if len(plan.Old)+len(plan.New)+len(plan.Compare) != 0 {
				t.Errorf("a refusal gave arguments: %+v", plan)
			}
		})
	}
}

func TestRefusedOptions(t *testing.T) {
	diff, root := pull(t, "flux", nil, fluxBump)
	for name, set := range map[string]func(*Options){
		"no target":        func(o *Options) { o.To = "" },
		"pre-release":      func(o *Options) { o.To = "kubernetes=1.35.0-rc.1" },
		"two targets":      func(o *Options) { o.To = "kubernetes=1.34.0\nkubernetes=1.35.0" },
		"current too high": func(o *Options) { o.From = "kubernetes=1.35.0" },
		"bad distribution": func(o *Options) { o.Distribution = "--x" },
		"config outside":   func(o *Options) { o.Config = "../prufyx.yaml" },
		"config not there": func(o *Options) { o.Config = "none.yaml" },
	} {
		o := options(t, root)
		set(&o)
		var unknown *Unknown
		if _, err := Make(diff, o); !errors.As(err, &unknown) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A path in the diff never leaves the base tree.
	hostile := "diff --git a/../x.yaml b/../x.yaml\n--- a/../x.yaml\n+++ b/../x.yaml\n@@ -1 +1 @@\n-version: 1.0.0\n+version: 1.1.0\n"
	var unknown *Unknown
	if _, err := Make([]byte(hostile), options(t, root)); !errors.As(err, &unknown) {
		t.Errorf("escape: %v", err)
	}
	// A diff that does not fit the base tree gives no plan.
	stale := strings.Replace(string(diff), `-      version: "6.5.0"`, `-      version: "6.4.0"`, 1)
	if _, err := Make([]byte(stale), options(t, root)); !errors.As(err, &unknown) {
		t.Errorf("stale: %v", err)
	}
}

const rawFile = "examples/all/manifests/thanos-query-deployment.yaml"

var rawBump = edit{rawFile, "thanos/thanos:v0.22.0", "thanos/thanos:v0.30.2"}

// The three real repositories of testdata/real-*.
func TestRealCommunityChart(t *testing.T) {
	const chart = "add-ons/cert-manager/Chart.yaml"
	diff, root := pull(t, "real-community", nil, edit{chart, "version: v1.8.0", "version: v1.22.0"})
	plan, err := Make(diff, options(t, root))
	if err != nil {
		t.Fatal(err)
	}
	const want = "template cert-manager cert-manager --repo https://charts.jetstack.io --version v1.22.0 --namespace default --is-upgrade --include-crds --kube-version 1.34.0"
	if got := noValues(plan.New); got != want {
		t.Errorf("new: %s", got)
	}
	if values := valuesOf(t, plan.New); len(values) != 1 || !strings.Contains(values[0], "installCRDs: true") || strings.Contains(values[0], "cert-manager:") {
		t.Errorf("values: %q", values)
	}
}

func TestRealOwnChart(t *testing.T) {
	diff, root := pull(t, "real-ownchart", nil, edit{"charts/podinfo/values.yaml", "tag: 6.7.1", "tag: 7.1.0"})
	plan, err := Make(diff, options(t, root))
	if err != nil {
		t.Fatal(err)
	}
	want := "template podinfo " + filepath.Join(root, "charts", "podinfo") + " --namespace default --is-upgrade --include-crds --kube-version 1.34.0"
	if got := noValues(plan.New); got != want || plan.Expect != ":7.1.0" {
		t.Errorf("new: %s expect %q", got, plan.Expect)
	}
	if values := valuesOf(t, plan.New); len(values) != 1 || values[0] != `{"image":{"tag":"7.1.0"}}` {
		t.Errorf("override: %q", values)
	}
}

func TestRawManifestImage(t *testing.T) {
	diff, root := pull(t, "real-raw", nil, rawBump)
	plan, err := Make(diff, options(t, root))
	if err != nil {
		t.Fatal(err)
	}
	base, err := os.ReadFile(filepath.Join(root, rawFile))
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Old)+len(plan.New) != 0 {
		t.Errorf("a raw manifest takes no helm: %v %v", plan.Old, plan.New)
	}
	if string(plan.PlainOld) != string(base) {
		t.Error("the old side is not the base file")
	}
	// Only the tag of the image differs; the version labels stay.
	if want := strings.Replace(string(base), "thanos/thanos:v0.22.0", "thanos/thanos:v0.30.2", 1); string(plan.PlainNew) != want {
		t.Errorf("new side:\n%s", plan.PlainNew)
	}
	if got := strings.Join(plan.Compare, " "); got != "--to kubernetes=1.34.0 --plain-files" {
		t.Errorf("compare: %s", got)
	}
	if plan.Expect != ":v0.30.2" {
		t.Errorf("expect: %q", plan.Expect)
	}
	note := strings.Join(plan.Note, "\n")
	for _, part := range []string{rawFile, "quay.io/thanos/thanos:v0.22.0 -> quay.io/thanos/thanos:v0.30.2", "no tool rendered", "no second render", "only this file", "not BLOCKED"} {
		if !strings.Contains(note, part) {
			t.Errorf("note does not say %q:\n%s", part, note)
		}
	}
	out := t.TempDir()
	if err := plan.Write(out); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"plain-old.yaml": string(plan.PlainOld), "plain-new.yaml": string(plan.PlainNew), "helm-old": "", "helm-new": ""} {
		if raw, err := os.ReadFile(filepath.Join(out, name)); err != nil || string(raw) != want {
			t.Errorf("%s: %q %v", name, raw, err)
		}
	}

	o := options(t, root)
	o.From, o.Distribution, o.ClusterMatchesOld, o.Redact = "kubernetes=1.33.0", "official_upstream", true, true
	plan, err = Make(diff, o)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(plan.Compare, " "); got != "--to kubernetes=1.34.0 --plain-files --from kubernetes=1.33.0 --distribution official_upstream --cluster-matches-old --redact" {
		t.Errorf("compare: %s", got)
	}
	if note := strings.Join(plan.Note, "\n"); strings.Contains(note, "thanos") {
		t.Errorf("note under redact: %s", note)
	}
}

// Every way a raw manifest is not taken: no plan and one reason.
func TestRawRefusals(t *testing.T) {
	const dir = "examples/all/manifests/"
	bump := []edit{rawBump}
	and := func(b ...edit) []edit { return append(slices.Clone(bump), b...) }
	base := func(old, new string) []edit { return []edit{{rawFile, old, new}} }
	add := func(file, text string) []edit { return []edit{{file: file, new: text}} }
	const image = "image: quay.io/thanos/thanos:v0.22.0"
	head := func(old, new string) []edit { return []edit{{rawFile, old, new}} }
	const sibling = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\ndata:\n  a: \"1\"\n"
	for name, c := range map[string]struct {
		base, head []edit
		reason     string
	}{
		"kustomization beside":  {add(dir+"kustomization.yaml", "resources: []\n"), bump, "chart or a kustomization"},
		"kustomization above":   {add("examples/kustomization.yml", "resources: []\n"), bump, "chart or a kustomization"},
		"Kustomization at root": {add("Kustomization", "resources: []\n"), bump, "chart or a kustomization"},
		"chart above":           {add("examples/Chart.yaml", "apiVersion: v2\nname: a\nversion: 1.0.0\n"), bump, "chart or a kustomization"},
		"kustomization added":   {nil, append(slices.Clone(bump), add("examples/kustomization.yaml", "resources: []\n")...), "chart or a kustomization"},
		"sibling changes too":   {add(dir+"a.yaml", sibling), and(edit{dir + "a.yaml", `"1"`, `"2"`}), "changes more"},
		"sibling added":         {nil, and(edit{file: dir + "b.yaml", new: sibling}), "changes more"},
		"arguments change too":  {nil, and(edit{rawFile, "--log.level=debug", "--log.level=info"}), "changes more"},
		"substitution":          {base("--log.level=debug", "--log.level=${LEVEL}"), bump, "substitution"},
		"old digest":            {base(image, image+"@sha256:"+strings.Repeat("a", 64)), head("v0.22.0@sha256:"+strings.Repeat("a", 64), "v0.30.2"), "digest"},
		"new digest":            {nil, head("thanos:v0.22.0", "thanos:v0.30.2@sha256:"+strings.Repeat("b", 64)), "digest"},
		"other repository":      {nil, head("quay.io/thanos/thanos:v0.22.0", "quay.io/evil/thanos:v0.30.2"), "image reference"},
		"tag flag":              {nil, head("thanos:v0.22.0", "thanos:-x"), "image reference"},
		"no tag":                {nil, head("thanos/thanos:v0.22.0", "thanos/thanos"), "image reference"},
		"twice on the line":     {base(image, image+" # was quay.io/thanos/thanos:v0.22.0"), bump, "cannot be read"},
		"not a workload":        {base("kind: Deployment", "kind: CronJob"), bump, "not a chart or image step"},
		"daemon set":            {base("kind: Deployment", "kind: DaemonSet"), bump, "not a chart or image step"},
		"another group":         {base("apiVersion: apps/v1", "apiVersion: example.com/v1"), bump, "not a chart or image step"},
		"not a container":       {base("      containers:\n", "      sidecars:\n"), bump, "not a chart or image step"},
		"two images":            {add(dir+"c.yaml", "image: a.example/b:1.0.0\n"), and(edit{dir + "c.yaml", "1.0.0", "1.1.0"}), "more than one"},
	} {
		t.Run(name, func(t *testing.T) {
			diff, root := pull(t, "real-raw", c.base, c.head...)
			plan, err := Make(diff, options(t, root))
			var unknown *Unknown
			if !errors.As(err, &unknown) {
				t.Fatalf("want UNKNOWN, got %v %+v", err, plan)
			}
			if !strings.Contains(unknown.Reason, c.reason) {
				t.Errorf("reason %q, want %q", unknown.Reason, c.reason)
			}
			if len(plan.Old)+len(plan.New)+len(plan.Compare)+len(plan.PlainOld)+len(plan.PlainNew) != 0 {
				t.Errorf("a refusal gave a plan: %+v", plan)
			}
		})
	}
}

// A StatefulSet is read as a Deployment is.
func TestRawStatefulSet(t *testing.T) {
	diff, root := pull(t, "real-raw", []edit{{rawFile, "kind: Deployment", "kind: StatefulSet"}}, rawBump)
	plan, err := Make(diff, options(t, root))
	if err != nil || len(plan.PlainNew) == 0 {
		t.Fatalf("%v %+v", err, plan)
	}
}

// The plan's compare declarations are ones the real comparison accepts, and a
// prepared pair of renders with a changed selector is BLOCKED only when the
// user declared that the cluster holds the old render.
func TestRealCompareOnPreparedRenders(t *testing.T) {
	side := func(name string) rendercompare.Side {
		raw, err := os.ReadFile(filepath.Join("testdata", "renders", name))
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := rendercompare.ReadSide(path)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, declared := range []bool{false, true} {
		again := side("old.yaml")
		result, err := rendercompare.Compare(rendercompare.Input{
			Old: side("old.yaml"), OldAgain: &again, New: side("new.yaml"),
			To: "1.34.0", Target: "1.34", RenderedFor: "1.34", CRDsIncluded: true,
			ClusterMatchesOld: declared,
		})
		if err != nil {
			t.Fatal(err)
		}
		if result.Report.Blocked() != declared {
			t.Errorf("cluster-matches-old %v: blocked %v", declared, result.Report.Blocked())
		}
	}
}
