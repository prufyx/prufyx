// SPDX-License-Identifier: AGPL-3.0-only

package updaterender

import (
	"errors"
	"strings"
	"testing"
)

const ociDir = "apps/drm/"

// ociRelease holds its source in itself, under spec.chart.
const ociInline = `apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: drm
spec:
  chart:
    kind: OCIRepository
    spec:
      url: oci://ghcr.io/example-org/charts/drm
      ref:
        tag: 0.3.6
  interval: 1h
  values:
    a: 1
`

const ociSource = `apiVersion: source.toolkit.fluxcd.io/v1
kind: OCIRepository
metadata:
  name: drm
spec:
  interval: 1h
  url: oci://ghcr.io/example-org/charts/drm
  ref:
    tag: 0.3.6
`

const ociRef = `apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: drm
spec:
  chartRef:
    kind: OCIRepository
    name: drm
  values:
    a: 1
`

const ociRepository = `apiVersion: source.toolkit.fluxcd.io/v1
kind: HelmRepository
metadata:
  name: charts
spec:
  type: oci
  url: oci://ghcr.io/example-org/charts
`

const ociByRepository = `apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: drm
spec:
  chart:
    spec:
      chart: drm
      version: 0.3.6
      sourceRef:
        kind: HelmRepository
        name: charts
`

const ociApplication = `apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: drm
spec:
  destination:
    namespace: media
  source:
    chart: drm
    repoURL: ghcr.io/example-org/charts
    targetRevision: 0.3.6
`

func files(pairs ...string) []edit {
	var out []edit
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, edit{file: ociDir + pairs[i], new: pairs[i+1]})
	}
	return out
}

var (
	bumpTag     = func(file string) edit { return edit{ociDir + file, "tag: 0.3.6", "tag: 0.3.7"} }
	bumpVersion = edit{ociDir + "release.yaml", "version: 0.3.6", "version: 0.3.7"}
	bumpArgo    = edit{ociDir + "app.yaml", "targetRevision: 0.3.6", "targetRevision: 0.3.7"}
)

func TestOCICharts(t *testing.T) {
	const chart = "oci://ghcr.io/example-org/charts/drm"
	for name, one := range map[string]struct {
		base []edit
		bump edit
		want string
	}{
		"inline":            {files("release.yaml", ociInline), bumpTag("release.yaml"), "template drm " + chart + " --version 0.3.7 --namespace default --is-upgrade --include-crds --kube-version 1.34.0"},
		"separate object":   {files("source.yaml", ociSource, "release.yaml", ociRef), bumpTag("source.yaml"), "template drm " + chart + " --version 0.3.7 --namespace default --is-upgrade --include-crds --kube-version 1.34.0"},
		"one file":          {files("release.yaml", ociSource+"---\n"+ociRef), bumpTag("release.yaml"), "template drm " + chart + " --version 0.3.7 --namespace default --is-upgrade --include-crds --kube-version 1.34.0"},
		"repository of oci": {files("release.yaml", ociByRepository, "repository.yaml", ociRepository), bumpVersion, "template drm " + chart + " --version 0.3.7 --namespace default --is-upgrade --include-crds --kube-version 1.34.0"},
		"argo no scheme":    {files("app.yaml", ociApplication), bumpArgo, "template drm " + chart + " --version 0.3.7 --namespace media --is-upgrade --include-crds --kube-version 1.34.0"},
		"argo oci scheme":   {files("app.yaml", strings.Replace(ociApplication, "ghcr.io/", "oci://ghcr.io/", 1)), bumpArgo, "template drm " + chart + " --version 0.3.7 --namespace media --is-upgrade --include-crds --kube-version 1.34.0"},
	} {
		t.Run(name, func(t *testing.T) {
			diff, root := pull(t, "flux", one.base, one.bump)
			plan, err := Make(diff, options(t, root))
			if err != nil {
				t.Fatal(err)
			}
			if got := noValues(plan.New); got != one.want {
				t.Errorf("new: %s", got)
			}
			if got := noValues(plan.Old); got != strings.Replace(one.want, "0.3.7", "0.3.6", 1) {
				t.Errorf("old: %s", got)
			}
		})
	}
}

// A ref written inside braces on one line is read as its block form is.
func TestOCIFlowRef(t *testing.T) {
	const chart = "oci://ghcr.io/example-org/charts/drm"
	const want = "template drm " + chart + " --version 0.3.7 --namespace default --is-upgrade --include-crds --kube-version 1.34.0"
	const block, inlineBlock = "  ref:\n    tag: 0.3.6\n", "      ref:\n        tag: 0.3.6\n"
	source := func(ref string) []edit {
		return files("source.yaml", strings.Replace(ociSource, block, "  ref: "+ref+"\n", 1), "release.yaml", ociRef)
	}
	inline := func(ref string) []edit {
		return files("release.yaml", strings.Replace(ociInline, inlineBlock, "      ref: "+ref+"\n", 1))
	}
	move := func(file, ref string) edit {
		return edit{ociDir + file, ref, strings.Replace(ref, "0.3.6", "0.3.7", 1)}
	}
	for _, ref := range []string{"{tag: 0.3.6}", "{ tag: 0.3.6 }", `{tag: "0.3.6"}`, "{tag: '0.3.6'} # pinned"} {
		for file, base := range map[string][]edit{"source.yaml": source(ref), "release.yaml": inline(ref)} {
			t.Run(file+" "+ref, func(t *testing.T) {
				diff, root := pull(t, "flux", base, move(file, ref))
				plan, err := Make(diff, options(t, root))
				if err != nil {
					t.Fatal(err)
				}
				if got := noValues(plan.New); got != want {
					t.Errorf("new: %s", got)
				}
				if got := noValues(plan.Old); got != strings.Replace(want, "0.3.7", "0.3.6", 1) {
					t.Errorf("old: %s", got)
				}
				if plan.Was != "0.3.6" || plan.Now != "0.3.7" {
					t.Errorf("step: %s -> %s", plan.Was, plan.Now)
				}
			})
		}
	}

	// Any other shape stays unread, and a flow ref anywhere else is no step.
	other := "apiVersion: example.org/v1\nkind: Thing\nspec:\n  ref: {tag: 0.3.6}\n"
	chartValues := files("Chart.yaml", "apiVersion: v2\nname: drm\nversion: 1.0.0\n", "templates/a.yaml", "a: 1\n",
		"values.yaml", "image:\n  repository: ghcr.io/example-org/drm\n  ref: {tag: 0.3.6}\n")
	bad := func(name, ref, moved, reason string) {
		t.Run(name, func(t *testing.T) {
			diff, root := pull(t, "flux", source(ref), edit{ociDir + "source.yaml", ref, moved})
			plan, err := Make(diff, options(t, root))
			var refused *Unknown
			if !errors.As(err, &refused) || refused.Reason != reason || len(plan.Old) != 0 {
				t.Errorf("planned: %v %v", plan.Old, err)
			}
		})
	}
	bad("digest beside", "{tag: 0.3.6, digest: sha256:abc}", "{tag: 0.3.7, digest: sha256:abc}", ReasonNoVersion)
	bad("semver beside", `{tag: 0.3.6, semver: ">=0.1"}`, `{tag: 0.3.7, semver: ">=0.1"}`, ReasonNoVersion)
	bad("digest only", "{digest: sha256:abc}", "{digest: sha256:abd}", ReasonNoVersion)
	bad("semver only", `{semver: "0.3.6"}`, `{semver: "0.3.7"}`, ReasonNoVersion)
	bad("key added", "{tag: 0.3.6}", "{tag: 0.3.7, semver: x}", ReasonNoVersion)
	bad("tag twice", "{tag: 0.3.6, tag: 0.3.6}", "{tag: 0.3.7, tag: 0.3.7}", ReasonNoVersion)
	bad("trailing comma", "{tag: 0.3.6,}", "{tag: 0.3.7,}", ReasonNoVersion)
	bad("no space", "{tag:0.3.6}", "{tag:0.3.7}", ReasonNoVersion)
	bad("nested", "{tag: {a: 0.3.6}}", "{tag: {a: 0.3.7}}", ReasonNoVersion)
	bad("unmatched quotes", `{tag: "0.3.6'}`, `{tag: "0.3.7'}`, ReasonNoVersion)
	bad("spacing only", "{tag: 0.3.6}", "{ tag: 0.3.6 }", ReasonNoVersion)
	bad("not a version", "{tag: latest}", "{tag: stable}", reasonVersion)
	for name, one := range map[string]struct {
		base []edit
		file string
	}{
		"another kind":         {files("source.yaml", other), "source.yaml"},
		"values of own chart":  {chartValues, "values.yaml"},
		"not the source's ref": {files("source.yaml", strings.Replace(ociSource, block, block+"  verify:\n    ref: {tag: 0.0.1}\n", 1), "release.yaml", ociRef), "source.yaml"},
	} {
		t.Run(name, func(t *testing.T) {
			from := "{tag: 0.3.6}"
			if name == "not the source's ref" {
				from = "{tag: 0.0.1}"
			}
			diff, root := pull(t, "flux", one.base, edit{ociDir + one.file, from, strings.Replace(strings.Replace(from, "0.3.6", "0.3.7", 1), "0.0.1", "0.0.2", 1)})
			plan, err := Make(diff, options(t, root))
			var refused *Unknown
			if !errors.As(err, &refused) || refused.Reason != reasonNotAStep || len(plan.Old) != 0 {
				t.Errorf("planned: %v %v", plan.Old, err)
			}
		})
	}
}

// Only public registries, no credentials, one release for one source.
func TestOCIRefused(t *testing.T) {
	source := func(old, new string) []edit {
		return files("source.yaml", strings.Replace(ociSource, old, new, 1), "release.yaml", ociRef)
	}
	repository := func(old, new string) []edit {
		return files("release.yaml", ociByRepository, "repository.yaml", strings.Replace(ociRepository, old, new, 1))
	}
	argo := func(address string) []edit {
		return files("app.yaml", strings.Replace(ociApplication, "ghcr.io/example-org/charts", address, 1))
	}
	separate := bumpTag("source.yaml")
	cases := map[string]struct {
		base []edit
		bump edit
	}{
		"secretRef":            {source("  ref:\n", "  secretRef: {name: s}\n  ref:\n"), separate},
		"certSecretRef":        {source("  ref:\n", "  certSecretRef: {name: s}\n  ref:\n"), separate},
		"proxy":                {source("  ref:\n", "  proxySecretRef: {name: s}\n  ref:\n"), separate},
		"service account":      {source("  ref:\n", "  serviceAccountName: s\n  ref:\n"), separate},
		"cloud provider":       {source("  ref:\n", "  provider: aws\n  ref:\n"), separate},
		"insecure":             {source("  ref:\n", "  insecure: true\n  ref:\n"), separate},
		"unknown field":        {source("  ref:\n", "  other: x\n  ref:\n"), separate},
		"digest":               {source("    tag: 0.3.6\n", "    tag: 0.3.6\n    digest: sha256:abc\n"), separate},
		"semver":               {source("    tag: 0.3.6\n", "    tag: 0.3.6\n    semver: \">=0.1\"\n"), separate},
		"no release":           {files("source.yaml", ociSource), separate},
		"two releases":         {files("source.yaml", ociSource, "release.yaml", ociRef, "second.yaml", strings.Replace(ociRef, "  name: drm\nspec:", "  name: two\nspec:", 1)), separate},
		"two sources":          {files("source.yaml", ociSource, "second.yaml", strings.Replace(ociSource, "example-org", "other-org", 1), "release.yaml", ociRef), separate},
		"chart and chartRef":   {files("source.yaml", ociSource, "release.yaml", ociRef+"  chart:\n    spec: {chart: x}\n"), separate},
		"post renderer":        {files("source.yaml", ociSource, "release.yaml", ociRef+"  postRenderers: []\n"), separate},
		"inline secret":        {files("release.yaml", strings.Replace(ociInline, "      ref:\n", "      secretRef: {name: s}\n      ref:\n", 1)), bumpTag("release.yaml")},
		"not oci":              {source("oci://", "https://"), separate},
		"repository secret":    {repository("  type: oci\n", "  type: oci\n  secretRef: {name: s}\n"), bumpVersion},
		"repository not oci":   {repository("oci://", "https://"), bumpVersion},
		"repository cloud":     {repository("  type: oci\n", "  type: oci\n  provider: gcp\n"), bumpVersion},
		"argo parameters":      {files("app.yaml", ociApplication+"    helm:\n      parameters:\n        - {name: a, value: b}\n"), bumpArgo},
		"argo http":            {argo("http://ghcr.io/x"), bumpArgo},
		"argo credentials":     {argo("user:pw@ghcr.io/x"), bumpArgo},
		"argo port":            {argo("ghcr.io:5000/x"), bumpArgo},
		"argo address":         {argo("10.0.0.1/x"), bumpArgo},
		"argo localhost":       {argo("localhost/x"), bumpArgo},
		"argo single label":    {argo("registry/x"), bumpArgo},
		"argo cluster service": {argo("registry.default.svc/x"), bumpArgo},
		"argo cluster local":   {argo("registry.svc.cluster.local/x"), bumpArgo},
		"argo internal":        {argo("registry.corp.internal/x"), bumpArgo},
		"argo path dots":       {argo("ghcr.io/x/../y"), bumpArgo},
		"argo query":           {argo("ghcr.io/x?a=b"), bumpArgo},
		"argo upper path":      {argo("ghcr.io/X y"), bumpArgo},
	}
	for name, one := range cases {
		t.Run(name, func(t *testing.T) {
			diff, root := pull(t, "flux", one.base, one.bump)
			plan, err := Make(diff, options(t, root))
			var refused *Unknown
			if !errors.As(err, &refused) || len(plan.Old) != 0 {
				t.Errorf("planned: %v %v", plan.Old, err)
			}
		})
	}
}

const template = "apiVersion: source.toolkit.fluxcd.io/v1\nkind: HelmRepository\nmetadata:\n  name: {{ .app_name }}\nspec:\n  url: {{ .url }}\n"

// An unreadable file that does not name the source is left out and said.
func TestUnreadableFileElsewhere(t *testing.T) {
	broken := []edit{{file: "boilerplate/helm.yaml", new: template}, {file: "boilerplate/other.yml", new: "kind: HelmRepository\n\t- broken: [\n"}}
	diff, root := pull(t, "flux", broken, fluxBump)
	for _, redact := range []bool{false, true} {
		o := options(t, root)
		o.Redact = redact
		plan, err := Make(diff, o)
		if err != nil {
			t.Fatal(err)
		}
		note := strings.Join(plan.Note, "\n")
		if !strings.Contains(note, "skipped") || strings.Contains(note, "boilerplate/helm.yaml") == redact || strings.Contains(note, "boilerplate/other.yml") == redact {
			t.Errorf("redact %v: %q", redact, note)
		}
	}
	// The release of an OCI source is looked up the same way.
	diff, root = pull(t, "flux", append(files("source.yaml", ociSource, "release.yaml", ociRef), edit{file: "boilerplate/release.yaml", new: "kind: HelmRelease\nmetadata: {name: {{ .x }}}\n"}), bumpTag("source.yaml"))
	plan, err := Make(diff, options(t, root))
	if err != nil || !strings.Contains(strings.Join(plan.Note, "\n"), "boilerplate/release.yaml") {
		t.Errorf("%q %v", plan.Note, err)
	}
}

// One that may declare the source keeps the answer away.
func TestUnreadableFileNamingTheSource(t *testing.T) {
	for name, text := range map[string]string{
		"block":  "kind: HelmRepository\nmetadata:\n  name: podinfo\n  x: {{ .y }}\n",
		"quoted": "kind: HelmRepository\nmetadata:\n  \"name\": 'podinfo'\n  x: {{ .y }}\n",
		"flow":   "kind: HelmRepository\nmetadata: {name: podinfo, x: {{ .y }}}\n",
		"anchor": "kind: HelmRepository\nmetadata:\n  name: &app podinfo\n  x: {{ .y }}\n",
		"alias":  "app: &app podinfo\nkind: HelmRepository\nmetadata:\n  name: *app\n  x: {{ .y }}\n",
		"below":  "kind: HelmRepository\nmetadata:\n  name:\n    podinfo\n  x: {{ .y }}\n",
	} {
		t.Run(name, func(t *testing.T) {
			diff, root := pull(t, "flux", []edit{{file: "other/repository.yaml", new: text}}, fluxBump)
			_, err := Make(diff, options(t, root))
			var refused *Unknown
			if !errors.As(err, &refused) || refused.Reason != reasonRepository {
				t.Errorf("%v", err)
			}
		})
	}
	// Two readable declarations that disagree stay UNKNOWN beside a skipped file.
	second := "apiVersion: source.toolkit.fluxcd.io/v1\nkind: HelmRepository\nmetadata:\n  name: podinfo\nspec:\n  url: https://other.example.com/podinfo\n"
	diff, root := pull(t, "flux", []edit{{file: "boilerplate/helm.yaml", new: template}, {file: "a.yaml", new: second}, {file: "b.yaml", new: strings.Replace(second, "other.", "third.", 1)}}, fluxBump)
	if _, err := Make(diff, options(t, root)); err == nil {
		t.Error("two addresses were planned")
	}
}
