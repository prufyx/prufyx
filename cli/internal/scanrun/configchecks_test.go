// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

const (
	argoReposRule = "argo-cd.repositories-in-config-map-removed.3-0"

	argoRepoURL   = "https://git.example.invalid/private.git"
	argoRepoValue = "- url: " + argoRepoURL + "\n"
	argoLabels    = "app.kubernetes.io/part-of: argocd"

	// configCheckNow is after the review instant of the rules these scans feed.
	configCheckNow = "2026-12-26T08:00:00Z"
)

var argoUpgrade = []string{"--from", "argo-cd=2.14.0", "--to", "argo-cd=3.0.0"}

func argoConfigMap(namespace, labels, value string) string {
	return "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: argocd-cm\n  namespace: " + namespace + "\n  labels: {" + labels + "}\ndata:\n  repositories: |\n" + indent(value+"\n", 4)
}

func argoCDServer(image string) string {
	return workloadYAML("Deployment", "argocd-server", "argocd", "image: "+image+"\nargs: [/usr/local/bin/argocd-server]\n", "")
}

func argoBundle(value string) string {
	return argoCDServer("quay.io/argoproj/argocd:v2.14.1") + "---\n" + argoConfigMap("argocd", argoLabels, value)
}

func configScan(t *testing.T, manifests map[string]string, extra ...string) Result {
	t.Helper()
	_, paths := files(t, manifests)
	result, err := scan(t, nil, append(append(append([]string{}, paths...), "--now", configCheckNow), extra...)...)
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, result.Report)
	if result.Exit == scanreport.ExitPass || len(result.Report.Passes) != 0 {
		t.Fatalf("a configuration check gave a pass: %+v", result.Report.Passes)
	}
	for _, component := range result.Report.Inventory {
		if component.Covered {
			t.Fatalf("%s is reported as covered", component.Name)
		}
	}
	return result
}

func assertFindings(t *testing.T, result Result, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := findingIDs(result.Report); !slices.Equal(got, want) {
		t.Fatalf("findings %v, want %v\n%s", got, want, projectGapText(result.Report))
	}
	if len(want) > 0 && (result.Report.Verdict != scanreport.VerdictBlocked || result.Exit != scanreport.ExitBlocked) {
		t.Fatalf("verdict %s exit %d", result.Report.Verdict, result.Exit)
	}
}

func TestScanBlocksArgoRepositoriesInConfigMap(t *testing.T) {
	t.Parallel()
	result := configScan(t, map[string]string{"all.yaml": argoBundle(argoRepoValue)}, argoUpgrade...)
	assertFindings(t, result, argoReposRule)
	raw, err := json.Marshal(result.Report)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "git.example.invalid") {
		t.Fatal("the report prints the ConfigMap value")
	}
}

func TestScanDoesNotBlockArgoInDoubt(t *testing.T) {
	t.Parallel()
	server := argoCDServer("quay.io/argoproj/argocd:v2.14.1")
	configMap := argoConfigMap("argocd", argoLabels, argoRepoValue)
	secret := "apiVersion: v1\nkind: Secret\nmetadata:\n  name: repo\n  namespace: argocd\n  labels: {argocd.argoproj.io/secret-type: repository}\n"
	templated := "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata: {name: repo, namespace: argocd}\nspec:\n  target:\n    template:\n      metadata:\n        labels: {argocd.argoproj.io/secret-type: repository}\n"
	cases := map[string]struct {
		manifests map[string]string
		upgrade   []string
	}{
		"empty list":          {map[string]string{"all.yaml": argoBundle("[]")}, nil},
		"empty text":          {map[string]string{"all.yaml": argoBundle("")}, nil},
		"not a list":          {map[string]string{"all.yaml": argoBundle("url: " + argoRepoURL)}, nil},
		"entry without url":   {map[string]string{"all.yaml": argoBundle("- name: a")}, nil},
		"no workload":         {map[string]string{"all.yaml": configMap}, nil},
		"other image version": {map[string]string{"all.yaml": argoCDServer("quay.io/argoproj/argocd:v2.13.1") + "---\n" + configMap}, nil},
		"other image":         {map[string]string{"all.yaml": argoCDServer("example.invalid/argocd:v2.14.1") + "---\n" + configMap}, nil},
		"other namespace":     {map[string]string{"all.yaml": server + "---\n" + argoConfigMap("other", argoLabels, argoRepoValue)}, nil},
		"no label":            {map[string]string{"all.yaml": server + "---\n" + argoConfigMap("argocd", "a: b", argoRepoValue)}, nil},
		"repository secret":   {map[string]string{"all.yaml": argoBundle(argoRepoValue) + "---\n" + secret}, nil},
		"secret template":     {map[string]string{"all.yaml": argoBundle(argoRepoValue) + "---\n" + templated}, nil},
		"repeated config map": {map[string]string{"all.yaml": argoBundle(argoRepoValue) + "---\n" + argoConfigMap("argocd", argoLabels, "[]")}, nil},
		"chart directory":     {map[string]string{"all.yaml": argoBundle(argoRepoValue), "Chart.yaml": "apiVersion: v2\nname: a\nversion: 1.0.0\n"}, nil},
		"no crossing":         {map[string]string{"all.yaml": argoCDServer("quay.io/argoproj/argocd:v3.0.0") + "---\n" + configMap}, []string{"--from", "argo-cd=3.0.0", "--to", "argo-cd=3.0.1"}},
		"later target":        {map[string]string{"all.yaml": argoBundle(argoRepoValue)}, []string{"--from", "argo-cd=2.14.0", "--to", "argo-cd=3.1.0"}},
		"other source patch":  {map[string]string{"all.yaml": argoBundle(argoRepoValue)}, []string{"--from", "argo-cd=2.14.1", "--to", "argo-cd=3.0.0"}},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			upgrade := test.upgrade
			if upgrade == nil {
				upgrade = argoUpgrade
			}
			assertFindings(t, configScan(t, test.manifests, upgrade...))
		})
	}
}
