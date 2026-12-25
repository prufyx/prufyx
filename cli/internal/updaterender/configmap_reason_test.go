// SPDX-License-Identifier: AGPL-3.0-only

package updaterender

import (
	"errors"
	"strings"
	"testing"
)

// The reason names the ConfigMap and the folder only when both are plain
// names; anything else keeps the old words, so a file of the pull request
// cannot write its own line into a log.
func TestConfigMapReasonWords(t *testing.T) {
	long := strings.Repeat("a", 254)
	for name, c := range map[string]struct {
		name, dir string
		named     bool
		has       []string
	}{
		"plain":           {"podinfo-values", "apps/podinfo", true, []string{"ConfigMap podinfo-values", "folder apps/podinfo of the release", "cluster"}},
		"root folder":     {"podinfo-values", ".", true, []string{"the top folder"}},
		"empty folder":    {"podinfo-values", "", true, []string{"the top folder"}},
		"line break":      {"a\nb", "apps/podinfo", false, nil},
		"substitution":    {"${x}", "apps/podinfo", false, nil},
		"upper case":      {"Podinfo", "apps/podinfo", false, nil},
		"too long":        {long, "apps/podinfo", false, nil},
		"leading dash":    {"-a", "apps/podinfo", false, nil},
		"folder break":    {"podinfo-values", "apps/a\nb", false, nil},
		"folder dots":     {"podinfo-values", "apps/../x", true, []string{"folder apps/../x of the release"}},
		"folder space":    {"podinfo-values", "apps/a b", false, nil},
		"folder variable": {"podinfo-values", "apps/${x}", false, nil},
	} {
		t.Run(name, func(t *testing.T) {
			got := configMapReason(c.name, c.dir)
			if !c.named {
				if got != reasonCluster {
					t.Errorf("want the old reason, got %q", got)
				}
				return
			}
			if !strings.HasPrefix(got, reasonConfigMap) {
				t.Errorf("not named: %q", got)
			}
			for _, w := range c.has {
				if !strings.Contains(got, w) {
					t.Errorf("%q lacks %q", got, w)
				}
			}
			if !strings.Contains(got, "no manifest of it that prufyx can read is in the ") || !strings.Contains(got, "other folders and the cluster are not read") || strings.Contains(got, "it is not there") {
				t.Errorf("words: %q", got)
			}
		})
	}
}

// A manifest of that name in another namespace is not the one the release
// takes: the reason says no readable manifest, not that it is not there.
func TestConfigMapReasonOtherNamespace(t *testing.T) {
	other := strings.Replace(configMapText, "namespace: apps", "namespace: other", 1)
	diff, root := pull(t, "flux", []edit{valuesFrom, {file: configMapFile, new: other}}, fluxBump)
	_, err := Make(diff, options(t, root))
	var refused *Unknown
	if !errors.As(err, &refused) {
		t.Fatalf("%v", err)
	}
	want := "values come from the ConfigMap podinfo-values; no manifest of it that prufyx can read is in the folder apps/podinfo of the release (other folders and the cluster are not read)"
	if refused.Reason != want {
		t.Errorf("reason: %q", refused.Reason)
	}
}

// A name with a line break or a substitution never reaches the reason.
func TestConfigMapReasonHostileName(t *testing.T) {
	for name, quoted := range map[string]string{
		"line break":   `"a\nb"`,
		"substitution": `"${x}"`,
	} {
		t.Run(name, func(t *testing.T) {
			from := edit{fluxFile, "  values:\n", "  valuesFrom:\n    - kind: ConfigMap\n      name: " + quoted + "\n  values:\n"}
			diff, root := pull(t, "flux", []edit{from}, fluxBump)
			_, err := Make(diff, options(t, root))
			var refused *Unknown
			if !errors.As(err, &refused) {
				t.Fatalf("%v", err)
			}
			if strings.HasPrefix(refused.Reason, reasonConfigMap) || strings.ContainsAny(refused.Reason, "\n\r") {
				t.Errorf("reason: %q", refused.Reason)
			}
		})
	}
}
