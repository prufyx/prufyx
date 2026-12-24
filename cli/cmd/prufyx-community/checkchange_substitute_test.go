// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"path/filepath"
	"strings"
	"testing"
)

const (
	fluxKustomization = "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata: {name: apps, namespace: flux-system}\nspec:\n  path: ./apps\n  sourceRef: {kind: GitRepository, name: flux-system}\n"
	inlineVars        = "  postBuild:\n    substitute:\n      DOMAIN: example.org\n      COUNT: \"3\"\n"
	fromSettings      = "  postBuild:\n    substituteFrom:\n      - {kind: ConfigMap, name: settings}\n"
	settings          = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: settings, namespace: flux-system}\ndata:\n  DOMAIN: example.org\n  COUNT: \"3\"\n"
)

// substituted is the flux fixture whose release uses two variables, beside the
// given files.
func substituted(t *testing.T, files map[string]string) change {
	t.Helper()
	c := twoFolders(t, "flux", fluxEdit)
	c.both(t, release, "replicaCount: 2", "replicaCount: ${COUNT}\n    host: web.${DOMAIN}\n    literal: $${KEEP}\n    fallback: ${ABSENT:=plain}")
	for name, text := range files {
		writeFile(t, filepath.Join(c.before, name), text, 0o600)
		writeFile(t, filepath.Join(c.after, name), text, 0o600)
	}
	return c
}

func TestCheckChangeSubstitutesFromTheRepository(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"inline":                            {"flux/apps.yaml": fluxKustomization + inlineVars},
		"from a ConfigMap":                  {"flux/apps.yaml": fluxKustomization + fromSettings, "flux/settings.yaml": settings},
		"two clusters that agree":           {"flux/a.yaml": fluxKustomization + inlineVars, "flux/b.yaml": fluxKustomization + inlineVars},
		"inline wins over an unread Secret": {"flux/apps.yaml": fluxKustomization + inlineVars + "    substituteFrom:\n      - {kind: Secret, name: private}\n"},
	} {
		t.Run(name, func(t *testing.T) {
			c := substituted(t, files)
			// A default counts only where every source was read.
			wants := []string{"replicaCount: 3", "host: web.example.org", "literal: ${KEEP}", "fallback: plain"}
			set := "variables set from the repository: ABSENT, COUNT, DOMAIN"
			if name == "inline wins over an unread Secret" {
				c.both(t, release, "\n    fallback: ${ABSENT:=plain}", "")
				wants, set = wants[:3], "variables set from the repository: COUNT, DOMAIN"
			}
			report := c.compares(t)
			values := c.helmValues(t)
			for _, want := range wants {
				if !strings.Contains(values, want) {
					t.Errorf("want %q in the values\n%s", want, values)
				}
			}
			if !strings.Contains(report, set) {
				t.Error(report)
			}
		})
	}
}

func TestCheckChangeNamesWhatItCannotSubstitute(t *testing.T) {
	other := strings.Replace(inlineVars, "example.org", "example.net", 1)
	for name, one := range map[string]struct {
		files map[string]string
		want  string
	}{
		"no Flux Kustomization":           {nil, "COUNT"},
		"a Kustomization of another path": {map[string]string{"flux/x.yaml": strings.Replace(fluxKustomization, "./apps", "./other", 1) + inlineVars}, "DOMAIN"},
		"a Secret source":                 {map[string]string{"flux/apps.yaml": fluxKustomization + strings.Replace(fromSettings, "ConfigMap", "Secret", 1), "flux/settings.yaml": settings}, "DOMAIN"},
		"a later Secret may override":     {map[string]string{"flux/apps.yaml": fluxKustomization + fromSettings + "      - {kind: Secret, name: private}\n", "flux/settings.yaml": settings}, "DOMAIN"},
		"a ConfigMap that is not there":   {map[string]string{"flux/apps.yaml": fluxKustomization + fromSettings}, "DOMAIN"},
		"two clusters that differ":        {map[string]string{"flux/a.yaml": fluxKustomization + inlineVars, "flux/b.yaml": fluxKustomization + other}, "DOMAIN"},
		"two ConfigMaps that differ":      {map[string]string{"flux/apps.yaml": fluxKustomization + fromSettings, "flux/a.yaml": settings, "flux/b.yaml": strings.Replace(settings, "example.org", "example.net", 1)}, "DOMAIN"},
		"a parent that patches postBuild": {map[string]string{"flux/apps.yaml": fluxKustomization + inlineVars, "flux/root.yaml": "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata: {name: root, namespace: flux-system}\nspec:\n  path: ./flux\n  patches:\n    - patch: |\n        spec:\n          postBuild:\n            substitute: {DOMAIN: example.net}\n"}, "DOMAIN"},
		"a value that uses a variable":    {map[string]string{"flux/apps.yaml": fluxKustomization + strings.Replace(inlineVars, "example.org", "${BASE}", 1)}, "DOMAIN"},
	} {
		t.Run(name, func(t *testing.T) {
			c := substituted(t, one.files)
			report := c.unknown(t, "use substitution", declared()...)
			if !strings.Contains(report, "not resolved from the repository: ") || !strings.Contains(report, one.want) {
				t.Errorf("want %s named\n%s", one.want, report)
			}
			if strings.Contains(report, "example.net") || c.helmRan() {
				t.Error(report)
			}
		})
	}
	// A request that also changes where a value comes from is more than one step.
	t.Run("the source of a value changes too", func(t *testing.T) {
		c := substituted(t, map[string]string{"flux/apps.yaml": fluxKustomization + fromSettings, "flux/settings.yaml": settings})
		c.edit(t, "flux/settings.yaml", "example.org", "example.net")
		c.unknown(t, "changes more than the version", declared()...)
		if c.helmRan() {
			t.Error("helm ran")
		}
	})
	// The environment of the machine is no source.
	t.Run("environment", func(t *testing.T) {
		t.Setenv("DOMAIN", "SUPERSECRET")
		t.Setenv("COUNT", "9")
		c := substituted(t, nil)
		c.unknown(t, "use substitution", declared()...)
	})
	t.Run("postRenderers are named", func(t *testing.T) {
		c := twoFolders(t, "flux", fluxEdit)
		c.both(t, release, "  values:\n", "  postRenderers:\n    - kustomize: {replacements: [{}]}\n  values:\n")
		c.unknown(t, "postRenderers", declared()...)
		if c.helmRan() {
			t.Error("helm ran")
		}
	})
}
