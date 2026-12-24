// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"archive/tar"
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// compared runs the offline form and wants a comparison.
func (c change) compared(t *testing.T, args ...string) string {
	t.Helper()
	report, stderr, code := c.check(t, append(offline(c), args...)...)
	if code != 11 || !strings.HasPrefix(report, "Prufyx change check: UNKNOWN.") || !strings.Contains(report, "Checks done:") {
		t.Fatalf("exit %d\n%s\n%s", code, report, stderr)
	}
	c.noTraces(t, report, stderr)
	return report
}

// kindCase is one made-up change of a chart version, per kind of reference.
type kindCase struct {
	name, renderAs, lockName, repo, file string
	before, after                        map[string]string
}

func kindCases() []kindCase {
	one := func(name, renderAs, lockName, repo, file, before, after string, more map[string]string) kindCase {
		k := kindCase{name: name, renderAs: renderAs, lockName: lockName, repo: repo, file: file,
			before: map[string]string{file: before}, after: map[string]string{file: after}}
		for n, text := range more {
			k.before[n], k.after[n] = text, text
		}
		return k
	}
	return []kindCase{
		one("chart dependency", "platform", "platform/cache", indexRepo, "charts/platform/Chart.yaml", parent("1.2.0"), parent("1.3.0"),
			map[string]string{"charts/platform/values.yaml": "cache:\n  marker: kept\n"}),
		one("HelmRelease with HelmRepository", "cache", "apps/cache", indexRepo, "apps/cache.yaml", flux("1.2.0", marker("kept")), flux("1.3.0", marker("kept")), nil),
		one("HelmRelease with OCIRepository", "cache", "apps/cache", ociRepo, "apps/cache.yaml", ociRelease("1.2.0", marker("kept")), ociRelease("1.3.0", marker("kept")), nil),
		one("Argo CD Application", "cache", "argocd/cache", indexRepo, "apps/cache.yaml", application("cache", "cache", "1.2.0", marker("kept")), application("cache", "cache", "1.3.0", marker("kept")), nil),
	}
}

func (k kindCase) records(t *testing.T) (locked, locked) {
	t.Helper()
	return record(t, "before", k.lockName, k.repo, "cache", "1.2.0"), record(t, "after", k.lockName, k.repo, "cache", "1.3.0")
}

func (k kindCase) folders(t *testing.T) (change, locked, locked) {
	t.Helper()
	c := refFolders(t, k.before, k.after)
	old, next := k.records(t)
	c.hand(t, old, next)
	return c, old, next
}

// Red: there is no --charts. With it, every kind is compared from the two
// archives of the lock, and the report names each digest and no time.
func TestFetchRefOfflineKinds(t *testing.T) {
	for _, k := range kindCases() {
		t.Run(k.name, func(t *testing.T) {
			c, old, next := k.folders(t)
			c.today(t)
			report := c.compared(t)
			c.rendered(t, k.renderAs, old, "kept")
			c.rendered(t, k.renderAs, next, "kept")
			c.localOnly(t)
			for _, want := range []string{"1.2.0", "1.3.0", old.Archive, next.Archive, strings.TrimPrefix(k.repo, "oci://")} {
				if !strings.Contains(report, want) {
					t.Errorf("want %q in\n%s", want, report)
				}
			}
		})
	}
}

// Red: helm is still given the repository address. Without --charts nothing is
// fetched and nothing is compared.
func TestFetchRefWithoutChartsFetchesNothing(t *testing.T) {
	for _, k := range kindCases() {
		t.Run(k.name, func(t *testing.T) {
			c := refFolders(t, k.before, k.after)
			report, stderr, code := c.check(t, declared()...)
			c.localOnly(t)
			if code != 11 || !strings.Contains(report, "Nothing was compared") {
				t.Errorf("exit %d\n%s\n%s", code, report, stderr)
			}
		})
	}
}

// Red: no --charts. Each defect is the only difference from an accepted run, so
// after the form exists these tell a check from its absence.
func TestFetchRefOfflineRefusals(t *testing.T) {
	big := func(t *testing.T) []byte {
		entries := chartEntries("cache", "1.3.0")
		random := make([]byte, 11<<20)
		state := uint64(1)
		for i := range random {
			state ^= state << 13
			state ^= state >> 7
			state ^= state << 17
			random[i] = byte(state)
		}
		return packEntries(t, append(entries, entry{name: "cache/files/blob", body: string(random)}))
	}
	bad := func(extra ...entry) func(t *testing.T) []byte {
		return func(t *testing.T) []byte { return packEntries(t, append(chartEntries("cache", "1.3.0"), extra...)) }
	}
	// hostile archives carry a matching digest, so only their content refuses.
	hostile := map[string]func(t *testing.T) []byte{
		"path out of the chart": bad(entry{name: "cache/../../escaped", body: "x"}),
		"absolute path":         bad(entry{name: "/tmp/prufyx-escaped", body: "x"}),
		"symbolic link":         bad(entry{name: "cache/templates/link.yaml", kind: tar.TypeSymlink, link: "/etc/hostname"}),
		"hard link":             bad(entry{name: "cache/templates/link.yaml", kind: tar.TypeLink, link: "cache/values.yaml"}),
		"device":                bad(entry{name: "cache/dev", kind: tar.TypeChar}),
		"duplicate name":        bad(entry{name: "cache/values.yaml", body: "marker: second\n"}),
		"unpacked over 50 MiB":  bad(entry{name: "cache/zeros", body: string(make([]byte, 51<<20))}),
		"over 2000 files": func(t *testing.T) []byte {
			entries := chartEntries("cache", "1.3.0")
			for i := 0; i < 2001; i++ {
				entries = append(entries, entry{name: "cache/files/" + strconv.Itoa(i), body: "x"})
			}
			return packEntries(t, entries)
		},
		"archive over 10 MiB": big,
		"not a gzip file":     func(*testing.T) []byte { return []byte("SUPERSECRET is not an archive") },
	}
	k := kindCases()[1]
	run := func(t *testing.T, mutate func(t *testing.T, c change, old, next locked)) {
		c, old, next := k.folders(t)
		mutate(t, c, old, next)
		c.unknown(t, "", offline(c)...)
		if c.helmRan() {
			t.Error("helm ran")
		}
		for _, escaped := range []string{filepath.Join(c.dir, "escaped"), "/tmp/prufyx-escaped"} {
			if _, err := os.Lstat(escaped); err == nil {
				t.Errorf("%s was written", escaped)
			}
		}
	}
	for name, archive := range hostile {
		t.Run(name, func(t *testing.T) {
			run(t, func(t *testing.T, c change, old, next locked) {
				next.raw = archive(t)
				next.Archive, next.Stated, next.Bytes = digestOf(next.raw), digestOf(next.raw), len(next.raw)
				c.hand(t, old, next)
			})
		})
	}
	file := func(c change, r locked) string { return filepath.Join(c.chartsDir(), r.Archive+".tgz") }
	for name, mutate := range map[string]func(t *testing.T, c change, old, next locked){
		"altered archive": func(t *testing.T, c change, _, next locked) {
			writeFile(t, file(c, next), string(madeChart(t, "cache", "1.3.1")), 0o600)
		},
		"missing archive": func(t *testing.T, c change, _, next locked) {
			if err := os.Remove(file(c, next)); err != nil {
				t.Fatal(err)
			}
		},
		"missing lock": func(t *testing.T, c change, _, _ locked) {
			if err := os.Remove(filepath.Join(c.chartsDir(), "charts.lock.json")); err != nil {
				t.Fatal(err)
			}
		},
		"broken lock": func(t *testing.T, c change, _, _ locked) {
			writeFile(t, filepath.Join(c.chartsDir(), "charts.lock.json"), "{", 0o600)
		},
		"one side only": func(t *testing.T, c change, old, _ locked) { c.hand(t, old) },
		"version moved after the fetch": func(t *testing.T, c change, _, _ locked) {
			c.edit(t, "apps/cache.yaml", `"1.3.0"`, `"1.4.0"`)
		},
		"source moved after the fetch": func(t *testing.T, c change, _, _ locked) {
			c.edit(t, "apps/cache.yaml", indexRepo, "https://other.example.com/cache")
		},
		"digest that is a path": func(t *testing.T, c change, old, next locked) {
			writeFile(t, filepath.Join(c.dir, "outside.tgz"), string(next.raw), 0o600)
			next.Archive = "../outside"
			c.hand(t, old, next)
		},
		"archive that is a link": func(t *testing.T, c change, _, next locked) {
			outside := filepath.Join(c.dir, "outside.tgz")
			writeFile(t, outside, string(next.raw), 0o600)
			if err := os.Remove(file(c, next)); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, file(c, next)); err != nil {
				t.Fatal(err)
			}
		},
		"index digest differs": func(t *testing.T, c change, old, next locked) {
			next.Stated = strings.Repeat("c", 64)
			c.hand(t, old, next)
		},
	} {
		t.Run(name, func(t *testing.T) { run(t, mutate) })
	}
}

// Red: no --charts. An object that asks for a credential, a plugin or an exec
// post renderer is refused also when both archives are at hand.
func TestFetchRefOfflineRefusesObjects(t *testing.T) {
	kinds := kindCases()
	for name, one := range map[string]struct {
		kind     kindCase
		old, new string
	}{
		"secretRef on the repository": {kinds[1], "spec: {url: " + indexRepo + "}", "spec: {url: " + indexRepo + ", secretRef: {name: SUPERSECRET}}"},
		"cloud provider":              {kinds[1], "spec: {url: " + indexRepo + "}", "spec: {url: " + indexRepo + ", provider: aws}"},
		"service account on OCI":      {kinds[2], "  ref:\n", "  serviceAccountName: reader\n  ref:\n"},
		"exec post renderer":          {kinds[1], "  values:\n", "  postRenderers:\n    - exec: {command: /bin/sh}\n  values:\n"},
		"Argo CD plugin":              {kinds[3], "    helm:\n", "    plugin: {name: run}\n    helm:\n"},
		"Argo CD chart parameters":    {kinds[3], "    helm:\n", "    helm:\n      parameters: [{name: a, value: b}]\n"},
	} {
		t.Run(name, func(t *testing.T) {
			c, _, _ := one.kind.folders(t)
			c.edit(t, one.kind.file, one.old, one.new)
			c.unknown(t, "", offline(c)...)
			if c.helmRan() {
				t.Error("helm ran")
			}
		})
	}
}

// Red: no --charts. helm gets no credential of the caller's environment and a
// proxy that leads nowhere.
func TestFetchRefOfflineEnvironment(t *testing.T) {
	c, _, _ := kindCases()[1].folders(t)
	for _, name := range []string{"HELM_REGISTRY_CONFIG", "HELM_REPOSITORY_CONFIG", "DOCKER_CONFIG", "NETRC", "HELM_PASSWORD", "AWS_SECRET_ACCESS_KEY", "KUBECONFIG", "HTTPS_PROXY"} {
		t.Setenv(name, filepath.Join(c.dir, "PLANTEDCREDENTIAL"))
	}
	c.compared(t)
	env := c.read("helm.env")
	if strings.Contains(env, "PLANTEDCREDENTIAL") {
		t.Errorf("a variable of the caller reached helm:\n%s", env)
	}
	for _, want := range []string{"HTTP_PROXY=http://127.0.0.1:1\n", "HTTPS_PROXY=http://127.0.0.1:1\n"} {
		if !strings.Contains(env, want) {
			t.Errorf("want %q in helm's environment:\n%s", want, env)
		}
	}
}

// Red: no --charts and no pairing. Each side is rendered from its own chart and
// its own values; the planted words of both sides are in no output.
func TestFetchRefPairing(t *testing.T) {
	side := func(word string) string { return marker(word) + "    password: SUPERSECRET-" + word + "\n" }
	t.Run("version and values", func(t *testing.T) {
		c := refFolders(t, map[string]string{"a.yaml": flux("1.2.0", side("old-a"))}, map[string]string{"a.yaml": flux("1.3.0", side("new-a"))})
		old, next := record(t, "before", "apps/cache", indexRepo, "cache", "1.2.0"), record(t, "after", "apps/cache", indexRepo, "cache", "1.3.0")
		c.hand(t, old, next)
		c.today(t)
		for _, format := range []string{"text", "markdown", "json"} {
			report, stderr, code := c.check(t, append(offline(c), "--format", format)...)
			if code != 11 || strings.Contains(report, "Nothing was compared") {
				t.Fatalf("%s: exit %d\n%s\n%s", format, code, report, stderr)
			}
			c.noTraces(t, report, stderr)
		}
		c.rendered(t, "cache", old, "old-a", "new-a")
		c.rendered(t, "cache", next, "new-a", "old-a")
	})
	t.Run("values only", func(t *testing.T) {
		c := refFolders(t, map[string]string{"a.yaml": flux("1.2.0", side("old-a"))}, map[string]string{"a.yaml": flux("1.2.0", side("new-a"))})
		old, next := record(t, "before", "apps/cache", indexRepo, "cache", "1.2.0"), record(t, "after", "apps/cache", indexRepo, "cache", "1.2.0")
		c.hand(t, old, next)
		c.today(t)
		c.compared(t)
		c.rendered(t, "cache", old, "old-a", "new-a")
		c.rendered(t, "cache", next, "new-a", "old-a")
	})
	t.Run("chart swap", func(t *testing.T) {
		c := refFolders(t, map[string]string{"a.yaml": application("cache", "cache", "1.2.0", side("old-a"))},
			map[string]string{"a.yaml": application("cache", "store", "2.0.0", side("new-a"))})
		old, next := record(t, "before", "argocd/cache", indexRepo, "cache", "1.2.0"), record(t, "after", "argocd/cache", indexRepo, "store", "2.0.0")
		c.hand(t, old, next)
		c.today(t)
		report := c.compared(t)
		c.rendered(t, "cache", old, "old-a", "new-a")
		c.rendered(t, "cache", next, "new-a", "old-a")
		for _, want := range []string{"store", "1.2.0", "2.0.0"} {
			if !strings.Contains(report, want) {
				t.Errorf("want %q in\n%s", want, report)
			}
		}
	})
	t.Run("parent values of a dependency", func(t *testing.T) {
		values := func(word string) string { return "cache:\n  marker: " + word + "\n" }
		c := refFolders(t,
			map[string]string{"p/Chart.yaml": parent("1.2.0"), "p/values.yaml": values("old-a")},
			map[string]string{"p/Chart.yaml": parent("1.3.0"), "p/values.yaml": values("new-a")})
		old, next := record(t, "before", "platform/cache", indexRepo, "cache", "1.2.0"), record(t, "after", "platform/cache", indexRepo, "cache", "1.3.0")
		c.hand(t, old, next)
		c.today(t)
		c.compared(t)
		c.rendered(t, "platform", old, "old-a", "new-a")
		c.rendered(t, "platform", next, "new-a", "old-a")
	})
}

// three is a change of three releases, listed in another order after it.
func three(t *testing.T, edit func(after map[string]string)) (change, []string, [][2]locked) {
	t.Helper()
	names := []string{"alpha", "beta", "gamma"}
	source := "apiVersion: source.toolkit.fluxcd.io/v1\nkind: HelmRepository\nmetadata: {name: cache, namespace: apps}\nspec: {url: " + indexRepo + "}\n"
	before, after := map[string]string{"source.yaml": source}, map[string]string{"source.yaml": source}
	var pairs [][2]locked
	for i, name := range names {
		old, next := "1."+strconv.Itoa(i)+".0", "2."+strconv.Itoa(i)+".0"
		before[name+".yaml"] = helmRelease(name, "apps", "cache", old, marker("old-"+name))
		after[name+".yaml"] = helmRelease(name, "apps", "cache", next, marker("new-"+name))
		pairs = append(pairs, [2]locked{record(t, "before", "apps/"+name, indexRepo, "cache", old), record(t, "after", "apps/"+name, indexRepo, "cache", next)})
	}
	if edit != nil {
		edit(after)
	}
	c := refFolders(t, before, after)
	var all []locked
	for _, pair := range pairs {
		all = append(all, pair[0], pair[1])
	}
	c.hand(t, all...)
	return c, names, pairs
}

// Red: a second changed release ends the run.
func TestFetchRefSeveralPairs(t *testing.T) {
	t.Run("one result per pair", func(t *testing.T) {
		c, names, pairs := three(t, nil)
		c.today(t)
		report := c.compared(t)
		for i, name := range names {
			c.rendered(t, name, pairs[i][0], "old-"+name, "new-")
			c.rendered(t, name, pairs[i][1], "new-"+name, "old-")
			for _, want := range []string{name, pairs[i][0].Version, pairs[i][1].Version} {
				if !strings.Contains(report, want) {
					t.Errorf("want %q in\n%s", want, report)
				}
			}
		}
	})
	t.Run("same name in two namespaces", func(t *testing.T) {
		source := "apiVersion: source.toolkit.fluxcd.io/v1\nkind: HelmRepository\nmetadata: {name: cache, namespace: apps}\nspec: {url: " + indexRepo + "}\n"
		c := refFolders(t,
			map[string]string{"s.yaml": source, "a.yaml": helmRelease("cache", "one", "cache", "1.0.0", marker("old-one")), "b.yaml": helmRelease("cache", "two", "cache", "1.1.0", marker("old-two"))},
			map[string]string{"s.yaml": source, "a.yaml": helmRelease("cache", "two", "cache", "2.1.0", marker("new-two")), "b.yaml": helmRelease("cache", "one", "cache", "2.0.0", marker("new-one"))})
		records := []locked{
			record(t, "before", "one/cache", indexRepo, "cache", "1.0.0"), record(t, "after", "one/cache", indexRepo, "cache", "2.0.0"),
			record(t, "before", "two/cache", indexRepo, "cache", "1.1.0"), record(t, "after", "two/cache", indexRepo, "cache", "2.1.0"),
		}
		c.hand(t, records...)
		c.today(t)
		c.compared(t)
		for i, word := range []string{"old-one", "new-one", "old-two", "new-two"} {
			c.rendered(t, "cache", records[i], word)
		}
	})
	t.Run("one pair refused is named and the run is never 0", func(t *testing.T) {
		c, _, pairs := three(t, func(after map[string]string) {
			after["beta.yaml"] = strings.Replace(after["beta.yaml"], "  values:\n", "  valuesFrom: [{kind: Secret, name: hidden}]\n  values:\n", 1)
		})
		c.today(t)
		for _, failOn := range []string{"unknown", "blocked", "none"} {
			report, stderr, code := c.check(t, append(offline(c), "--fail-on", failOn)...)
			if code == 0 || code == 2 || !strings.Contains(report, "beta") || !strings.Contains(report, "Checks done:") {
				t.Errorf("--fail-on %s: exit %d\n%s\n%s", failOn, code, report, stderr)
			}
			c.noTraces(t, report, stderr)
		}
		c.rendered(t, "alpha", pairs[0][1], "new-alpha")
		c.rendered(t, "gamma", pairs[2][1], "new-gamma")
		if strings.Contains(c.read("helm.renders"), "beta ") {
			t.Error("the refused pair was rendered")
		}
	})
	t.Run("more than 8 pairs", func(t *testing.T) {
		before, after := map[string]string{}, map[string]string{}
		var records []locked
		for i := 0; i < 9; i++ {
			name := "app" + strconv.Itoa(i)
			before[name+".yaml"] = application(name, "cache", "1.0.0", marker("old"))
			after[name+".yaml"] = application(name, "cache", "2.0.0", marker("new"))
			records = append(records, record(t, "before", "argocd/"+name, indexRepo, "cache", "1.0.0"), record(t, "after", "argocd/"+name, indexRepo, "cache", "2.0.0"))
		}
		c := refFolders(t, before, after)
		c.hand(t, records...)
		c.today(t)
		report, stderr, code := c.check(t, append(offline(c), "--fail-on", "none")...)
		if code == 0 || code == 2 || !strings.Contains(report, "app8") {
			t.Errorf("exit %d\n%s\n%s", code, report, stderr)
		}
	})
}

// Red for the two acceptance cases: both sides of a kustomization are built
// from the before folder, and anything beside newTag ends the run.
func TestFetchRefKustomizeOwnTree(t *testing.T) {
	added := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: AFTERMARK}\n"
	listed := strings.Replace(kustomization, "  - deploy.yaml\n", "  - deploy.yaml\n  - added.yaml\n", 1)
	for name, one := range map[string]map[string]string{
		"newTag and an added resource": {"app/kustomization.yaml": listed + strings.Replace(imagesEntry, "1.0.0", "1.1.0", 1), "app/added.yaml": added},
		"added resource, no version":   {"app/kustomization.yaml": listed + imagesEntry, "app/added.yaml": added},
	} {
		t.Run(name, func(t *testing.T) {
			c := kustomizeFolders(t, nil)
			for file, text := range one {
				writeFile(t, filepath.Join(c.after, file), text, 0o600)
			}
			report, stderr, code := c.check(t, declared()...)
			if code != 11 || !strings.Contains(report, "Checks done:") {
				t.Fatalf("exit %d\n%s\n%s", code, report, stderr)
			}
			if !strings.Contains(c.read("kustomize.read"), "AFTERMARK") {
				t.Error("the after side was not built from the after folder")
			}
			c.noTraces(t, report, stderr)
		})
	}
}

// Green today and must stay green: what the after folder adds is checked as the
// before folder is, so it brings no chart, plugin, remote base or link.
func TestFetchRefKustomizeAfterSideGuards(t *testing.T) {
	base := kustomization + strings.Replace(imagesEntry, "1.0.0", "1.1.0", 1)
	for name, extra := range map[string]string{
		"helm chart":   "helmCharts:\n  - name: AFTERMARK\n    repo: https://charts.example.com/x\n",
		"generator":    "generators:\n  - AFTERMARK.yaml\n",
		"transformer":  "transformers:\n  - AFTERMARK.yaml\n",
		"remote base":  "components:\n  - https://example.com/AFTERMARK\n",
		"outside path": "components:\n  - ../../AFTERMARK\n",
	} {
		t.Run(name, func(t *testing.T) {
			c := kustomizeFolders(t, nil)
			writeFile(t, filepath.Join(c.after, "app/kustomization.yaml"), base+extra, 0o600)
			writeFile(t, filepath.Join(c.after, "app/AFTERMARK.yaml"), "kind: AFTERMARK\n", 0o600)
			report, stderr, code := c.check(t, declared()...)
			if code != 11 || !strings.Contains(report, "Nothing was compared") || strings.Contains(c.read("kustomize.read"), "AFTERMARK") {
				t.Errorf("exit %d\n%s\n%s", code, report, stderr)
			}
		})
	}
	t.Run("link added by the change", func(t *testing.T) {
		c := kustomizeFolders(t, nil)
		writeFile(t, filepath.Join(c.dir, "outside.yaml"), "kind: SUPERSECRET\n", 0o600)
		writeFile(t, filepath.Join(c.after, "app/kustomization.yaml"), strings.Replace(base, "  - deploy.yaml\n", "  - deploy.yaml\n  - link.yaml\n", 1), 0o600)
		if err := os.Symlink(filepath.Join(c.dir, "outside.yaml"), filepath.Join(c.after, "app/link.yaml")); err != nil {
			t.Fatal(err)
		}
		report, stderr, code := c.check(t, declared()...)
		if code != 11 || !strings.Contains(report, "Nothing was compared") || strings.Contains(c.read("kustomize.read"), "SUPERSECRET") {
			t.Errorf("exit %d\n%s\n%s", code, report, stderr)
		}
	})
}

// Red: there is no --old-chart and --new-chart. Both archives, or both chart
// folders, are handed in and the report says so.
func TestFetchRefHandedCharts(t *testing.T) {
	handed := func(t *testing.T) (change, []byte, []byte, string, string) {
		c := refFolders(t, map[string]string{"a.yaml": flux("1.2.0", marker("old-a"))}, map[string]string{"a.yaml": flux("1.3.0", marker("new-a"))})
		old, next := madeChart(t, "cache", "1.2.0"), madeChart(t, "cache", "1.3.0")
		oldFile, newFile := filepath.Join(c.dir, "old.tgz"), filepath.Join(c.dir, "new.tgz")
		writeFile(t, oldFile, string(old), 0o600)
		writeFile(t, newFile, string(next), 0o600)
		return c, old, next, oldFile, newFile
	}
	t.Run("archives", func(t *testing.T) {
		c, old, next, oldFile, newFile := handed(t)
		report, stderr, code := c.check(t, append(declared(), "--old-chart", oldFile, "--new-chart", newFile)...)
		if code != 11 || !strings.Contains(report, "Checks done:") {
			t.Fatalf("exit %d\n%s\n%s", code, report, stderr)
		}
		for _, want := range []string{"handed in", digestOf(old), digestOf(next)} {
			if !strings.Contains(report, want) {
				t.Errorf("want %q in\n%s", want, report)
			}
		}
		c.localOnly(t)
		c.noTraces(t, report, stderr)
	})
	t.Run("folders", func(t *testing.T) {
		c, _, _, _, _ := handed(t)
		var folders [2]string
		for i, version := range []string{"1.2.0", "1.3.0"} {
			folders[i] = filepath.Join(c.dir, "chart-"+version)
			for _, e := range chartEntries("cache", version) {
				writeFile(t, filepath.Join(folders[i], strings.TrimPrefix(e.name, "cache/")), e.body, 0o600)
			}
		}
		report, stderr, code := c.check(t, append(declared(), "--old-chart", folders[0], "--new-chart", folders[1])...)
		if code != 11 || !strings.Contains(report, "Checks done:") || !strings.Contains(report, "handed in") {
			t.Fatalf("exit %d\n%s\n%s", code, report, stderr)
		}
		c.localOnly(t)
	})
	t.Run("hostile archive", func(t *testing.T) {
		c, _, _, oldFile, newFile := handed(t)
		writeFile(t, newFile, string(packEntries(t, append(chartEntries("cache", "1.3.0"), entry{name: "../escaped", body: "x"}))), 0o600)
		c.unknown(t, "", append(declared(), "--old-chart", oldFile, "--new-chart", newFile)...)
		if c.helmRan() {
			t.Error("helm ran")
		}
	})
	t.Run("link in a folder", func(t *testing.T) {
		c, _, _, oldFile, _ := handed(t)
		folder := filepath.Join(c.dir, "linked")
		writeFile(t, filepath.Join(folder, "Chart.yaml"), "apiVersion: v2\nname: cache\nversion: 1.3.0\n", 0o600)
		if err := os.Symlink("/etc/hostname", filepath.Join(folder, "values.yaml")); err != nil {
			t.Fatal(err)
		}
		c.unknown(t, "", append(declared(), "--old-chart", oldFile, "--new-chart", folder)...)
		if c.helmRan() {
			t.Error("helm ran")
		}
	})
	t.Run("one of the two", func(t *testing.T) {
		c, _, _, oldFile, _ := handed(t)
		report, note, code := c.check(t, append(declared(), "--old-chart", oldFile)...)
		if code != 2 || report != "" || !strings.Contains(note, "--new-chart") || c.helmRan() {
			t.Errorf("exit %d %q %q", code, report, note)
		}
	})
}

// Red: there is no "compare fetch". An address of this machine or of a private
// network is refused before any connection, and nothing is written.
func TestFetchRefCommandRefusesPrivateSources(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var connections atomic.Int32
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			_ = connection.Close()
		}
	}()
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	for name, address := range map[string]string{
		"loopback":            "https://127.0.0.1:" + port + "/x",
		"localhost":           "https://localhost:" + port + "/x",
		"loopback IPv6":       "https://[::1]:" + port + "/x",
		"cloud metadata":      "https://169.254.169.254/x",
		"private 10":          "https://10.0.0.1/x",
		"cluster service":     "https://charts.apps.svc/x",
		"user and password":   "https://u:SUPERSECRET@charts.example.com/x",
		"query":               "https://charts.example.com/x?token=SUPERSECRET",
		"plain http":          "http://charts.example.com/x",
		"port on a host name": "https://charts.example.com:8443/x",
	} {
		t.Run(name, func(t *testing.T) {
			files := func(version string) map[string]string {
				return map[string]string{"a.yaml": strings.Replace(flux(version, marker("a")), indexRepo, address, 1)}
			}
			c := refFolders(t, files("1.2.0"), files("1.3.0"))
			c.refusesFetch(t, "--allow-source", address)
			if n := connections.Load(); n != 0 {
				t.Errorf("%d connections", n)
			}
		})
	}
}

// Red: there is no "compare fetch". The pull request may not name a source the
// before folder does not, and a source that asks for a credential is refused.
// The before side of these is refused too, so nothing has to be asked.
func TestFetchRefCommandRefusesSources(t *testing.T) {
	secret := strings.Replace(flux("1.2.0", marker("a")), "spec: {url: "+indexRepo+"}", "spec: {url: "+indexRepo+", secretRef: {name: SUPERSECRET}}", 1)
	for name, one := range map[string][2]string{
		"new source in after": {
			strings.Replace(flux("1.2.0", marker("a")), indexRepo, "https://10.0.0.1/x", 1),
			strings.Replace(flux("1.3.0", marker("a")), indexRepo, "https://other.example.com/x", 1),
		},
		"secretRef": {secret, strings.Replace(secret, `"1.2.0"`, `"1.3.0"`, 1)},
	} {
		t.Run(name, func(t *testing.T) {
			c := refFolders(t, map[string]string{"a.yaml": one[0]}, map[string]string{"a.yaml": one[1]})
			c.refusesFetch(t)
		})
	}
}

// refusesFetch wants "compare fetch" to be a command that refuses these folders.
func (c change) refusesFetch(t *testing.T, more ...string) {
	t.Helper()
	t.Setenv("PATH", filepath.Join(c.dir, "path")+string(os.PathListSeparator)+os.Getenv("PATH"))
	var stdout, stderr bytes.Buffer
	args := append([]string{"compare", "fetch", "--before", c.before, "--after", c.after, "--charts", c.chartsDir()}, more...)
	code := run(context.Background(), args, &stdout, &stderr)
	out := stdout.String() + stderr.String()
	if code == 0 || strings.Contains(out, "arguments not accepted") || strings.Contains(out, "SUPERSECRET") || !strings.Contains(out, "refused") {
		t.Errorf("exit %d\n%s", code, out)
	}
	if found, _ := filepath.Glob(filepath.Join(c.chartsDir(), "*.tgz")); len(found) != 0 || c.helmRan() {
		t.Errorf("written %v, helm ran: %v", found, c.helmRan())
	}
}
