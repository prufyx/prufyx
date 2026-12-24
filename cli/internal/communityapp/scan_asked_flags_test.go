// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/projectcheck"
	"github.com/prufyx/prufyx/cli/internal/scanlisted"
)

var (
	askedVersionRE = regexp.MustCompile(`--(from|to) ([a-z0-9-]+)=(<[^>]*>|VERSION|X\.Y\.Z)`)
	askedCommandRE = regexp.MustCompile(`prufyx (catalog cncf|check cncf|check project)((?: --project [a-z0-9-]+| --[a-z-]+)*)`)
)

// jsonStrings collects every string of a decoded JSON value.
func jsonStrings(value any, out *[]string) {
	switch typed := value.(type) {
	case string:
		*out = append(*out, typed)
	case map[string]any:
		for _, child := range typed {
			jsonStrings(child, out)
		}
	case []any:
		for _, child := range typed {
			jsonStrings(child, out)
		}
	}
}

// Whatever a scan report asks for, the program takes: for every project the
// program can name, each version flag and each command a sentence of the report
// asks for is run, and none of them is refused (exit 2).
func TestScanTakesWhatItAsksFor(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())

	catalog, err := cncfcheck.LoadScanCatalog()
	if err != nil {
		t.Fatal(err)
	}
	checks, err := projectcheck.Projects()
	if err != nil {
		t.Fatal(err)
	}
	names := slices.Concat(catalog.Projects(), checks, scanlisted.ReadmeOnly())
	objects := map[string]string{}
	for _, project := range customresources.Projects() {
		names = append(names, project.Slug)
		group, kind := project.Groups[0], "Sample"
		if len(group.Kinds) > 0 {
			kind = group.Kinds[0]
		}
		objects[project.Slug] = "---\napiVersion: " + group.Name + "/v1\nkind: " + kind + "\nmetadata: {name: a, namespace: b}\n"
	}
	sort.Strings(names)
	names = slices.Compact(names)

	var mu sync.Mutex
	ran := map[string]string{}
	// run executes one command once and returns its standard output.
	run := func(command []string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), command, &stdout, &stderr, "test")
		return code, stdout.String(), stderr.String()
	}
	accept := func(slug string, command []string) {
		key := strings.Join(command, " ")
		mu.Lock()
		_, done := ran[key]
		ran[key] = slug
		mu.Unlock()
		if done {
			return
		}
		if code, _, stderr := run(command); code == ExitUsage {
			t.Errorf("%s: the asked command %q is refused: %s", slug, key, strings.TrimSpace(stderr))
		}
	}

	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	for _, slug := range names {
		path := filepath.Join(t.TempDir(), "in.yaml")
		manifest := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n" + objects[slug]
		if err := os.WriteFile(path, []byte(manifest), 0o600); err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			for _, flags := range [][]string{
				{"--to", slug + "=1.3.0"},
				{"--from", slug + "=1.2.0", "--to", slug + "=1.3.0"},
				{"--from", slug + "=1.2.0", "--to", "kubernetes=1.35.0"},
				{"--to", "kubernetes=1.35.0"},
			} {
				base := append([]string{"scan", path, "--format", "json"}, flags...)
				code, stdout, stderr := run(base)
				if code == ExitUsage {
					t.Errorf("%s: %v is refused: %s", slug, flags, strings.TrimSpace(stderr))
					continue
				}
				var report any
				if err := json.Unmarshal([]byte(stdout), &report); err != nil {
					t.Errorf("%s: %v: exit %d, no JSON report: %s", slug, flags, code, strings.TrimSpace(stderr))
					continue
				}
				var texts []string
				jsonStrings(report, &texts)
				for _, text := range texts {
					for _, match := range askedCommandRE.FindAllStringSubmatch(text, -1) {
						accept(slug, append(strings.Fields(match[1]), strings.Fields(match[2])...))
					}
					asked := askedVersionRE.FindAllStringSubmatch(text, -1)
					if len(asked) == 0 {
						continue
					}
					next := slices.Clone(base)
					for _, match := range asked {
						flag, component, version := "--"+match[1], match[2], "1.2.0"
						if flag == "--to" {
							version = "1.3.0"
						}
						if component == "kubernetes" {
							version = map[string]string{"--from": "1.34.0", "--to": "1.35.0"}[flag]
						}
						given := false
						for i := 1; i < len(next); i++ {
							given = given || next[i-1] == flag && strings.HasPrefix(next[i], component+"=")
						}
						if !given {
							next = append(next, flag, component+"="+version)
						}
					}
					accept(slug, next)
				}
			}
		}()
	}
	wg.Wait()
}
