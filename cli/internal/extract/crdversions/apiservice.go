// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"bytes"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// An aggregated API server serves a group without any
// CustomResourceDefinition: a release that registers an APIService for the
// group may serve it still. The test is textual and errs toward withholding:
// any manifest, template or Go source of the tree that holds both the word
// APIService and the group name counts, wherever it lies.
var apiServiceSuffixes = []string{".yaml", ".yml", ".json", ".go", ".tpl", ".tmpl", ".gotmpl", ".jsonnet", ".libsonnet", ".cue", ".j2"}

// mentionsAPIService reports whether a file of the tree at commit holds both
// APIService and group. A tree or file that cannot be read is an error.
func mentionsAPIService(r extract.PinnedReader, repo extract.RepoRef, commit, group string) (bool, error) {
	dirs := []string{""}
	for len(dirs) > 0 {
		dir := dirs[0]
		dirs = dirs[1:]
		entries, err := r.List(repo, commit, dir)
		if err != nil {
			return false, err
		}
		for _, e := range entries {
			if e.Type == "tree" {
				dirs = append(dirs, e.Path)
				continue
			}
			if e.Type != "blob" || e.Mode == "120000" || !hasSuffixOf(e.Path, apiServiceSuffixes) {
				continue
			}
			raw, err := r.Read(repo, commit, e.Path)
			if err != nil {
				return false, err
			}
			if bytes.Contains(raw, []byte("APIService")) && bytes.Contains(raw, []byte(group)) {
				return true, nil
			}
		}
	}
	return false, nil
}

func hasSuffixOf(path string, suffixes []string) bool {
	for _, s := range suffixes {
		if strings.HasSuffix(strings.ToLower(path), s) {
			return true
		}
	}
	return false
}
