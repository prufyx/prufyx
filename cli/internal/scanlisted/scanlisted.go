// SPDX-License-Identifier: AGPL-3.0-only

// Package scanlisted answers one question for the scan command: does Prufyx
// list this project name? A name that is listed but that scan has no knowledge
// for is reported as not checked; a name in none of the lists is a typing error
// or an unknown project and stays refused.
//
// The answer is one lookup over lists that are all compiled in:
//
//  1. the catalogue of the landscape projects, and the community projects of
//     the catalogue;
//  2. the projects of the custom-resource table;
//  3. the projects of the project-check registry;
//  4. the projects of the README coverage table that none of the lists above
//     holds. This list is generated from the coverage data that makes the
//     table (Render; `go test ./internal/scanlisted -run
//     TestGeneratedListIsCurrent -update` rewrites the file, and the same
//     test fails when it is stale); no project name is written in code.
package scanlisted

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"sync"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/projectcheck"
)

// Schema identifies the generated list.
const Schema = "prufyx.io/scan-listed-projects/v1"

// Paths of the generated list and of the data it is generated from, relative to
// the root of the CLI module.
const (
	DataPath   = "internal/scanlisted/data/readme-projects.json"
	SourcePath = "internal/maintainer/coveragereport/data/coverage-lines.json"
)

//go:embed data/readme-projects.json
var embedded []byte

var slugRE = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

type listFile struct {
	Schema   string   `json:"schema"`
	Source   string   `json:"source"`
	Projects []string `json:"projects"`
}

// parse strictly decodes a generated list: a known schema, this source, and
// slugs that are sorted, unique and well formed.
func parse(raw []byte) ([]string, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var file listFile
	if err := decoder.Decode(&file); err != nil {
		return nil, fmt.Errorf("scan listed projects: %w", err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("scan listed projects: trailing data")
	}
	if file.Schema != Schema || file.Source != "cli/"+SourcePath {
		return nil, errors.New("scan listed projects: unknown schema or source")
	}
	for i, slug := range file.Projects {
		if !slugRE.MatchString(slug) || i > 0 && file.Projects[i-1] >= slug {
			return nil, errors.New("scan listed projects: slugs are not well formed, sorted and unique")
		}
	}
	return file.Projects, nil
}

var (
	readmeOnce sync.Once
	readmeSet  map[string]bool

	catalogOnce sync.Once
	catalog     *cncfcheck.ScanCatalog

	checkOnce sync.Once
	checkSet  map[string]bool
)

// readme is the set of the generated list. A list that cannot be read is empty:
// fewer names are listed, never more.
func readme() map[string]bool {
	readmeOnce.Do(func() {
		readmeSet = map[string]bool{}
		projects, err := parse(embedded)
		if err != nil {
			return
		}
		for _, slug := range projects {
			readmeSet[slug] = true
		}
	})
	return readmeSet
}

// ReadmeOnly lists the projects of the generated list, sorted. It is the list
// of the README table projects that no other source holds.
func ReadmeOnly() []string {
	out := make([]string, 0, len(readme()))
	for slug := range readme() {
		out = append(out, slug)
	}
	sort.Strings(out)
	return out
}

// HasProjectCheck reports whether the project has a separate `check project`
// route.
func HasProjectCheck(slug string) bool {
	checkOnce.Do(func() {
		checkSet = map[string]bool{}
		projects, err := projectcheck.Projects()
		if err != nil {
			return
		}
		for _, project := range projects {
			checkSet[project] = true
		}
	})
	return checkSet[slug]
}

// Base reports whether one of the lists other than the generated one holds the
// name: the catalogue, the custom-resource table or the project-check registry.
func Base(slug string) bool {
	if slug == "" {
		return false
	}
	catalogOnce.Do(func() {
		if loaded, err := cncfcheck.LoadScanCatalog(); err == nil {
			catalog = loaded
		}
	})
	if catalog != nil {
		if _, ok := catalog.Component(slug); ok {
			return true
		}
	}
	if _, ok := customresources.ProjectFor(slug); ok {
		return true
	}
	return HasProjectCheck(slug)
}

// Listed reports whether Prufyx lists the name.
func Listed(slug string) bool {
	return slug != "" && (Base(slug) || readme()[slug])
}

// Render generates the list from the projects of the README coverage table: the
// projects that Base does not hold, sorted, as the file the scan command
// embeds. The output is indented, has a stable order and ends with one newline.
func Render(table []string) ([]byte, error) {
	seen := map[string]bool{}
	var projects []string
	for _, slug := range table {
		if !slugRE.MatchString(slug) {
			return nil, fmt.Errorf("scan listed projects: %q is not a project slug", slug)
		}
		if seen[slug] {
			continue
		}
		seen[slug] = true
		if !Base(slug) {
			projects = append(projects, slug)
		}
	}
	sort.Strings(projects)
	if projects == nil {
		projects = []string{}
	}
	out, err := json.MarshalIndent(listFile{Schema: Schema, Source: "cli/" + SourcePath, Projects: projects}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// Check reports whether raw is the list Render generates from the table.
func Check(raw []byte, table []string) error {
	if _, err := parse(raw); err != nil {
		return err
	}
	want, err := Render(table)
	if err != nil {
		return err
	}
	if !bytes.Equal(raw, want) {
		return errors.New("scan listed projects: the list is stale (regenerate it: go test ./internal/scanlisted -run TestGeneratedListIsCurrent -update)")
	}
	return nil
}

// EmbeddedList returns the bytes of the embedded list.
func EmbeddedList() []byte { return append([]byte(nil), embedded...) }
