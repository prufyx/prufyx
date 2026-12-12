// SPDX-License-Identifier: AGPL-3.0-only

package coveragescorecard

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

const (
	maxInput        = 32 << 20
	dataDir         = "cli/internal/maintainer/coveragereport/data/"
	applicabilityFN = dataDir + "family-applicability.json"
	declaredFN      = dataDir + "declared-unknown.json"
	landscapeFN     = "cli/internal/cncfcheck/data/landscape-projects.json"
)

func readFile(root, rel string, optional bool) ([]byte, error) {
	f, err := os.Open(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		if optional && errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxInput+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxInput {
		return nil, fmt.Errorf("%s exceeds %d bytes", rel, maxInput)
	}
	return raw, nil
}

// FromTree reads the public inputs of a repository checkout at root, the same
// data the README coverage block is rendered from, and returns the scorecard
// input. It reads files only: no clock, no network, no write.
func FromTree(root string, asOf time.Time) (Input, error) {
	counts, err := knowledgegate.ReadmeCounts(root)
	if err != nil {
		return Input{}, fmt.Errorf("report: %w", err)
	}
	var doc struct {
		Schema string                `json:"schema"`
		Report coveragereport.Report `json:"report"`
	}
	if err := json.Unmarshal(counts, &doc); err != nil {
		return Input{}, fmt.Errorf("%w: counts document: %v", ErrInvalid, err)
	}
	if doc.Schema != coveragereport.READMECountsSchema {
		return Input{}, fmt.Errorf("%w: unknown counts schema %q", ErrInvalid, doc.Schema)
	}
	in := Input{Report: doc.Report, AsOf: asOf, Snapshot: map[string]string{}, PathPolicy: map[string]bool{}}

	linesRaw, err := readFile(root, coveragereport.PinnedLinesPath, false)
	if err != nil {
		return Input{}, err
	}
	lines, err := coveragereport.ParseLines(linesRaw)
	if err != nil {
		return Input{}, err
	}
	components := map[string]string{} // slug -> component named by the snapshot
	for slug, p := range lines.Projects {
		if p.CapturedOn != "" {
			in.Snapshot[slug] = p.CapturedOn
		}
		if p.Component != "" {
			components[slug] = p.Component
		}
	}
	addRaw, err := readFile(root, coveragereport.PinnedAdditionsPath, true)
	if err != nil {
		return Input{}, err
	}
	additions, err := coveragereport.ParseAdditions(addRaw)
	if err != nil {
		return Input{}, err
	}
	for slug, e := range additions.Additions {
		in.Snapshot[slug] = e.CapturedOn
		if e.Component != "" {
			components[slug] = e.Component
		}
	}

	appRaw, err := readFile(root, applicabilityFN, false)
	if err != nil {
		return Input{}, err
	}
	if in.Applicability, err = coveragereport.ParseApplicability(appRaw); err != nil {
		return Input{}, err
	}
	declRaw, err := readFile(root, declaredFN, false)
	if err != nil {
		return Input{}, err
	}
	if in.Declared, err = coveragereport.ParseDeclared(declRaw); err != nil {
		return Input{}, err
	}

	landRaw, err := readFile(root, landscapeFN, false)
	if err != nil {
		return Input{}, err
	}
	var land struct {
		Projects []struct {
			Slug          string `json:"slug"`
			RepositoryURL string `json:"repositoryURL"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(landRaw, &land); err != nil {
		return Input{}, fmt.Errorf("%w: catalogue: %v", ErrInvalid, err)
	}
	for _, p := range land.Projects {
		in.Catalog = append(in.Catalog, p.Slug)
		if _, ok := components[p.Slug]; !ok {
			if c := githubComponent(p.RepositoryURL); c != "" {
				components[p.Slug] = c
			}
		}
	}
	// A current reviewed path-policy record, read through the same pack API
	// that scans use, at the as-of date.
	for slug, component := range components {
		st, err := cncfcheck.PathPolicyFor(component, asOf)
		if err != nil {
			return Input{}, fmt.Errorf("path policy: %w", err)
		}
		if st.Policy() != nil {
			in.PathPolicy[slug] = true
		}
	}
	return in, nil
}

// githubComponent maps https://github.com/org/repo to pkg:github/org/repo, or
// "" for any other shape (no component is guessed).
func githubComponent(url string) string {
	rest, ok := strings.CutPrefix(url, "https://github.com/")
	if !ok {
		return ""
	}
	parts := strings.Split(strings.TrimSuffix(rest, "/"), "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	return "pkg:github/" + strings.ToLower(parts[0]) + "/" + strings.ToLower(parts[1])
}
