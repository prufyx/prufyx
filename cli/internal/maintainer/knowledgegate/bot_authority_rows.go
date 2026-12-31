// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"encoding/json"
	"fmt"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

// What the row rules of the repository authority file read (registry_source_rows.go).
// Every change of the file needs the owner key; no bot key signs one.

// authorityRowsOf strictly parses an authority file into its rows in file order
// and the repository each names.
func authorityRowsOf(raw []byte) ([]authorityRow, map[string]extract.RepoRef, error) {
	repos, err := parseRepositoryAuthority(raw)
	if err != nil {
		return nil, nil, err
	}
	var doc authorityDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, nil, err
	}
	return doc.Rows, repos, nil
}

// authorityNamed maps the normalised key of every repository the base names to
// who names it: a base row, a bound entry of the base pin, or a slug the base
// landscape resolves to it (a base row wins, then the pin, then the landscape).
func authorityNamed(baseRepos map[string]extract.RepoRef, pin map[string]coveragereport.ProjectLines, resolved map[string]extract.RepoRef) (map[string]string, error) {
	named := map[string]string{}
	for slug, repo := range baseRepos {
		named[repo.Key] = "the base row of " + slug
	}
	for slug, p := range pin {
		if p.Repository == "" {
			continue
		}
		repo, err := extract.ParseRepo("github.com/" + p.Repository)
		if err != nil {
			return nil, fmt.Errorf("the bound base pin entry of %s names no GitHub repository: %s", logSafe(slug), logSafe(err.Error()))
		}
		if _, ok := named[repo.Key]; !ok {
			named[repo.Key] = "the bound base pin entry of " + slug
		}
	}
	for slug, repo := range resolved {
		if _, ok := named[repo.Key]; !ok {
			named[repo.Key] = "the base landscape row of " + slug
		}
	}
	return named, nil
}

// authorityRowScope is the row scope of an appended row: the slug is an unbound
// entry of the base pin that the base landscape does not list.
func authorityRowScope(slug string, pin map[string]coveragereport.ProjectLines, resolved map[string]extract.RepoRef, listed map[string]bool) error {
	p, held := pin[slug]
	name := logSafe(slug)
	switch {
	case held && p.Repository != "":
		return fmt.Errorf("slug %s is bound in the base pin, so its row is the owner's to replace", name)
	case !held:
		return fmt.Errorf("slug %s is not an entry of the base pin, so only the owner may name its repository", name)
	case resolved[slug].Key != "":
		return fmt.Errorf("slug %s is resolved by the base landscape, so only the owner may name another repository", name)
	case listed[slug]:
		return fmt.Errorf("slug %s is listed in the base landscape without one GitHub repository, so only the owner may name its repository", name)
	}
	return nil
}

// basePinEntries is the entries of the BASE pin by slug. An absent pin is the
// empty set; a pin that does not parse refuses.
func basePinEntries(base Tree) (map[string]coveragereport.ProjectLines, error) {
	raw, err := base.ReadOptional(coveragereport.PinnedLinesPath, MaxFileBytes)
	if err != nil {
		return nil, fmt.Errorf("the base pin is unreadable: %s", logSafe(err.Error()))
	}
	if raw == nil {
		return map[string]coveragereport.ProjectLines{}, nil
	}
	f, err := coveragereport.ParseLines(raw)
	if err != nil {
		return nil, fmt.Errorf("the base pin is not valid, so its entries cannot be told: %s", logSafe(err.Error()))
	}
	return f.Projects, nil
}
