// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

// The row rule of a bot gatePaths approval of the repository authority file. A
// bot approval is valid for the file only when the head APPENDS rows to the
// BASE's file:
//
//   - the base file is strictly valid (an absent file is the empty set) and so
//     is the head's, in canonical bytes, rows ascending, one plain GitHub URL a row;
//   - every base row is in the head byte for byte (nothing replaced or removed);
//   - every new row names a slug that is an UNBOUND entry of the BASE pin and that
//     the BASE landscape does not list, so a row can never repoint a bound
//     repository nor take over the repository of a project the landscape names
//     (both stay the owner's: a bound repository changes only by the owner's
//     two-step replacement, and a landscape repository only by an owner-signed
//     row);
//   - every new row's source is on the list pinned in code (botAuthorityRowSource);
//   - no new row names a repository that a base row, a bound entry of the base
//     pin or a project of the base landscape names, nor one that another new
//     row names;
//   - at least one and at most botAuthorityRowsCap new rows.
//
// Everything is read from the base tree and the head's file only; the head's
// pin and landscape are never consulted. Any other change of the file needs the
// owner key, as before.

// botAuthorityRowSource is the source token of the import catalogue of the
// intake. The token is provenance only; the gate does not fetch the record.
const botAuthorityRowSource = "import-catalogue"

// botAuthoritySources is the list of source tokens a bot row may carry, pinned
// here in code: a token is added by a core change signed by the owner. The
// other list, the tokens the gate knows with their rules, is
// authorityKnownSources; a token a bot row may carry is also one the gate knows.
var botAuthoritySources = []string{botAuthorityRowSource}

// botAuthoritySourceAllowed reports whether a bot row may carry the source.
func botAuthoritySourceAllowed(source string) bool {
	_, known := authorityKnownSources[source]
	return known && slices.Contains(botAuthoritySources, source)
}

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

// botAuthorityRowsRule reports why a change of the authority file from base to
// head is not an append of rows a bot approval may cover; it returns the rows
// the change appends when it is one.
func botAuthorityRowsRule(base, head Tree) ([]authorityRow, error) {
	baseRaw, err := base.ReadOptional(RepositoryAuthorityPath, MaxFileBytes)
	if err != nil {
		return nil, fmt.Errorf("the base authority file is unreadable: %s", logSafe(err.Error()))
	}
	headRaw, err := head.ReadOptional(RepositoryAuthorityPath, MaxFileBytes)
	if err != nil {
		return nil, fmt.Errorf("the head authority file is unreadable: %s", logSafe(err.Error()))
	}
	var baseRows []authorityRow
	baseRepos := map[string]extract.RepoRef{}
	if baseRaw != nil {
		if baseRows, baseRepos, err = authorityRowsOf(baseRaw); err != nil {
			return nil, fmt.Errorf("the base authority file is not valid, so no row may be appended: %s", logSafe(err.Error()))
		}
	}
	inBase := make(map[string]authorityRow, len(baseRows))
	for _, r := range baseRows {
		inBase[r.Slug] = r
	}
	if headRaw == nil {
		if len(baseRows) > 0 {
			return nil, fmt.Errorf("row %s is removed by the change (the file is deleted)", logSafe(baseRows[0].Slug))
		}
		return nil, errors.New("the change appends no row")
	}
	headRows, headRepos, err := authorityRowsOf(headRaw)
	if err != nil {
		return nil, fmt.Errorf("the head authority file is not valid: %s", logSafe(err.Error()))
	}
	inHead := make(map[string]authorityRow, len(headRows))
	for _, r := range headRows {
		inHead[r.Slug] = r
	}
	for _, r := range baseRows {
		h, ok := inHead[r.Slug]
		switch {
		case !ok:
			return nil, fmt.Errorf("row %s is removed by the change", logSafe(r.Slug))
		case h != r:
			return nil, fmt.Errorf("row %s is replaced by the change", logSafe(r.Slug))
		}
	}
	var added []authorityRow
	for _, r := range headRows {
		if _, ok := inBase[r.Slug]; !ok {
			added = append(added, r)
		}
	}
	if len(added) == 0 {
		return nil, errors.New("the change appends no row")
	}
	if len(added) > botAuthorityRowsCap {
		return nil, fmt.Errorf("the change appends %d rows, more than the cap of %d a bot approval covers", len(added), botAuthorityRowsCap)
	}
	pin, err := basePinEntries(base)
	if err != nil {
		return nil, err
	}
	resolved, listed, err := landscapeRepositories(base)
	if err != nil {
		return nil, fmt.Errorf("the base landscape is not readable, so no row may be appended: %s", logSafe(err.Error()))
	}
	// Who names a repository already, by its normalised key: a base row, a
	// bound entry of the base pin, or a slug the base landscape resolves to it.
	// A repository the landscape names for one project is that project's: a
	// bot row may not point a second one at it.
	named, err := authorityNamed(baseRepos, pin, resolved)
	if err != nil {
		return nil, err
	}
	newRows := map[string]string{}
	for _, r := range added {
		slug := logSafe(r.Slug)
		if err := authorityRowScope(r.Slug, pin, resolved, listed); err != nil {
			return nil, err
		}
		if !botAuthoritySourceAllowed(r.Source) {
			return nil, fmt.Errorf("slug %s: the source %q is not on the list of sources a bot row may carry", slug, logSafe(r.Source))
		}
		key := headRepos[r.Slug].Key
		if who, ok := named[key]; ok {
			return nil, fmt.Errorf("slug %s: the repository %s is already named by %s", slug, logSafe(key), logSafe(who))
		}
		if other, ok := newRows[key]; ok {
			return nil, fmt.Errorf("the repository %s is named by more than one new row (%s and %s)", logSafe(key), logSafe(other), slug)
		}
		newRows[key] = slug
	}
	return added, nil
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

// authorityRowScope is the row scope (C1) of an appended row: the slug is an
// unbound entry of the base pin that the base landscape does not list.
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

// botAuthorityAppendedDetail words the rows a bot approval appended for the gate
// output: each slug with its repository.
func botAuthorityAppendedDetail(rows []authorityRow) string {
	parts := make([]string, 0, len(rows))
	for _, r := range rows {
		parts = append(parts, logSafe(r.Slug)+" ("+logSafe(r.RepositoryURL)+")")
	}
	return "; rows appended: " + strings.Join(parts, ", ")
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
