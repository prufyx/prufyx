// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

// The repository authority: a base file that names, per project, the one GitHub
// repository its release list is read from. It is read from the BASE tree
// only, ahead of the landscape row, and it is a gate file: an approval of
// subject gatePaths covers its change, the owner's for every change and a
// bot's for an append of rows only (botAuthorityRowsRule).
const (
	// RepositoryAuthorityPath is the authority file.
	RepositoryAuthorityPath = "cli/internal/maintainer/coveragereport/data/repository-authority.json"
	// RepositoryAuthoritySchema is its schema.
	RepositoryAuthoritySchema = "prufyx.io/repository-authority/v1"

	maxAuthorityRows = 8192
)

var (
	authoritySourceRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	authorityDigestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// authorityRow is one row: the project, its repository and where the row was
// taken from (provenance only; the gate does not fetch the source).
type authorityRow struct {
	Slug          string `json:"slug"`
	RepositoryURL string `json:"repositoryURL"`
	Source        string `json:"source"`
	SourceDigest  string `json:"sourceDigest"`
}

type authorityDoc struct {
	Schema string         `json:"schema"`
	Rows   []authorityRow `json:"rows"`
}

// pinRepo is the repository a project is read from, and where it came from.
type pinRepo struct {
	extract.RepoRef
	// authority is set when the repository is the row of the authority file.
	authority bool
	// landscape is set when the landscape has a valid row for the project.
	landscape bool
}

// short is the form a pinned entry's repository member holds: "owner/repo".
func (r pinRepo) short() string { return strings.TrimPrefix(r.Key, "github.com/") }

// parseRepositoryAuthority strictly decodes the authority file: the schema, the
// rows in ascending slug order (so one row per slug), each row a valid slug, one
// plain GitHub repository URL, a source token and a source digest, and the
// canonical bytes of the file. Any violation refuses the whole file.
func parseRepositoryAuthority(raw []byte) (map[string]extract.RepoRef, error) {
	fail := func(format string, args ...any) (map[string]extract.RepoRef, error) {
		return nil, fmt.Errorf("repository authority: "+format, args...)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var doc authorityDoc
	if err := dec.Decode(&doc); err != nil {
		return fail("%s", logSafe(err.Error()))
	}
	if _, err := dec.Token(); err != io.EOF {
		return fail("trailing data")
	}
	if doc.Schema != RepositoryAuthoritySchema {
		return fail("unknown schema")
	}
	if doc.Rows == nil || len(doc.Rows) > maxAuthorityRows {
		return fail("rows must be a list of at most %d", maxAuthorityRows)
	}
	out := make(map[string]extract.RepoRef, len(doc.Rows))
	for i, row := range doc.Rows {
		slug := logSafe(row.Slug)
		if !coveragereport.ValidSlug(row.Slug) {
			return fail("row %d: bad slug %q", i, slug)
		}
		if i > 0 && doc.Rows[i-1].Slug == row.Slug {
			return fail("%s: listed more than once", slug)
		}
		if i > 0 && doc.Rows[i-1].Slug > row.Slug {
			return fail("%s: rows are not in ascending order", slug)
		}
		m := pinRepoURLRE.FindStringSubmatch(row.RepositoryURL)
		if m == nil || strings.HasSuffix(m[1], ".git") {
			return fail("%s: %q is not one plain GitHub repository URL", slug, logSafe(row.RepositoryURL))
		}
		repo, err := extract.ParseRepo("github.com/" + m[1])
		if err != nil {
			return fail("%s: %v", slug, err)
		}
		if !authoritySourceRE.MatchString(row.Source) {
			return fail("%s: the source is not a token", slug)
		}
		if !authorityDigestRE.MatchString(row.SourceDigest) {
			return fail("%s: the source digest is not sha256:<64 hex>", slug)
		}
		out[row.Slug] = repo
	}
	canonical, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fail("%v", err)
	}
	if !bytes.Equal(append(canonical, '\n'), raw) {
		return fail("the file is not in canonical form")
	}
	return out, nil
}

// readRepositoryAuthority reads and parses the tree's authority file. A missing
// file is the empty set; a file that is present and not valid is an error.
func readRepositoryAuthority(t Tree) (map[string]extract.RepoRef, error) {
	raw, err := t.ReadOptional(RepositoryAuthorityPath, MaxFileBytes)
	if err != nil {
		return nil, fmt.Errorf("repository authority: %w", err)
	}
	if raw == nil {
		return map[string]extract.RepoRef{}, nil
	}
	return parseRepositoryAuthority(raw)
}

// authorityFileValid holds a changed authority file of the head to the rules of
// the file: a head that brings a file the next gate run could not read would
// stop every later re-pin. An unchanged file is not read here.
func authorityFileValid(base, head Tree) error {
	baseRaw, err := base.ReadOptional(RepositoryAuthorityPath, MaxFileBytes)
	if err != nil {
		return fmt.Errorf("the base branch's repository authority file is unreadable: %w", err)
	}
	headRaw, err := head.ReadOptional(RepositoryAuthorityPath, MaxFileBytes)
	if err != nil {
		return fmt.Errorf("the change's repository authority file is unreadable: %w", err)
	}
	if bytes.Equal(baseRaw, headRaw) || headRaw == nil {
		return nil
	}
	if _, err := parseRepositoryAuthority(headRaw); err != nil {
		return fmt.Errorf("the change's file is invalid: %w", err)
	}
	return nil
}

// judgeBinding holds the repository member of a project the re-pin reads (one
// whose capture date moves later, or that is added) to the base's resolution of
// its repository, repos. It reports whether the head REPLACES a bound repository:
// then its entry must be the fresh reading of the new one (the caller holds it).
//
//   - Bound base entry, same repository in the head: the base must still name
//     that repository, else "repository changed" (never re-read silently).
//   - Bound base entry, none in the head: refused. Another one in the head: a
//     replacement, allowed only when the BASE authority file has a row for the
//     project and it names that repository (a landscape row or a row only in the
//     head authorises nothing).
//   - Unbound base entry or an added project: the head carries the repository the
//     base names, or none. A project whose repository the base names by an
//     authority row must carry it (new data is bound from the start); one named by
//     the landscape row alone may leave it out, as every entry did before the
//     member existed.
//   - A graduation (graduate: an entry of the base additions file the change
//     moves into the snapshot): the base names one repository for it, a row of
//     its authority file or its landscape row (the project is known already, so
//     a row alone is enough), and the head carries it. It may leave it out to
//     no more than a bound entry can.
func judgeBinding(slug string, was map[string]coveragereport.ProjectLines, hp coveragereport.ProjectLines, repos map[string]pinRepo, graduate bool) (replace bool, err error) {
	name := logSafe(slug)
	bp, pinned := was[slug]
	r, resolved := repos[slug]
	short, names := "", "none"
	if resolved {
		short, names = r.short(), r.short()
	}
	if pinned && bp.Repository != "" {
		switch {
		case hp.Repository == "":
			return false, fmt.Errorf("%s: its bound repository %s may not be dropped", name, bp.Repository)
		case hp.Repository == bp.Repository:
			if short != bp.Repository {
				return false, fmt.Errorf("%s: repository changed: the base entry is bound to %s, the base branch names %s now; only a replacement from the base authority row changes it", name, bp.Repository, names)
			}
			return false, nil
		case !resolved || !r.authority:
			return false, fmt.Errorf("%s: its repository is replaced (%s to %s), but the base authority file names no row for it", name, bp.Repository, hp.Repository)
		case short != hp.Repository:
			return false, fmt.Errorf("%s: its repository %s is not the one the base authority row names (%s)", name, hp.Repository, short)
		}
		return true, nil
	}
	if !resolved {
		if graduate {
			return false, fmt.Errorf("%s: it is an entry of the base additions file that the base branch names no one GitHub repository for, so it cannot move into the snapshot", name)
		}
		if !pinned {
			return false, fmt.Errorf("%s: added, but the base branch names no one GitHub repository for it", name)
		}
		return false, fmt.Errorf("%s: the base branch names no one GitHub repository for it, so its entry and capture date must stay", name)
	}
	if graduate {
		switch {
		case hp.Repository == short:
			return false, nil
		case hp.Repository == "":
			return false, fmt.Errorf("%s: its entry must carry the repository %s the base names for it", name, short)
		default:
			return false, fmt.Errorf("%s: its repository %s is not the one the base branch names (%s)", name, logSafe(hp.Repository), short)
		}
	}
	if !pinned && !r.landscape {
		return false, fmt.Errorf("%s: added, but the base branch names no one GitHub repository for it in the landscape; an authority row alone admits no project", name)
	}
	switch {
	case hp.Repository == short:
	case hp.Repository == "" && !r.authority:
	case hp.Repository == "":
		return false, fmt.Errorf("%s: its entry must carry the repository %s the base authority row names", name, short)
	default:
		return false, fmt.Errorf("%s: its repository %s is not the one the base branch names (%s)", name, logSafe(hp.Repository), short)
	}
	return false, nil
}

// pinRepositories maps a project slug to the repository it is read from, from
// the tree: the row of the repository authority file, else the landscape row. A
// landscape slug listed more than once, or with anything but a plain GitHub
// repository URL, is left out. An authority file that is present and invalid is
// an error: no row of it is used.
func pinRepositories(t Tree) (map[string]pinRepo, error) {
	authority, err := readRepositoryAuthority(t)
	if err != nil {
		return nil, err
	}
	landscape, _, err := landscapeRepositories(t)
	if err != nil {
		return nil, err
	}
	out := map[string]pinRepo{}
	for slug, repo := range landscape {
		out[slug] = pinRepo{RepoRef: repo, landscape: true}
	}
	// An authority row wins over the landscape row.
	for slug, repo := range authority {
		out[slug] = pinRepo{RepoRef: repo, authority: true, landscape: out[slug].landscape}
	}
	return out, nil
}

// landscapeRepositories reads the tree's landscape projects: the repository of
// each slug it lists exactly once with one plain GitHub repository URL (resolved),
// and every slug it lists at all (listed). It is the one place a project is
// resolved through the landscape, for the re-pin and for the row rule of a bot.
func landscapeRepositories(t Tree) (resolved map[string]extract.RepoRef, listed map[string]bool, err error) {
	raw, err := t.Read(pinLandscapeProjectsPath, MaxFileBytes)
	if err != nil {
		return nil, nil, err
	}
	var doc struct {
		Projects []struct {
			Slug          string `json:"slug"`
			RepositoryURL string `json:"repositoryURL"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, nil, err
	}
	count := map[string]int{}
	listed = map[string]bool{}
	for _, p := range doc.Projects {
		count[p.Slug]++
		listed[p.Slug] = true
	}
	resolved = map[string]extract.RepoRef{}
	for _, p := range doc.Projects {
		m := pinRepoURLRE.FindStringSubmatch(p.RepositoryURL)
		if count[p.Slug] != 1 || m == nil || strings.HasSuffix(m[1], ".git") {
			continue
		}
		repo, err := extract.ParseRepo("github.com/" + m[1])
		if err != nil {
			continue
		}
		resolved[p.Slug] = repo
	}
	return resolved, listed, nil
}
