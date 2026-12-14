package rangepropose

import (
	"context"
	"errors"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// DerivedProject records one projects-file entry the tool filled in itself.
type DerivedProject struct {
	Project   string   `json:"project"`
	Repo      string   `json:"repo"`
	TagPrefix string   `json:"tagPrefix"`
	Anchors   []string `json:"anchors"`
	Basis     string   `json:"basis"`
}

const deriveBasis = "the only cited repository whose clone holds a final release tag for every anchor version of the project's rules under one tag prefix"

var prefixRE = regexp.MustCompile(`^[A-Za-z0-9._/-]*$`)

// CloneDirPath is where the clone of owner/repo is expected below a clone
// directory: <dir>/<owner>/<repo>.git. The tool never fetches or creates it.
func CloneDirPath(dir, repo string) string {
	owner, name, _ := strings.Cut(repo, "/")
	return filepath.Join(dir, owner, name+".git")
}

// deriveProjects fills the entry of every project the projects file does not
// name, from the repositories the project's own rules cite and the clones under
// cloneDir. It is deterministic and offline. A project is derived only when
// exactly one cited repository has a clone that passes the usual clone checks
// and holds, under one tag prefix, a final release tag for EVERY anchor
// version (from and to) of the project's rules. Anything else is left out with
// the reason, so the rule is refused as before; nothing is guessed.
func deriveProjects(ctx context.Context, rules []packRule, cloneDir string, config Config) (Config, []DerivedProject, map[string]string) {
	out := Config{Projects: map[string]Project{}}
	for k, v := range config.Projects {
		out.Projects[k] = v
	}
	anchors := map[string]map[string]bool{}
	cited := map[string]map[string]bool{}
	for _, r := range rules {
		if r.shape.Evidence.State != "active" || r.shape.Range != nil {
			continue
		}
		if _, given := config.Projects[r.project]; given {
			continue
		}
		if anchors[r.project] == nil {
			anchors[r.project], cited[r.project] = map[string]bool{}, map[string]bool{}
		}
		for _, a := range []string{r.shape.Subject.From, r.shape.Subject.To} {
			if _, ok := parseVersion(a); ok {
				anchors[r.project][a] = true
			}
		}
		for _, s := range r.shape.Evidence.Sources {
			if loc, ok := parseSourceURL(s.URL); ok {
				cited[r.project][loc.repo] = true
			}
		}
	}
	var derived []DerivedProject
	why := map[string]string{}
	names := make([]string, 0, len(anchors))
	for p := range anchors {
		names = append(names, p)
	}
	sort.Strings(names)
	for _, p := range names {
		versions := sortedKeys(anchors[p])
		var found []DerivedProject
		repos := sortedKeys(cited[p])
		missing := 0
		for _, repo := range repos {
			prefix, state := anchorPrefix(ctx, CloneDirPath(cloneDir, repo), versions)
			switch state {
			case cloneAbsent:
				missing++
			case cloneMatches:
				found = append(found, DerivedProject{Project: p, Repo: repo, TagPrefix: prefix, Anchors: versions, Basis: deriveBasis})
			}
		}
		switch {
		case len(found) == 1:
			out.Projects[p] = Project{Repo: found[0].Repo, Path: CloneDirPath(cloneDir, found[0].Repo), TagPrefix: found[0].TagPrefix}
			derived = append(derived, found[0])
		case len(found) > 1:
			why[p] = "no entry in the projects file; several cited repositories hold every anchor tag, not guessed"
		case len(repos) == 0:
			why[p] = "no entry in the projects file; no source cites a github.com repository"
		case missing == len(repos):
			why[p] = "no entry in the projects file; no clone of a cited repository in the clone directory: " + strings.Join(repos, " ")
		default:
			why[p] = "no entry in the projects file; no cited repository clone holds a final release tag for every anchor version under one prefix"
		}
	}
	return out, derived, why
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

const (
	cloneAbsent = iota
	cloneNoMatch
	cloneMatches
)

// anchorPrefix opens the clone and returns the one tag prefix under which every
// anchor version is a tag. No clone, an unusable clone, no prefix or more than
// one prefix is not a match.
func anchorPrefix(ctx context.Context, dir string, versions []string) (string, int) {
	if len(versions) == 0 {
		return "", cloneNoMatch
	}
	repo, err := openRepository(ctx, Project{Path: dir})
	if err != nil {
		var no *refusal
		if errors.As(err, &no) && no.code == CodeRepoMissing {
			return "", cloneAbsent
		}
		return "", cloneNoMatch
	}
	out, err := repo.git(ctx, "tag", "--list")
	if err != nil {
		return "", cloneNoMatch
	}
	tags := map[string]bool{}
	for _, t := range strings.Fields(string(out)) {
		tags[t] = true
	}
	var prefixes []string
	for t := range tags {
		if rest, ok := strings.CutSuffix(t, versions[0]); ok && prefixRE.MatchString(rest) {
			all := true
			for _, v := range versions[1:] {
				all = all && tags[rest+v]
			}
			if all {
				prefixes = append(prefixes, rest)
			}
		}
	}
	if len(prefixes) != 1 {
		return "", cloneNoMatch
	}
	return prefixes[0], cloneMatches
}
