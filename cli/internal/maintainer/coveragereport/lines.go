// SPDX-License-Identifier: AGPL-3.0-only

// Package coveragereport measures how much of each project's recent upgrade
// surface the knowledge pack decides. It is reporting only: it reads a rule
// pack and a snapshot of upstream release lines, classifies every pair of
// consecutive lines and never produces, changes or influences a verdict.
package coveragereport

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// LinesSchema identifies the lines snapshot file.
const LinesSchema = "prufyx.io/coverage-lines/v1"

// ErrInvalid marks malformed input.
var ErrInvalid = errors.New("invalid coverage report input")

// ProjectLines is one project's known release lines.
type ProjectLines struct {
	// Component is the optional package identity used to match line
	// attestations of a project that has no rule yet.
	Component string `json:"component,omitempty"`
	// Priority marks the project as part of the priority portfolio.
	Priority bool `json:"priority,omitempty"`
	// CapturedOn is the optional YYYY-MM-DD date this project's tag listing
	// was captured, when it differs from the file's. Present, it replaces the
	// file-level capturedOn for this project's snapshot age, exactly as an
	// addition's own capture date does. It never moves the evaluation clock
	// and may not be after the file's evaluation date. (In an addition entry
	// the entry's own capturedOn member shadows it.)
	CapturedOn string `json:"capturedOn,omitempty"`
	// Scheme is the optional release scheme of the project's tags
	// (crdversions.SchemeCalverEdge); absent means final semver tags. A
	// scheme project's lines are calendar months YY.M.
	Scheme string `json:"scheme,omitempty"`
	// Lines are the minor release lines that have at least one final
	// release, ascending ("1.28"), without duplicates.
	Lines []string `json:"lines"`
	// Releases are optionally the final releases of a line ("1.28":
	// ["1.28.0", "1.28.1"]), ascending. The complete predicate compares them
	// with the releases a release-scoped attestation names; a line without
	// an entry cannot be compared.
	Releases map[string][]string `json:"releases,omitempty"`
}

// maxLineReleases bounds the releases listed for one line.
const maxLineReleases = 1024

// LinesFile is the offline version input: a snapshot of upstream release
// lines per project.
type LinesFile struct {
	Schema string `json:"schema"`
	// CapturedOn is an optional YYYY-MM-DD date of the snapshot.
	CapturedOn string `json:"capturedOn,omitempty"`
	// PinnedOn is an optional YYYY-MM-DD date the snapshot is evaluated on
	// (the README block clock is noon of that day). It is not a capture date;
	// it is absent when the snapshot is evaluated on its capture date.
	PinnedOn string                  `json:"pinnedOn,omitempty"`
	Projects map[string]ProjectLines `json:"projects"`
}

var (
	slugRE = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)
	dateRE = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
)

// ParseLines strictly decodes and validates a lines file.
func ParseLines(raw []byte) (LinesFile, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f LinesFile
	if err := dec.Decode(&f); err != nil {
		return LinesFile{}, fmt.Errorf("%w: lines: %v", ErrInvalid, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return LinesFile{}, fmt.Errorf("%w: lines: trailing data", ErrInvalid)
	}
	if f.Schema != LinesSchema {
		return LinesFile{}, fmt.Errorf("%w: lines: unknown schema", ErrInvalid)
	}
	if f.CapturedOn != "" && !dateRE.MatchString(f.CapturedOn) {
		return LinesFile{}, fmt.Errorf("%w: lines: capturedOn is not a date", ErrInvalid)
	}
	if f.PinnedOn != "" && !dateRE.MatchString(f.PinnedOn) {
		return LinesFile{}, fmt.Errorf("%w: lines: pinnedOn is not a date", ErrInvalid)
	}
	if f.PinnedOn != "" && f.CapturedOn != "" && f.PinnedOn < f.CapturedOn {
		return LinesFile{}, fmt.Errorf("%w: lines: pinnedOn is before capturedOn", ErrInvalid)
	}
	if len(f.Projects) == 0 {
		return LinesFile{}, fmt.Errorf("%w: lines: no projects", ErrInvalid)
	}
	for slug, p := range f.Projects {
		if err := validateProject(slug, p); err != nil {
			return LinesFile{}, err
		}
		if p.CapturedOn != "" {
			// Fail closed: the project date must sit under a dated file and
			// may not be after the date the file is evaluated on.
			evalOn := f.PinnedOn
			if evalOn == "" {
				evalOn = f.CapturedOn
			}
			if evalOn == "" || p.CapturedOn > evalOn {
				return LinesFile{}, fmt.Errorf("%w: lines: %s: capturedOn is after the file's evaluation date", ErrInvalid, slug)
			}
		}
	}
	return f, nil
}

// validateProject checks one project's entry: slug, scheme, lines and the
// optional releases. The lines file and the additions file share it.
func validateProject(slug string, p ProjectLines) error {
	if !slugRE.MatchString(slug) {
		return fmt.Errorf("%w: lines: bad project slug", ErrInvalid)
	}
	if p.CapturedOn != "" && !validDate(p.CapturedOn) {
		return fmt.Errorf("%w: lines: %s: capturedOn is not a date", ErrInvalid, slug)
	}
	if p.Scheme != "" && !slices.Contains(crdversions.ReleaseSchemes, p.Scheme) {
		return fmt.Errorf("%w: lines: %s: unknown scheme %q", ErrInvalid, slug, p.Scheme)
	}
	for i, line := range p.Lines {
		if !lineattest.ValidLine(line) {
			return fmt.Errorf("%w: lines: %s: bad line %q", ErrInvalid, slug, line)
		}
		if p.Scheme != "" {
			// A calendar line has a month; any other number is no line.
			if !lineattest.ValidCalverLine(line) {
				return fmt.Errorf("%w: lines: %s: %q is not a calendar line", ErrInvalid, slug, line)
			}
		}
		if i > 0 && !lineattest.LineLess(p.Lines[i-1], line) {
			return fmt.Errorf("%w: lines: %s: lines must be strictly ascending", ErrInvalid, slug)
		}
	}
	return checkReleases(slug, p)
}

// checkReleases validates the optional releases of one project: every key a
// listed line, every version a final release of that line, ascending.
func checkReleases(slug string, p ProjectLines) error {
	inLines := map[string]bool{}
	for _, line := range p.Lines {
		inLines[line] = true
	}
	for line, list := range p.Releases {
		if !inLines[line] {
			return fmt.Errorf("%w: lines: %s: releases of %q, which is not a listed line", ErrInvalid, slug, line)
		}
		if len(list) == 0 || len(list) > maxLineReleases {
			return fmt.Errorf("%w: lines: %s: releases of %s must hold 1-%d versions", ErrInvalid, slug, line, maxLineReleases)
		}
		for i, v := range list {
			if l, ok := lineattest.LineOf(v); !ok || l != line {
				return fmt.Errorf("%w: lines: %s: %q is not a release of line %s", ErrInvalid, slug, v, line)
			}
			if i > 0 && !constraintengine.VersionLess(list[i-1], v) {
				return fmt.Errorf("%w: lines: %s: releases of %s must be strictly ascending", ErrInvalid, slug, line)
			}
		}
	}
	return nil
}

// MarshalLines returns the canonical bytes of a lines file: sorted keys,
// two-space indent, trailing newline.
func MarshalLines(f LinesFile) ([]byte, error) {
	f.Schema = LinesSchema
	for slug, p := range f.Projects {
		if p.Lines == nil {
			p.Lines = []string{}
			f.Projects[slug] = p
		}
	}
	out, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	if _, err := ParseLines(out); err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func digestOf(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// versionTag is a tag spelling a final release version.
var (
	finalTagRE = regexp.MustCompile(`^v?(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)
	// cloud-custodian releases are 0.9.N or 0.9.N.M; the line is 9.N.
	custodianTagRE = regexp.MustCompile(`^v?0\.9\.([1-9][0-9]{0,8}|0)(?:\.(?:0|[1-9][0-9]{0,8}))?$`)
)

// schemeOf is the release scheme of a project's tags: the one its reviewed
// crd.version-removal target names, "" for final semver tags.
func schemeOf(project string) string {
	if t, ok := crdversions.TargetFor(project); ok {
		return t.ReleaseScheme
	}
	return ""
}

// LineOfTag maps a tag to the release line of a final release. ok is false
// for a pre-release, a snapshot or any spelling this reviewed table does not
// know: such a tag adds no line (fail closed).
func LineOfTag(project, tag string) (string, bool) {
	return lineOfTag(project, schemeOf(project), tag)
}

// tagSpec is the reviewed tag grammar of a project whose release tags carry a
// prefix. A tag is read only when it is one of the prefixes followed by an
// exact X.Y.Z; any other tag of the same repository (another component of a
// monorepo, a chart, an edge build) adds no line. twoPart lists the prefixes
// (a subset of prefixes) under which a bare X.Y is also a line: a project
// opts in by naming the prefix here, and no other project reads X.Y.
type tagSpec struct {
	prefixes []string
	twoPart  []string
}

// tagSpecs is the reviewed table of such projects, kept beside the other
// per-project tag spellings of this file.
var tagSpecs = map[string]tagSpec{
	// kubernetes/autoscaler is a monorepo: this project is the component
	// whose tags are cluster-autoscaler-X.Y.Z. The repository has no bare
	// vX.Y.Z tag, and addon-resizer-, vertical-pod-autoscaler- and chart tags
	// belong to other components.
	"cluster-autoscaler": {prefixes: []string{"cluster-autoscaler-"}},
	// kubeflow/manifests has vX.Y.Z release tags and also bare calendar tags
	// (26.03.1, 26.10.0) that are not release lines of this project: only the
	// v-prefixed tags count, other prefixes (gcp/v1.2.1) and bare ones do not.
	"kubeflow": {prefixes: []string{"v"}},
	// linkerd2 publishes stable-X.Y.Z (older lines), version-X.Y.Z and, for
	// 2.15 and later, only the two-part version-X.Y.
	"linkerd": {prefixes: []string{"stable-", "version-"}, twoPart: []string{"version-"}},
}

var (
	dottedFinalRE = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)
	dottedLineRE  = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)
)

// specOf is the prefix grammar that applies to a project: the reviewed table
// first, then the reviewed crd.version-removal target when it names a prefix
// other than "" or "v" (a chart or product prefix). A target that names only
// "" and/or "v" keeps the plain final-tag reading (an optional v), which is
// what every committed pin was captured with.
func specOf(project string) (tagSpec, bool) {
	if s, ok := tagSpecs[project]; ok {
		return s, true
	}
	if t, ok := crdversions.TargetFor(project); ok {
		for _, p := range t.TagPrefixes {
			if p != "" && p != "v" {
				if t.ReleaseScheme != "" {
					// A prefix and a release scheme together are a malformed
					// target (the loader refuses it): read nothing rather
					// than silently drop the scheme.
					return tagSpec{}, true
				}
				return tagSpec{prefixes: append([]string(nil), t.TagPrefixes...)}, true
			}
		}
	}
	return tagSpec{}, false
}

// specLine reads a tag under a prefix grammar. version is the full X.Y.Z when
// the tag has three parts and "" for a two-part line tag.
func specLine(s tagSpec, tag string) (line, version string, ok bool) {
	for _, p := range s.prefixes {
		rest, found := strings.CutPrefix(tag, p)
		if !found {
			continue
		}
		if m := dottedFinalRE.FindStringSubmatch(rest); m != nil {
			return m[1] + "." + m[2], rest, true
		}
		if slices.Contains(s.twoPart, p) {
			if m := dottedLineRE.FindStringSubmatch(rest); m != nil {
				return m[1] + "." + m[2], "", true
			}
		}
	}
	return "", "", false
}

func lineOfTag(project, scheme, tag string) (string, bool) {
	tag = strings.TrimSuffix(strings.TrimPrefix(tag, "refs/tags/"), "^{}")
	if s, ok := specOf(project); ok {
		line, _, ok := specLine(s, tag)
		return line, ok
	}
	switch project {
	case "cloud-custodian":
		if m := custodianTagRE.FindStringSubmatch(tag); m != nil {
			return "9." + m[1], true
		}
		return "", false
	}
	if scheme == crdversions.SchemeCalverEdge {
		if v, _, ok := crdversions.CalverEdgeRelease(tag); ok {
			return lineattest.LineOf(v)
		}
		return "", false
	}
	if m := finalTagRE.FindStringSubmatch(tag); m != nil {
		return m[1] + "." + m[2], true
	}
	return "", false
}

// releaseOfTag maps a tag to the final release version it spells, for the
// projects whose tags are the release version ("v1.2.3" -> "1.2.3"). A project
// with its own tag scheme (linkerd, cloud-custodian) lists no releases, so a
// release-scoped attestation of it can never be compared and never completes.
func releaseOfTag(project, scheme, tag string) (string, bool) {
	if project == "linkerd" || project == "cloud-custodian" {
		return "", false
	}
	tag = strings.TrimSuffix(strings.TrimPrefix(tag, "refs/tags/"), "^{}")
	if s, ok := specOf(project); ok {
		_, v, ok := specLine(s, tag)
		return v, ok && v != ""
	}
	if scheme == crdversions.SchemeCalverEdge {
		v, _, ok := crdversions.CalverEdgeRelease(tag)
		return v, ok
	}
	if m := finalTagRE.FindStringSubmatch(tag); m != nil {
		return m[1] + "." + m[2] + "." + m[3], true
	}
	return "", false
}

// LinesFromTags turns per-project tag listings into a lines file. A listing
// is either one tag per line or the output of git ls-remote --tags (the tag
// is the last field). Blank lines and lines starting with # are skipped.
// Priority marks the projects of the priority portfolio.
func LinesFromTags(listings map[string][]byte, priority map[string]bool, capturedOn string) (LinesFile, error) {
	return linesFromTags(listings, priority, schemeOf, capturedOn)
}

// linesFromTags is LinesFromTags with the release scheme of each project
// given by scheme.
func linesFromTags(listings map[string][]byte, priority map[string]bool, scheme func(string) string, capturedOn string) (LinesFile, error) {
	f := LinesFile{Schema: LinesSchema, CapturedOn: capturedOn, Projects: map[string]ProjectLines{}}
	for project, raw := range listings {
		if !slugRE.MatchString(project) {
			return LinesFile{}, fmt.Errorf("%w: bad project slug", ErrInvalid)
		}
		seen := map[string]bool{}
		releases := map[string]map[string]bool{}
		for _, text := range strings.Split(string(raw), "\n") {
			text = strings.TrimSpace(text)
			if text == "" || strings.HasPrefix(text, "#") {
				continue
			}
			fields := strings.Fields(text)
			tag := fields[len(fields)-1]
			if line, ok := lineOfTag(project, scheme(project), tag); ok {
				seen[line] = true
				if v, ok := releaseOfTag(project, scheme(project), tag); ok {
					if releases[line] == nil {
						releases[line] = map[string]bool{}
					}
					releases[line][v] = true
				}
			}
		}
		lines := make([]string, 0, len(seen))
		for line := range seen {
			lines = append(lines, line)
		}
		sort.Slice(lines, func(i, j int) bool { return lineattest.LineLess(lines[i], lines[j]) })
		pl := ProjectLines{Priority: priority[project], Scheme: scheme(project), Lines: lines}
		for line, set := range releases {
			list := make([]string, 0, len(set))
			for v := range set {
				list = append(list, v)
			}
			sort.Slice(list, func(i, j int) bool { return constraintengine.VersionLess(list[i], list[j]) })
			if pl.Releases == nil {
				pl.Releases = map[string][]string{}
			}
			pl.Releases[line] = list
		}
		f.Projects[project] = pl
	}
	if _, err := MarshalLines(f); err != nil {
		return LinesFile{}, err
	}
	return f, nil
}
