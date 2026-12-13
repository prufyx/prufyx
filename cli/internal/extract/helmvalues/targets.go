// SPDX-License-Identifier: AGPL-3.0-only

package helmvalues

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/extract"
)

// TargetsSchema identifies targets.json.
const TargetsSchema = "prufyx.io/helm-values-targets/v1"

// targetsJSON is the reviewed chart table. It is data, not code, but it is
// embedded next to the code and covered by the extractor's code digest, so
// any change to it is a new extractor version and is reviewed as one.
//
//go:embed targets.json
var targetsJSON []byte

// Target is one reviewed chart: the catalog project it installs, the
// repository and directory that hold the chart's source, the chart
// repository it is published to, and the tags that name its releases.
type Target struct {
	// Project is the catalog project slug, also the rule id prefix.
	Project string
	// Name is the public name used in descriptions.
	Name string
	// Repo is the repository key, github.com/<owner>/<name>.
	Repo string
	// Component is the rule subject component (the catalog identity).
	Component string
	// FactProject is the project part of the set fact id.
	FactProject string
	// Chart is the published chart identity: the normalised chart
	// repository URL and the chart name. It is the rule subject's chart.
	Chart constraintengine.ChartRef
	// ChartPath is the chart directory in Repo.
	ChartPath string
	// TagPrefix precedes the chart version in a release tag ("v",
	// "helm-chart-", ""). The version in the tag must be the version
	// Chart.yaml declares at the tag's commit.
	TagPrefix string
	// MinFrom is the first earlier line (major, minor) a pair may start
	// from.
	MinFrom [2]int
	// ChartMetadata, when set, records reviewed extractor configuration for a
	// chart whose metadata at release tags is a template file or declares a
	// non-sentinel placeholder version. Nil leaves every behaviour unchanged.
	ChartMetadata *ChartMetadata
	// AnchorMapping, when set, names the anchors by a reviewed mapping from a
	// product line to one pinned chart release, instead of by the chart's own
	// minor lines. Nil leaves every behaviour of the target unchanged.
	AnchorMapping *AnchorMapping
}

// ChartMetadata is reviewed extractor configuration for a chart whose
// metadata at a release tag is a template or declares a non-sentinel
// placeholder version, backed by pinned upstream source lines.
type ChartMetadata struct {
	// TemplateFile is the chart-directory filename read when Chart.yaml is
	// absent at a tag (for example "Chart.template.yaml"). When both
	// Chart.yaml and TemplateFile exist at a commit, the release fails.
	TemplateFile string
	// PlaceholderVersion is the exact non-sentinel version string declared in
	// the metadata file at release tags (for example "1.0.0"). The exact zero
	// sentinel ("0.0.0" or "v0.0.0") is accepted automatically and may not be
	// listed here.
	PlaceholderVersion string
	// Sources cites the pinned upstream lines that establish this claim.
	Sources []MetadataCitation
}

// MetadataCitation pins one upstream source span supporting a ChartMetadata
// claim.
type MetadataCitation struct {
	Repo      string
	Commit    string
	Path      string
	StartLine int
	EndLine   int
	Note      string
}

// AnchorMapping is the reviewed mapping of a target whose chart versions do
// not follow the product's lines. Lines is the window of product lines, in
// ascending order; Rows are the candidate chart releases, each pinned by the
// commit of its tag. A line with no candidate, or with more than one, is
// withheld: the newest candidate never wins.
type AnchorMapping struct {
	Lines []string
	Rows  []MappingRow
}

// MappingRow is one candidate chart release of a product line.
type MappingRow struct {
	// Line is the product line, major.minor.
	Line string
	// Chart is the chart version; the release tag is TagPrefix + Chart.
	Chart string
	// ChartCommit is the full commit the chart's tag names.
	ChartCommit string
	// AppVersion is the chart's appVersion as written; a leading "v" is
	// ignored and a pre-release never counts as a candidate.
	AppVersion string
}

// Targets is the reviewed chart table, ordered by project.
var Targets = mustLoadTargets(targetsJSON)

// ExtractorID is the extractor id of the target: one per chart, since a
// run reads one repository.
func (t Target) ExtractorID() string { return IDPrefix + t.Project + "." + t.Chart.Name }

// FactID is the values-path set fact of the target's chart.
func (t Target) FactID() string {
	return "component." + t.FactProject + ".chart_" + t.Chart.Name + "_values_paths_set"
}

type targetsFile struct {
	Schema  string       `json:"schema"`
	Targets []targetJSON `json:"targets"`
}

type targetJSON struct {
	Project     string    `json:"project"`
	Name        string    `json:"name"`
	Repo        string    `json:"repo"`
	Component   string    `json:"component"`
	FactProject string    `json:"factProject"`
	Chart       chartJSON `json:"chart"`
	TagPrefix   string    `json:"tagPrefix"`
	MinFrom     string    `json:"minFrom"`
	// ChartMetadata is optional; without it the target uses Chart.yaml and
	// only the automatic zero sentinel.
	ChartMetadata *chartMetadataJSON `json:"chartMetadata,omitempty"`
	// AnchorMapping is optional; without it the target is unchanged.
	AnchorMapping *anchorMappingJSON `json:"anchorMapping,omitempty"`
}

type chartMetadataJSON struct {
	TemplateFile       string                 `json:"templateFile,omitempty"`
	PlaceholderVersion string                 `json:"placeholderVersion,omitempty"`
	Sources            []metadataCitationJSON `json:"sources"`
}

type metadataCitationJSON struct {
	Repo      string `json:"repo"`
	Commit    string `json:"commit"`
	Path      string `json:"path"`
	StartLine int    `json:"startLine"`
	EndLine   int    `json:"endLine"`
	Note      string `json:"note"`
}

type anchorMappingJSON struct {
	Lines []string         `json:"lines"`
	Rows  []mappingRowJSON `json:"rows"`
}

type mappingRowJSON struct {
	Line        string `json:"line"`
	Chart       string `json:"chart"`
	ChartCommit string `json:"chartCommit"`
	AppVersion  string `json:"appVersion"`
}

type chartJSON struct {
	Source string `json:"source"`
	Name   string `json:"name"`
	Path   string `json:"path"`
}

var (
	projectRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	factProjectRE = regexp.MustCompile(`^[a-z0-9]+(_[a-z0-9]+)*$`)
	chartNameRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	tagPrefixRE   = regexp.MustCompile(`^([a-z][a-z0-9-]{0,62})?$`)
	lineRE        = regexp.MustCompile(`^(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})$`)
	componentRE   = regexp.MustCompile(`^pkg:github/[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*$`)
)

func mustLoadTargets(raw []byte) []Target {
	ts, err := LoadTargets(raw)
	if err != nil {
		panic("helmvalues: targets.json: " + err.Error())
	}
	return ts
}

// LoadTargets decodes and validates a targets document. Unknown fields,
// unsorted or duplicate projects, chart identities not in normal form and
// chart paths that are not clean repository paths are refused.
func LoadTargets(raw []byte) ([]Target, error) {
	var doc targetsFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, fmt.Errorf("trailing data")
	}
	if doc.Schema != TargetsSchema {
		return nil, fmt.Errorf("schema %q, want %q", doc.Schema, TargetsSchema)
	}
	if len(doc.Targets) == 0 {
		return nil, fmt.Errorf("no targets")
	}
	var out []Target
	seen := map[string]string{}
	for i, tj := range doc.Targets {
		t, err := tj.target()
		if err != nil {
			return nil, fmt.Errorf("target %d (%s): %w", i, tj.Project, err)
		}
		if i > 0 && doc.Targets[i-1].Project >= t.Project {
			return nil, fmt.Errorf("targets are not sorted by project at %s", t.Project)
		}
		for _, k := range []string{"project " + t.Project, "fact " + t.FactID(), "chart " + t.Chart.Source + " " + t.Chart.Name} {
			if prev, dup := seen[k]; dup {
				return nil, fmt.Errorf("%s is used by %s and %s", k, prev, t.Project)
			}
			seen[k] = t.Project
		}
		out = append(out, t)
	}
	return out, nil
}

func (tj targetJSON) target() (Target, error) {
	t := Target{Project: tj.Project, Name: tj.Name, Repo: tj.Repo, Component: tj.Component, FactProject: tj.FactProject,
		Chart: constraintengine.ChartRef{Source: tj.Chart.Source, Name: tj.Chart.Name}, ChartPath: tj.Chart.Path, TagPrefix: tj.TagPrefix}
	switch {
	case !projectRE.MatchString(t.Project):
		return Target{}, fmt.Errorf("project %q", t.Project)
	case strings.TrimSpace(t.Name) == "" || len(t.Name) > 64:
		return Target{}, fmt.Errorf("name %q", t.Name)
	case !componentRE.MatchString(t.Component):
		return Target{}, fmt.Errorf("component %q", t.Component)
	case !factProjectRE.MatchString(t.FactProject) || len(t.FactProject) > 64:
		return Target{}, fmt.Errorf("factProject %q", t.FactProject)
	case !chartNameRE.MatchString(t.Chart.Name) || !constraintengine.ValidChartRef(t.Chart):
		return Target{}, fmt.Errorf("chart %+v is not a normalised chart identity", t.Chart)
	case !cleanRepoPath(t.ChartPath):
		return Target{}, fmt.Errorf("chart path %q", t.ChartPath)
	case !tagPrefixRE.MatchString(t.TagPrefix):
		return Target{}, fmt.Errorf("tag prefix %q", t.TagPrefix)
	}
	if _, err := extract.ParseRepo(t.Repo); err != nil || t.Repo != strings.ToLower(t.Repo) {
		return Target{}, fmt.Errorf("repo %q", t.Repo)
	}
	if len(IDPrefix+t.Project+"."+t.Chart.Name) > 128 {
		return Target{}, fmt.Errorf("extractor id too long")
	}
	m := lineRE.FindStringSubmatch(tj.MinFrom)
	if m == nil {
		return Target{}, fmt.Errorf("minFrom %q", tj.MinFrom)
	}
	t.MinFrom[0], _ = strconv.Atoi(m[1])
	t.MinFrom[1], _ = strconv.Atoi(m[2])
	if tj.AnchorMapping != nil && tj.ChartMetadata != nil {
		return Target{}, fmt.Errorf("chartMetadata cannot be set on a mapped target")
	}
	if tj.ChartMetadata != nil {
		cm, err := tj.ChartMetadata.metadata(t.Repo)
		if err != nil {
			return Target{}, fmt.Errorf("chartMetadata: %w", err)
		}
		t.ChartMetadata = cm
	}
	if tj.AnchorMapping != nil {
		am, err := tj.AnchorMapping.mapping()
		if err != nil {
			return Target{}, fmt.Errorf("anchorMapping: %w", err)
		}
		t.AnchorMapping = am
	}
	return t, nil
}

var templateFileRE = regexp.MustCompile(`^Chart\.[A-Za-z0-9_-]{1,32}\.yaml$`)

const (
	maxMetadataCitations = 8
	maxCitationNoteBytes = 240
)

func (cj *chartMetadataJSON) metadata(targetRepo string) (*ChartMetadata, error) {
	if cj.TemplateFile == "" && cj.PlaceholderVersion == "" {
		return nil, fmt.Errorf("must set templateFile or placeholderVersion")
	}
	if cj.TemplateFile != "" && !templateFileRE.MatchString(cj.TemplateFile) {
		return nil, fmt.Errorf("templateFile %q", cj.TemplateFile)
	}
	if cj.PlaceholderVersion != "" {
		norm, ok := normalVersion(cj.PlaceholderVersion)
		if !ok {
			return nil, fmt.Errorf("placeholderVersion %q is not X.Y.Z", cj.PlaceholderVersion)
		}
		if norm == "0.0.0" {
			return nil, fmt.Errorf("placeholderVersion %q is already accepted as the non-release sentinel", cj.PlaceholderVersion)
		}
	}
	if len(cj.Sources) == 0 || len(cj.Sources) > maxMetadataCitations {
		return nil, fmt.Errorf("%d sources, want 1 to %d", len(cj.Sources), maxMetadataCitations)
	}
	cm := &ChartMetadata{
		TemplateFile:       cj.TemplateFile,
		PlaceholderVersion: cj.PlaceholderVersion,
		Sources:            make([]MetadataCitation, 0, len(cj.Sources)),
	}
	citesTargetRepo := false
	for i, s := range cj.Sources {
		if _, err := extract.ParseRepo(s.Repo); err != nil || s.Repo != strings.ToLower(s.Repo) {
			return nil, fmt.Errorf("source %d: repo %q", i, s.Repo)
		}
		if !extract.IsCommitSHA(s.Commit) {
			return nil, fmt.Errorf("source %d: commit %q is not a full commit", i, s.Commit)
		}
		if !cleanRepoPath(s.Path) {
			return nil, fmt.Errorf("source %d: path %q", i, s.Path)
		}
		if s.StartLine < 1 || s.EndLine < s.StartLine {
			return nil, fmt.Errorf("source %d: invalid line range %d-%d", i, s.StartLine, s.EndLine)
		}
		if strings.TrimSpace(s.Note) == "" || len(s.Note) > maxCitationNoteBytes {
			return nil, fmt.Errorf("source %d: note", i)
		}
		if s.Repo == targetRepo {
			citesTargetRepo = true
		}
		cm.Sources = append(cm.Sources, MetadataCitation(s))
	}
	if !citesTargetRepo {
		return nil, fmt.Errorf("sources must include at least one citation in target repo %s", targetRepo)
	}
	return cm, nil
}

var (
	chartVersionRE = regexp.MustCompile(`^(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})$`)
	// appVersionRE is an optional v, X.Y.Z and an optional pre-release or
	// build suffix.
	appVersionRE    = regexp.MustCompile(`^v?(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})([-+][0-9A-Za-z.+-]{1,64})?$`)
	maxMappingLines = 64
	maxMappingRows  = 256
)

// normalAppVersion returns the line of an appVersion and whether it is a
// final release. A leading v is dropped; any suffix makes it a pre-release.
func normalAppVersion(v string) (line string, final, ok bool) {
	m := appVersionRE.FindStringSubmatch(v)
	if m == nil {
		return "", false, false
	}
	return m[1] + "." + m[2], m[4] == "", true
}

// mapping validates the mapping: lines ascending and unique, every row on a
// listed line, pinned by a full commit, with a chart version and an
// appVersion of its own line. Anything else is refused.
func (aj *anchorMappingJSON) mapping() (*AnchorMapping, error) {
	if len(aj.Lines) < 2 || len(aj.Lines) > maxMappingLines {
		return nil, fmt.Errorf("%d lines, want 2 to %d", len(aj.Lines), maxMappingLines)
	}
	if len(aj.Rows) == 0 || len(aj.Rows) > maxMappingRows {
		return nil, fmt.Errorf("%d rows, want 1 to %d", len(aj.Rows), maxMappingRows)
	}
	am := &AnchorMapping{}
	listed := map[string]bool{}
	var prev [2]int
	for i, l := range aj.Lines {
		m := lineRE.FindStringSubmatch(l)
		if m == nil {
			return nil, fmt.Errorf("line %q", l)
		}
		cur := [2]int{}
		cur[0], _ = strconv.Atoi(m[1])
		cur[1], _ = strconv.Atoi(m[2])
		if i > 0 && (cur[0] < prev[0] || (cur[0] == prev[0] && cur[1] <= prev[1])) {
			return nil, fmt.Errorf("lines are not ascending at %s", l)
		}
		prev = cur
		listed[l] = true
		am.Lines = append(am.Lines, l)
	}
	seen := map[string]bool{}
	for i, r := range aj.Rows {
		if !listed[r.Line] {
			return nil, fmt.Errorf("row %d: line %q is not in the window", i, r.Line)
		}
		if !chartVersionRE.MatchString(r.Chart) {
			return nil, fmt.Errorf("row %d: chart version %q", i, r.Chart)
		}
		if !extract.IsCommitSHA(r.ChartCommit) {
			return nil, fmt.Errorf("row %d: chartCommit %q is not a full commit (a row must be pinned)", i, r.ChartCommit)
		}
		line, _, ok := normalAppVersion(r.AppVersion)
		if !ok {
			return nil, fmt.Errorf("row %d: appVersion %q", i, r.AppVersion)
		}
		if line != r.Line {
			return nil, fmt.Errorf("row %d: appVersion %q is not on line %s", i, r.AppVersion, r.Line)
		}
		k := r.Line + " " + r.Chart
		if seen[k] {
			return nil, fmt.Errorf("row %d: line %s lists chart %s twice", i, r.Line, r.Chart)
		}
		seen[k] = true
		am.Rows = append(am.Rows, MappingRow(r))
	}
	return am, nil
}

func cleanRepoPath(p string) bool {
	return p != "" && p != "." && !strings.HasPrefix(p, "/") && !strings.HasSuffix(p, "/") && path.Clean(p) == p && !strings.HasPrefix(p, "../") && p != ".."
}
