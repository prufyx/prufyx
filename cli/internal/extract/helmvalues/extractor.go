// SPDX-License-Identifier: AGPL-3.0-only

// Package helmvalues is the helm.values extractor: for one reviewed Helm
// chart it compares the chart's source at the first release of two
// consecutive release lines and derives the upgrades Helm itself refuses:
//
//   - the later chart's kubeVersion is a single lower bound above the
//     earlier one's: a require_component_version rule on Kubernetes;
//   - the later chart's values schema requires a key that its defaults no
//     longer set: a require_set_member rule on the values-path set fact;
//   - the later chart's values schema closes an object to a key the earlier
//     chart's values or schema used: a forbid_set_member rule.
//
// Everything else it reads (defaults removed or changed, values the
// templates no longer reference) is a soft fact: it is recorded in the
// pair's proof and is never a verdict. Two soft facts, when proven at both
// anchors, become verdict-neutral set notices (see notices.go): keys the
// later templates provably no longer read, and scalar defaults that
// changed. A rule's subject is the chart, from the first release of one
// line to the first release of the next. A rule is widened to every release
// of both lines only when the same derivation over every final release of
// both lines gives the same rule (ranges.go); otherwise, and for every
// notice, it stays anchor-only.
package helmvalues

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/chartrun"
	"github.com/prufyx/prufyx/cli/internal/helmvaluespath"
)

// Identity.
const (
	// IDPrefix is followed by the project slug and the chart name.
	IDPrefix = "helm.values."
	Version  = "1.5.0"
	// SourceDir is this package's directory under the module's internal/.
	SourceDir = "extract/helmvalues"
)

// Placeholder acceptance rules.
const (
	// PlaceholderRuleSentinel accepts the exact zero sentinel (0.0.0 or
	// v0.0.0) only when corroborated by a placeholder statement comment
	// directly above the version field in the same metadata file and, when
	// the file declares an appVersion, by that appVersion being the sentinel
	// or the release version. A declared version that is the version of a
	// release of the pair's lines is refused under either rule.
	PlaceholderRuleSentinel = "statement+sentinel"
	// PlaceholderRuleAppVersion accepts a non-sentinel placeholder version
	// only when corroborated by a placeholder statement comment directly above
	// the version field and an equal appVersion in the same metadata file.
	PlaceholderRuleAppVersion = "statement+appVersion"
)

// chartTemplateRE matches a single chart metadata template filename in the
// chart directory (for example Chart.template.yaml), read automatically when
// Chart.yaml is absent.
var chartTemplateRE = regexp.MustCompile(`^Chart\.[A-Za-z0-9_-]{1,32}\.yaml$`)

// source is the package's code and its reviewed target table; both are
// covered by the code digest.
//
//go:embed *.go targets.json
var source embed.FS

// KubernetesComponent is the component a kubeVersion rule bounds.
const KubernetesComponent = "pkg:github/kubernetes/kubernetes"

// Reason codes.
const (
	ReasonKubeVersion = "HELM_CHART_KUBE_VERSION_UNMET"
	ReasonRequired    = "HELM_VALUES_REQUIRED_KEY_UNSET"
	ReasonNotAllowed  = "HELM_VALUES_KEY_NOT_ALLOWED"
)

const (
	maxIDBytes     = 128
	maxNext        = 256
	maxTagsPerLine = 64
	maxRuleMembers = constraintengine.MaxForbiddenMembers
	// maxTemplateFiles bounds the files read under templates/.
	maxTemplateFiles = 2000
	// globalKey is the values key Helm shares with every subchart.
	globalKey = "global"
)

// Extractor implements chartrun.Extractor for one target.
type Extractor struct {
	target Target

	mu sync.Mutex
	// lines is the release lines of the last Pairs call, by line key.
	lines map[string]*releaseLine
	// lineOf maps a tag name to its line key.
	lineOf map[string]string
	// mapping is the line statuses of the last Pairs call of a mapped target.
	mapping []LineStatus
}

// New returns the extractor of a target.
func New(t Target) *Extractor {
	return &Extractor{target: t, lines: map[string]*releaseLine{}, lineOf: map[string]string{}}
}

// ID implements chartrun.Extractor.
func (x *Extractor) ID() string { return x.target.ExtractorID() }

// Version implements chartrun.Extractor.
func (x *Extractor) Version() string { return Version }

// SourceFiles implements chartrun.Extractor: the package's code and its target table.
func (x *Extractor) SourceFiles() (string, fs.FS) { return SourceDir, source }

// DependencySources implements chartrun.DependencySource: the shared values
// reader and member encoding are part of this extractor's code.
func (x *Extractor) DependencySources() []extract.SourceSet {
	dir, files := helmvaluespath.Source()
	return []extract.SourceSet{{Dir: dir, Files: files}}
}

// Applies implements chartrun.Extractor.
func (x *Extractor) Applies(repo extract.RepoRef) bool { return repo.Key == x.target.Repo }

// Target returns the extractor's target.
func (x *Extractor) Target() Target { return x.target }

// releaseLine is one major.minor line and its final release tags, lowest
// patch first. The anchor is the first tag.
type releaseLine struct {
	Major, Minor int
	Tags         []extract.Tag
	Versions     []string
	// Problem is set when the line has too many tags.
	Problem string
	// Outside is the tags, by name, that name a final version of this line
	// but are not among its release tags (another prefix, a part over four
	// digits, a tag that does not name a commit). Any of them keeps the
	// line's rules anchor-only (ranges.go).
	Outside []string
}

func (l *releaseLine) key() string { return fmt.Sprintf("%d.%d", l.Major, l.Minor) }

func (x *Extractor) tagRE() *regexp.Regexp {
	return regexp.MustCompile(`^` + regexp.QuoteMeta(x.target.TagPrefix) + `(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})$`)
}

// releaseLines groups the final release tags of the index by line.
func (x *Extractor) releaseLines(index extract.ReleaseIndex) []*releaseLine {
	type rel struct {
		v   [3]int
		tag extract.Tag
	}
	re := x.tagRE()
	var rels []rel
	for _, t := range index.Tags {
		if !extract.IsCommitSHA(t.Commit) {
			continue
		}
		m := re.FindStringSubmatch(t.Name)
		if m == nil {
			continue
		}
		var r rel
		for i := 0; i < 3; i++ {
			r.v[i], _ = strconv.Atoi(m[i+1])
		}
		r.tag = t
		rels = append(rels, r)
	}
	sort.Slice(rels, func(i, j int) bool {
		a, b := rels[i].v, rels[j].v
		for k := 0; k < 3; k++ {
			if a[k] != b[k] {
				return a[k] < b[k]
			}
		}
		return rels[i].tag.Name < rels[j].tag.Name
	})
	byKey := map[string]*releaseLine{}
	var out []*releaseLine
	for _, r := range rels {
		k := fmt.Sprintf("%d.%d", r.v[0], r.v[1])
		l := byKey[k]
		if l == nil {
			l = &releaseLine{Major: r.v[0], Minor: r.v[1]}
			byKey[k] = l
			out = append(out, l)
		}
		l.Tags = append(l.Tags, r.tag)
		l.Versions = append(l.Versions, fmt.Sprintf("%d.%d.%d", r.v[0], r.v[1], r.v[2]))
	}
	for _, l := range out {
		if len(l.Tags) > maxTagsPerLine {
			l.Problem = fmt.Sprintf("the line has %d release tags, over the bound of %d", len(l.Tags), maxTagsPerLine)
		}
	}
	listed := map[extract.Tag]bool{}
	for _, r := range rels {
		listed[r.tag] = true
	}
	for _, t := range index.Tags {
		m := versionTailRE.FindStringSubmatch(t.Name)
		if m == nil || listed[t] {
			continue
		}
		major, errMajor := strconv.Atoi(m[1])
		minor, errMinor := strconv.Atoi(m[2])
		if errMajor != nil || errMinor != nil {
			continue
		}
		if l := byKey[fmt.Sprintf("%d.%d", major, minor)]; l != nil {
			l.Outside = append(l.Outside, t.Name)
		}
	}
	return out
}

// versionTailRE finds a final version X.Y.Z (any number of digits) at the
// end of a tag name, after any prefix that does not end in a digit or a
// dot. A tag with a pre-release or build suffix does not match.
var versionTailRE = regexp.MustCompile(`(?:^|[^0-9.])([0-9]+)\.([0-9]+)\.([0-9]+)$`)

// Pairs implements chartrun.Extractor: every two consecutive release lines
// whose earlier line is at or after MinFrom, each named by its first final
// release. A tag with a pre-release or build suffix never counts.
func (x *Extractor) Pairs(index extract.ReleaseIndex) []extract.VersionPair {
	if x.target.AnchorMapping != nil {
		return x.mappedPairs(index)
	}
	lines := x.releaseLines(index)
	x.mu.Lock()
	x.lines, x.lineOf = map[string]*releaseLine{}, map[string]string{}
	for _, l := range lines {
		x.lines[l.key()] = l
		for _, t := range l.Tags {
			x.lineOf[t.Name] = l.key()
		}
	}
	x.mu.Unlock()
	var out []extract.VersionPair
	for i := 1; i < len(lines); i++ {
		from, to := lines[i-1], lines[i]
		if from.Major < x.target.MinFrom[0] || (from.Major == x.target.MinFrom[0] && from.Minor < x.target.MinFrom[1]) {
			continue
		}
		out = append(out, extract.VersionPair{
			Repo: index.Repo,
			From: from.Versions[0], FromTag: from.Tags[0].Name, FromCommit: from.Tags[0].Commit,
			To: to.Versions[0], ToTag: to.Tags[0].Name, ToCommit: to.Tags[0].Commit,
		})
	}
	return out
}

// lineFor returns the line of an anchor tag, or a one-tag line when the
// tag was not seen by Pairs.
func (x *Extractor) lineFor(tag, commit, version string) *releaseLine {
	x.mu.Lock()
	defer x.mu.Unlock()
	if k, ok := x.lineOf[tag]; ok {
		if l := x.lines[k]; l != nil && l.Tags[0].Name == tag && l.Tags[0].Commit == commit {
			return l
		}
	}
	return &releaseLine{Tags: []extract.Tag{{Name: tag, Commit: commit}}, Versions: []string{version}}
}

// side is one chart release as read.
type side struct {
	tag, commit, version string
	// problem is why the release cannot be read completely.
	problem string
	meta    chartMeta
	values  any
	schema  schemaNode
	// subcharts are the top-level values keys Helm fills with subchart
	// values; opaqueSubcharts is set when a packaged subchart's name is
	// not read.
	subcharts       []string
	opaqueSubcharts bool
	// chartsDir is set when the chart has a charts/ entry of any kind;
	// templatesDir when templates/ is a directory that was scanned.
	chartsDir, templatesDir bool
	templates               TemplateRefs
	chartYAML               string
	valuesYAML              string
	schemaJSON              string
	chartYAMLLines          int
	placeholder             *PlaceholderBinding
}

func (s *side) fail(format string, args ...any) *side {
	s.problem = fmt.Sprintf(format, args...)
	return s
}

func isNotFound(err error) bool { return errors.Is(err, extract.ErrNotFound) }

// releaseTagOf reports the tag of a release of the pair's two lines whose
// version is v.
func (l *pairLines) releaseTagOf(v string) (string, bool) {
	if l == nil {
		return "", false
	}
	for _, line := range []*releaseLine{l.from, l.to} {
		if line == nil {
			continue
		}
		for i, w := range line.Versions {
			if w == v && i < len(line.Tags) {
				return line.Tags[i].Name, true
			}
		}
	}
	return "", false
}

// placeholderRule reports why a declared chart version that differs from the
// release tag is accepted as a placeholder, or "" when it is not covered and
// must withhold; why then completes the refusal. Mapped targets never accept
// placeholders. Every acceptance requires a recognized placeholder statement
// directly above the version field in the same file. That statement proves
// the version is replaced, not by what, so two readings of it are refused
// first: a declared version that is the version of a release of the pair's
// two lines is a stale real version, and a sentinel beside an appVersion that
// is neither the sentinel nor the release version names a chart published
// under its own version. What remains is corroborated by either the exact
// zero sentinel (0.0.0 or v0.0.0) or an appVersion equal to the declared
// version.
func (x *Extractor) placeholderRule(meta chartMeta, version string, lines *pairLines) (rule, why string) {
	if x.target.AnchorMapping != nil {
		return "", ""
	}
	if meta.PlaceholderLine == 0 || meta.PlaceholderStatement == "" {
		return "", ""
	}
	if tag, stale := lines.releaseTagOf(meta.Version); stale {
		return "", fmt.Sprintf("%s is the version of release tag %s of this pair's lines", meta.Version, tag)
	}
	if meta.RawVersion == "0.0.0" || meta.RawVersion == "v0.0.0" {
		if av, ok := normalVersion(meta.AppVersion); meta.AppVersion != "" && (!ok || (av != "0.0.0" && av != version)) {
			shown := meta.AppVersion
			if len(shown) > 40 {
				cut := 40
				for cut > 0 && !utf8.RuneStart(shown[cut]) {
					cut--
				}
				shown = shown[:cut] + "..."
			}
			return "", fmt.Sprintf("appVersion %q is neither the sentinel nor the release version", shown)
		}
		return PlaceholderRuleSentinel, ""
	}
	if appNorm, ok := normalVersion(meta.AppVersion); ok && appNorm == meta.Version {
		return PlaceholderRuleAppVersion, ""
	}
	return "", ""
}

// placeholderRefusal is the read problem of a declared version the tag does
// not name: the mismatch alone, or with why a matched statement did not
// cover it.
func placeholderRefusal(file, declared, version, why string) string {
	if why == "" {
		return fmt.Sprintf("%s declares version %s, the tag names %s", file, declared, version)
	}
	return fmt.Sprintf("%s declares version %s with a placeholder statement, but %s; the tag names %s", file, declared, why, version)
}

// placeholderNote describes any placeholder chart-metadata binding used on the
// pair's anchors, or "" when both anchors declared the tag's version. It
// names the file and the line of the statement only: the comment text is
// upstream content and stays in the pair proof.
func placeholderNote(from, to *side) string {
	var parts []string
	for _, s := range []*side{from, to} {
		if s == nil || s.placeholder == nil {
			continue
		}
		p := s.placeholder
		parts = append(parts, fmt.Sprintf("%s:%d declared %s at tag %s (%s)", p.File, p.StatementLine, p.DeclaredVersion, p.TagVersion, p.Rule))
	}
	if len(parts) == 0 {
		return ""
	}
	return " Chart metadata bound to release tag: " + strings.Join(parts, "; ") + "."
}

// readSide reads the chart at one commit. version is the chart version the
// tag names; "" skips the check (an inventory of one commit). lines are the
// pair's two release lines, nil for an inventory: a declared version that is
// the version of one of their releases is refused as stale. A reader
// error that is not a missing path aborts the run.
func (x *Extractor) readSide(r extract.PinnedReader, repo extract.RepoRef, tag, commit, version string, templates bool, lines *pairLines) (*side, error) {
	t := x.target
	s := &side{tag: tag, commit: commit, version: version,
		chartYAML: t.ChartPath + "/Chart.yaml", valuesYAML: t.ChartPath + "/values.yaml", schemaJSON: t.ChartPath + "/values.schema.json"}
	entries, err := r.List(repo, commit, t.ChartPath)
	if isNotFound(err) {
		return s.fail("the chart directory %s does not exist", t.ChartPath), nil
	}
	if err != nil {
		return nil, err
	}
	present := map[string]string{}
	var tmplFiles []string
	for _, e := range entries {
		name := path.Base(e.Path)
		present[name] = e.Type
		if chartTemplateRE.MatchString(name) {
			tmplFiles = append(tmplFiles, name)
		}
	}
	sort.Strings(tmplFiles)
	switch {
	case present["Chart.yaml"] == "blob":
		if len(tmplFiles) > 0 {
			return s.fail("%s: both Chart.yaml and %s exist", s.chartYAML, tmplFiles[0]), nil
		}
	case present["Chart.yaml"] != "":
		return s.fail("%s is not a file", s.chartYAML), nil
	case len(tmplFiles) > 1:
		return s.fail("%s: multiple chart metadata templates exist (%s)", s.chartYAML, strings.Join(tmplFiles, ", ")), nil
	case len(tmplFiles) == 1 && present[tmplFiles[0]] == "blob":
		s.chartYAML = t.ChartPath + "/" + tmplFiles[0]
	case len(tmplFiles) == 1:
		s.chartYAML = t.ChartPath + "/" + tmplFiles[0]
		return s.fail("%s is not a file", s.chartYAML), nil
	default:
		return s.fail("%s is not a file", s.chartYAML), nil
	}
	data, err := r.Read(repo, commit, s.chartYAML)
	if err != nil {
		return nil, err
	}
	s.chartYAMLLines = lineCount(data)
	if s.meta, err = parseChartYAML(data); err != nil {
		return s.fail("%s: %v", s.chartYAML, err), nil
	}
	if s.meta.Name != t.Chart.Name {
		return s.fail("%s names chart %q, not %q", s.chartYAML, s.meta.Name, t.Chart.Name), nil
	}
	if version != "" && s.meta.Version != version {
		rule, why := x.placeholderRule(s.meta, version, lines)
		if rule == "" {
			return s.fail("%s", placeholderRefusal(s.chartYAML, s.meta.Version, version, why)), nil
		}
		s.placeholder = &PlaceholderBinding{
			File:            s.chartYAML,
			DeclaredVersion: s.meta.RawVersion,
			TagVersion:      version,
			Rule:            rule,
			StatementLine:   s.meta.PlaceholderLine,
			Statement:       s.meta.PlaceholderStatement,
		}
	}
	if present["values.yaml"] != "blob" {
		return s.fail("%s is not a file", s.valuesYAML), nil
	}
	if data, err = r.Read(repo, commit, s.valuesYAML); err != nil {
		return nil, err
	}
	_, s.values, err = helmvaluespath.DecodeYAML(data)
	if err != nil {
		return s.fail("%s: %v", s.valuesYAML, err), nil
	}
	if s.values != nil {
		if _, ok := s.values.(map[string]any); !ok {
			return s.fail("%s is not a mapping", s.valuesYAML), nil
		}
	}
	switch present["values.schema.json"] {
	case "":
	case "blob":
		if data, err = r.Read(repo, commit, s.schemaJSON); err != nil {
			return nil, err
		}
		if s.schema, err = decodeSchema(data); err != nil {
			return s.fail("%s: %v", s.schemaJSON, err), nil
		}
	default:
		return s.fail("%s is not a file", s.schemaJSON), nil
	}
	s.subcharts = append([]string(nil), s.meta.Dependencies...)
	switch present["requirements.yaml"] {
	case "":
	case "blob":
		if data, err = r.Read(repo, commit, t.ChartPath+"/requirements.yaml"); err != nil {
			return nil, err
		}
		_, v, err := helmvaluespath.DecodeYAML(data)
		if err != nil {
			return s.fail("requirements.yaml: %v", err), nil
		}
		m, _ := v.(map[string]any)
		deps, err := dependencyKeys(m["dependencies"])
		if err != nil {
			return s.fail("requirements.yaml: %v", err), nil
		}
		s.subcharts = append(s.subcharts, deps...)
	default:
		return s.fail("requirements.yaml is not a file"), nil
	}
	s.chartsDir = present["charts"] != ""
	if present["charts"] == "tree" {
		if err := x.readSubcharts(r, repo, s); err != nil {
			return nil, err
		}
		if s.problem != "" {
			return s, nil
		}
	}
	sort.Strings(s.subcharts)
	s.subcharts = compactStrings(s.subcharts)
	if templates && present["templates"] == "tree" {
		s.templatesDir = true
		files, special, err := listFiles(r, repo, commit, t.ChartPath+"/templates", maxTemplateFiles)
		if err != nil {
			if isBound(err) {
				return s.fail("templates: %v", err), nil
			}
			return nil, err
		}
		// A symbolic link or a submodule under templates/ is not read: it
		// is listed as refused, so the scan never claims a key unread.
		for _, f := range special {
			s.templates.refuse(strings.TrimPrefix(f, t.ChartPath+"/"))
		}
		for _, f := range files {
			data, err := r.Read(repo, commit, f)
			if err != nil {
				return nil, err
			}
			s.templates.scanTemplate(strings.TrimPrefix(f, t.ChartPath+"/"), data)
		}
	}
	s.templates.finish()
	return s, nil
}

// readSubcharts adds the names of the subcharts vendored under charts/: a
// directory's Chart.yaml name, and marks a packaged archive opaque.
func (x *Extractor) readSubcharts(r extract.PinnedReader, repo extract.RepoRef, s *side) error {
	dir := x.target.ChartPath + "/charts"
	entries, err := r.List(repo, s.commit, dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		switch {
		case e.Type == "tree":
			data, err := r.Read(repo, s.commit, e.Path+"/Chart.yaml")
			if isNotFound(err) {
				s.opaqueSubcharts = true
				continue
			}
			if err != nil {
				return err
			}
			m, err := parseChartYAML(data)
			if err != nil {
				s.opaqueSubcharts = true
				continue
			}
			s.subcharts = append(s.subcharts, m.Name)
		case e.Type == "blob" && (strings.HasSuffix(e.Path, ".tgz") || strings.HasSuffix(e.Path, ".tar.gz")):
			// A packaged subchart is read by name only: an archive named
			// <dependency>-<version>.tgz is a declared dependency, whose
			// values key is already known; any other archive is opaque.
			if !declaredArchive(path.Base(e.Path), s.meta.Dependencies) {
				s.opaqueSubcharts = true
			}
		}
	}
	return nil
}

var archiveVersionRE = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]*)?\.(tgz|tar\.gz)$`)

func declaredArchive(name string, deps []string) bool {
	for _, d := range deps {
		if strings.HasPrefix(name, d+"-") && archiveVersionRE.MatchString(strings.TrimPrefix(name, d+"-")) {
			return true
		}
	}
	return false
}

type boundError struct{ msg string }

func (b *boundError) Error() string { return b.msg }

func isBound(err error) bool {
	var b *boundError
	return errors.As(err, &b)
}

// listFiles lists every regular file under dir, recursively, in path order,
// and apart from them every other entry (a symbolic link, a submodule or an
// entry of any other mode), which is never read as a file.
func listFiles(r extract.PinnedReader, repo extract.RepoRef, commit, dir string, limit int) (files, special []string, err error) {
	var out []string
	var visit func(d string, depth int) error
	visit = func(d string, depth int) error {
		if depth > 16 {
			return &boundError{"directories nest deeper than 16"}
		}
		entries, err := r.List(repo, commit, d)
		if err != nil {
			return err
		}
		for _, e := range entries {
			p := e.Path
			switch {
			case e.Type == "tree":
				if err := visit(p, depth+1); err != nil {
					return err
				}
			case e.Type == "blob" && (e.Mode == "100644" || e.Mode == "100755"):
				out = append(out, p)
				if len(out) > limit {
					return &boundError{fmt.Sprintf("more than %d files", limit)}
				}
			default:
				special = append(special, p)
				if len(special) > limit {
					return &boundError{fmt.Sprintf("more than %d entries that are not files", limit)}
				}
			}
		}
		return nil
	}
	if err := visit(dir, 0); err != nil {
		return nil, nil, err
	}
	sort.Strings(out)
	sort.Strings(special)
	return out, special, nil
}

func lineCount(data []byte) int {
	n := strings.Count(string(data), "\n")
	if len(data) > 0 && data[len(data)-1] != '\n' {
		n++
	}
	return n
}

// subchartKey reports whether a path's first key is filled by a subchart
// or shared with them: the parent schema validates such keys against
// values the parent's own files do not show.
func (s *side) subchartKey(p []string) bool {
	if len(p) == 0 {
		return false
	}
	if p[0] == globalKey {
		return true
	}
	for _, d := range s.subcharts {
		if d == p[0] {
			return true
		}
	}
	return false
}

// singleCommit reports the pair an inventory asks for: both sides are one
// commit, named "inventory".
func singleCommit(pair extract.VersionPair) bool {
	a, b := pair.FromCommit, pair.ToCommit
	return a == b && pair.FromTag == "inventory"
}

// Extract implements chartrun.Extractor.
func (x *Extractor) Extract(ctx context.Context, r extract.PinnedReader, pair extract.VersionPair) (chartrun.Extraction, error) {
	inventory := singleCommit(pair)
	fromVersion, toVersion := pair.From, pair.To
	if inventory {
		fromVersion, toVersion = "", ""
	}
	// The two lines are named before the anchors are read: a declared
	// version that is the version of one of their releases withholds.
	var lines *pairLines
	if !inventory {
		lines = &pairLines{from: x.lineFor(pair.FromTag, pair.FromCommit, pair.From), to: x.lineFor(pair.ToTag, pair.ToCommit, pair.To)}
	}
	from, err := x.readSide(r, pair.Repo, pair.FromTag, pair.FromCommit, fromVersion, true, lines)
	if err != nil {
		return chartrun.Extraction{}, err
	}
	to := from
	if !inventory {
		if to, err = x.readSide(r, pair.Repo, pair.ToTag, pair.ToCommit, toVersion, true, lines); err != nil {
			return chartrun.Extraction{}, err
		}
	}
	proof := &PairProof{Target: x.target.Project, Chart: x.target.Chart, From: sideRecord(from), To: sideRecord(to)}
	if !inventory {
		if proof.Lines, lines.fromSides, lines.toSides, err = x.linesRecord(ctx, r, pair.Repo, lines.from, lines.to, lines); err != nil {
			return chartrun.Extraction{}, err
		}
	}
	for _, s := range []*side{from, to} {
		if s.problem != "" {
			return chartrun.Extraction{}, &extract.Withheld{Reason: fmt.Sprintf("%s at %s: %s", x.target.Chart.Name, s.tag, s.problem), Proof: proof}
		}
	}
	if inventory {
		return chartrun.Extraction{Proof: proof}, nil
	}
	mapped := x.target.AnchorMapping != nil
	if mapped {
		proof.Mapping = x.mappingRecord()
		if x.appVersionGate(pair, from, to) != "" {
			return chartrun.Extraction{}, &extract.Withheld{Reason: fmt.Sprintf("%s: %s at %s and %s", ReasonMappingAppVersion, x.target.Chart.Name, from.tag, to.tag), Proof: proof}
		}
		// Checked before any derivation: a missing or open schema is a
		// named withhold, never an empty rule list read as "nothing refused".
		if reason := schemaGate(from, to); reason != "" {
			return chartrun.Extraction{}, &extract.Withheld{Reason: fmt.Sprintf("%s: %s at %s and %s", reason, x.target.Chart.Name, from.tag, to.tag), Proof: proof}
		}
	}
	var candidates []chartrun.Candidate
	kube, kubeC := x.kubeVersion(pair, from, to)
	proof.KubeVersion = kube
	req, reqC := x.required(pair, from, to)
	proof.Required = req
	rem, remC := x.removed(pair, from, to)
	proof.Removed = rem
	// A rule is widened to both whole lines only when the cross-product
	// proof holds (ranges.go); the anchor derivation above is unchanged.
	lines.fromSides[0], lines.toSides[0] = from, to
	proof.Lines.RangeOutcome, proof.Lines.Ranges = x.ranges(pair, lines, map[string]*chartrun.Candidate{kindKube: kubeC, kindRequired: reqC, kindRemoved: remC})
	for _, c := range []*chartrun.Candidate{kubeC, reqC, remC} {
		if c != nil {
			candidates = append(candidates, *c)
		}
	}
	proof.Soft = softFacts(from, to)
	unread, c := x.unread(pair, from, to)
	proof.Soft.Unread = unread
	if c != nil {
		candidates = append(candidates, *c)
	}
	changed, c := x.changedDefaults(pair, from, to)
	proof.Soft.Changed = changed
	if c != nil {
		candidates = append(candidates, *c)
	}
	proof.Completeness = completeness(proof)
	if mapped && !mappedTargetsEmitRules {
		// Inert: the derivation above is the proof; no rule leaves it.
		proof.Rules = []string{}
		return chartrun.Extraction{}, &extract.Withheld{Reason: fmt.Sprintf("%s: %s at %s and %s", ReasonMappedInert, x.target.Chart.Name, from.tag, to.tag), Proof: proof}
	}
	for _, c := range candidates {
		proof.Rules = append(proof.Rules, c.Rule.ID)
	}
	if proof.Rules == nil {
		proof.Rules = []string{}
	}
	return chartrun.Extraction{Candidates: candidates, Proof: proof}, nil
}

// linesRecord reads every other final release of both lines (Chart.yaml,
// values.yaml and the schema) and records whether each reads completely.
// It returns the releases as read, one per tag of each line; the anchor's
// slot is nil (Extract reads the anchors). A release that does not read
// never withholds the pair: it keeps the pair's rules anchor-only. The
// releases are read against the same two lines, so a stale release version
// withholds there as it does at an anchor.
func (x *Extractor) linesRecord(ctx context.Context, r extract.PinnedReader, repo extract.RepoRef, from, to *releaseLine, lines *pairLines) (*LinesRecord, []*side, []*side, error) {
	rec := &LinesRecord{}
	var sides [2][]*side
	for i, l := range []*releaseLine{from, to} {
		lr := LineRecord{Line: l.key(), Problem: l.Problem, Releases: []LineTag{}}
		sides[i] = make([]*side, len(l.Tags))
		for j, t := range l.Tags {
			if err := ctx.Err(); err != nil {
				return nil, nil, nil, err
			}
			lt := LineTag{Tag: t.Name, Commit: t.Commit, Version: l.Versions[j], Anchor: j == 0}
			if j > 0 && l.Problem == "" {
				s, err := x.readSide(r, repo, t.Name, t.Commit, l.Versions[j], false, lines)
				if err != nil {
					return nil, nil, nil, err
				}
				lt.Problem = s.problem
				lt.Placeholder = s.placeholder
				sides[i][j] = s
			}
			lr.Releases = append(lr.Releases, lt)
		}
		if i == 0 {
			rec.From = lr
		} else {
			rec.To = lr
		}
	}
	return rec, sides[0], sides[1], nil
}

func slug(v string) string { return strings.ReplaceAll(v, ".", "-") }

func (x *Extractor) ruleID(pair extract.VersionPair, kind string) (string, error) {
	id := fmt.Sprintf("%s.helm-values.%s.%s-to-%s.%s", x.target.Project, x.target.Chart.Name, slug(pair.From), slug(pair.To), kind)
	if len(id) > maxIDBytes {
		return "", fmt.Errorf("rule id %s is %d bytes, over %d", id, len(id), maxIDBytes)
	}
	return id, nil
}

func (x *Extractor) subject(pair extract.VersionPair) chartrun.Subject {
	chart := x.target.Chart
	return chartrun.Subject{Component: x.target.Component, Chart: &chart, From: pair.From, To: pair.To}
}

// kubeVersion derives the Kubernetes lower bound rule.
func (x *Extractor) kubeVersion(pair extract.VersionPair, from, to *side) (*KubeRecord, *chartrun.Candidate) {
	return x.kubeVersionFor(pair, from, to, pair.To)
}

// kubeVersionFor is kubeVersion with the later chart named as toLabel in
// the next action: the anchor version, or its whole line for a ranged rule.
func (x *Extractor) kubeVersionFor(pair extract.VersionPair, from, to *side, toLabel string) (*KubeRecord, *chartrun.Candidate) {
	rec := &KubeRecord{From: parseKubeVersion(from.meta.KubeVersion), To: parseKubeVersion(to.meta.KubeVersion)}
	switch {
	case rec.To.Shape == "absent":
		rec.Outcome = "no rule: the later chart declares no kubeVersion"
		return rec, nil
	case rec.To.Shape == "other":
		rec.Outcome = "no rule: the later kubeVersion is not a single lower bound"
		return rec, nil
	case !rec.To.PreRelease:
		rec.Outcome = "no rule: the later kubeVersion has no -0 suffix, so Helm also refuses cluster versions with a vendor suffix at or above the bound, which a declared X.Y.Z version cannot show"
		return rec, nil
	}
	fromMin := "0.0.0"
	if rec.From.Shape == "minimum" {
		fromMin = rec.From.Minimum
	}
	if compareVersions(rec.To.Minimum, fromMin) <= 0 {
		rec.Outcome = "no rule: the later lower bound is not above the earlier one"
		return rec, nil
	}
	id, err := x.ruleID(pair, "kube-version")
	if err != nil {
		rec.Outcome = "no rule: " + err.Error()
		return rec, nil
	}
	rec.Outcome = "rule"
	sources := []extract.SourceRef{{ID: "chart-yaml-" + slug(pair.To), Repo: pair.Repo, Commit: pair.ToCommit, Path: to.chartYAML, StartLine: to.meta.KubeVersionLine, EndLine: to.meta.KubeVersionLine}}
	if from.meta.KubeVersionLine > 0 {
		sources = append([]extract.SourceRef{{ID: "chart-yaml-" + slug(pair.From), Repo: pair.Repo, Commit: pair.FromCommit, Path: from.chartYAML, StartLine: from.meta.KubeVersionLine, EndLine: from.meta.KubeVersionLine}}, sources...)
	}
	t := x.target
	return rec, &chartrun.Candidate{
		Project: t.Project,
		Description: fmt.Sprintf("The %s chart %s (%s) declares kubeVersion %q, so Helm refuses to install or upgrade it on Kubernetes below %s; chart %s declared %s. Derived from Chart.yaml at both release tags. Helm's --skip-schema-validation does not bypass this check; a cluster version is compared by its X.Y.Z.",
			t.Chart.Name, pair.To, t.Name, rec.To.Constraint, rec.To.Minimum, pair.From, kubeLabel(rec.From)) + placeholderNote(from, to),
		RequiredFacts: []extract.Fact{},
		Rule: chartrun.Rule{
			ID: id, Operator: "require_component_version", Subject: x.subject(pair),
			Dependency: &chartrun.Dependency{Side: "proposed", Component: KubernetesComponent, Comparison: "gte", Version: rec.To.Minimum},
			ReasonCode: ReasonKubeVersion,
			NextAction: boundNext(fmt.Sprintf("upgrade Kubernetes to %s or later before upgrading the %s chart to %s; Helm refuses the chart on an older cluster", rec.To.Minimum, t.Chart.Name, toLabel)),
		},
		Sources: sources,
	}
}

func kubeLabel(k KubeMinimum) string {
	if k.Shape == "absent" {
		return "no kubeVersion"
	}
	return fmt.Sprintf("kubeVersion %q", k.Constraint)
}

func boundNext(s string) string {
	if len(s) <= maxNext {
		return s
	}
	return s[:maxNext]
}

// Required-key classes.
const (
	ClassRule            = "rule"
	ClassDefault         = "default"
	ClassNullDefault     = "null-default"
	ClassAlready         = "already-required"
	ClassInactive        = "inactive-ancestor"
	ClassEmptyAncestor   = "empty-ancestor"
	ClassSubchart        = "subchart"
	ClassUnexpressible   = "unexpressible" // its member would be over the 128-byte bound
	ClassOverBound       = "over-bound"
	ClassOpaqueSubcharts = "packaged-subchart"
)

// requirement classifies one required key at one side: whether the
// defaults alone satisfy it.
func requirement(s *side, p []string) string {
	if s.subchartKey(p) {
		return ClassSubchart
	}
	if s.opaqueSubcharts {
		return ClassOpaqueSubcharts
	}
	for i := 1; i < len(p); i++ {
		v, ok := helmvaluespath.ValueAt(s.values, p[:i])
		if !ok || v == nil {
			return ClassInactive
		}
		m, isMap := v.(map[string]any)
		if !isMap {
			return ClassInactive
		}
		if len(m) == 0 {
			return ClassEmptyAncestor
		}
	}
	if v, ok := helmvaluespath.ValueAt(s.values, p); ok {
		if v == nil {
			return ClassNullDefault
		}
		return ClassDefault
	}
	return ClassRule
}

// required derives the require_set_member rule: keys the later schema
// requires, under ancestors its defaults set, with no default of their own,
// that the earlier chart's defaults satisfied (or did not require).
func (x *Extractor) required(pair extract.VersionPair, from, to *side) (*RequiredRecord, *chartrun.Candidate) {
	return x.requiredFor(pair, from, to, pair.To)
}

// requiredFor is required with the later chart named as toLabel in the
// next action.
func (x *Extractor) requiredFor(pair extract.VersionPair, from, to *side, toLabel string) (*RequiredRecord, *chartrun.Candidate) {
	rec := &RequiredRecord{Keys: []KeyClass{}, Opaque: []OpaqueNode{}}
	if to.schema == nil {
		rec.Outcome = "no rule: the later chart has no values.schema.json"
		return rec, nil
	}
	walk := walkSchema(to.schema)
	rec.Opaque = append(rec.Opaque, walk.Opaque...)
	fromRequired := map[string]bool{}
	if from.schema != nil {
		for _, p := range walkSchema(from.schema).Required {
			fromRequired[strings.Join(p, "\x00")] = true
		}
	}
	var members []string
	for _, p := range walk.Required {
		class := requirement(to, p)
		if class == ClassRule && fromRequired[strings.Join(p, "\x00")] && requirement(from, p) == ClassRule {
			class = ClassAlready
		}
		m, ok := helmvaluespath.Member(p)
		if class == ClassRule && !ok {
			class = ClassUnexpressible
		}
		rec.Keys = append(rec.Keys, KeyClass{Path: helmvaluespath.DisplayPath(p), Class: class})
		if class == ClassRule {
			members = append(members, m)
		}
	}
	if len(members) == 0 {
		rec.Outcome = "no rule: no required key lost its default"
		return rec, nil
	}
	members = sortedUnique(members)
	if len(members) > maxRuleMembers {
		for i := range rec.Keys {
			if rec.Keys[i].Class == ClassRule {
				rec.Keys[i].Class = ClassOverBound
			}
		}
		rec.Outcome = fmt.Sprintf("no rule: %d keys, over the bound of %d members per rule", len(members), maxRuleMembers)
		return rec, nil
	}
	id, err := x.ruleID(pair, "required-values")
	if err != nil {
		rec.Outcome = "no rule: " + err.Error()
		return rec, nil
	}
	rec.Outcome = "rule"
	t := x.target
	return rec, &chartrun.Candidate{
		Project:       t.Project,
		Description:   fmt.Sprintf("The values schema of the %s chart %s (%s) requires %d key(s) that its default values do not set, which chart %s's defaults satisfied: Helm refuses the upgrade unless the supplied values set each one. Derived from values.schema.json and values.yaml at both release tags; keys under subchart or global values are not checked. Helm's --skip-schema-validation bypasses the check.", t.Chart.Name, pair.To, t.Name, len(members), pair.From) + placeholderNote(from, to),
		RequiredFacts: []extract.Fact{x.valuesFact()},
		Rule: chartrun.Rule{
			ID: id, Operator: constraintengine.OperatorRequireSetMember, Subject: x.subject(pair),
			SetCondition: &extract.SetCondition{Side: "proposed", Component: t.Component, FactID: t.FactID(), Members: members},
			ReasonCode:   ReasonRequired,
			NextAction:   boundNext(fmt.Sprintf("set every listed key in the values supplied for the %s chart %s; its values schema requires each and the chart sets no default", t.Chart.Name, toLabel)),
		},
		Sources: []extract.SourceRef{
			{ID: "values-schema-" + slug(pair.To), Repo: pair.Repo, Commit: pair.ToCommit, Path: to.schemaJSON},
			{ID: "values-yaml-" + slug(pair.To), Repo: pair.Repo, Commit: pair.ToCommit, Path: to.valuesYAML},
		},
	}
}

func (x *Extractor) valuesFact() extract.Fact {
	t := x.target
	return extract.Fact{
		Side: "proposed", ID: t.FactID(), Component: t.Component, Type: string(constraintengine.FactSet),
		Description: fmt.Sprintf("Key paths (through mappings only) of the values supplied for the %s chart whose value is not null, before the chart's defaults are merged: keys joined by \".\" when every key is over [A-Za-z0-9_/-] and the first starts with a letter or digit, otherwise the documented escaped form \"k..\" followed by the keys joined by \"..\", each byte outside [A-Za-z0-9/-] written as _ and two upper-case hex digits. Complete only when every values source of the release is read.", t.Chart.Name),
	}
}

// Removed-key classes.
const (
	ClassRejected       = "rejected"
	ClassStillDefaulted = "still-defaulted"
	ClassWasRejected    = "already-rejected"
	ClassOpaque         = "opaque"
)

// removed derives the forbid_set_member rule: values keys the earlier
// chart used (in its defaults or its schema) that the later schema refuses
// as unknown keys of a closed object.
func (x *Extractor) removed(pair extract.VersionPair, from, to *side) (*RemovedRecord, *chartrun.Candidate) {
	return x.removedFor(pair, from, to, pair.To)
}

// removedFor is removed with the later chart named as toLabel in the next
// action.
func (x *Extractor) removedFor(pair extract.VersionPair, from, to *side, toLabel string) (*RemovedRecord, *chartrun.Candidate) {
	rec := &RemovedRecord{Keys: []KeyClass{}, Counts: map[string]int{}}
	if to.schema == nil {
		rec.Outcome = "no rule: the later chart has no values.schema.json"
		return rec, nil
	}
	cands := map[string][]string{}
	for _, p := range helmvaluespath.ValuePaths(from.values) {
		cands[strings.Join(p, "\x00")] = p
	}
	if from.schema != nil {
		for _, p := range schemaPaths(from.schema) {
			cands[strings.Join(p, "\x00")] = p
		}
	}
	keys := make([]string, 0, len(cands))
	for k := range cands {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rec.Candidates = len(keys)
	prefixes := map[string]bool{}
	var members []string
	for _, k := range keys {
		p := cands[k]
		class, shown := "", ""
		switch {
		case to.subchartKey(p) || from.subchartKey(p):
			class = ClassSubchart
		case to.opaqueSubcharts:
			class = ClassOpaqueSubcharts
		default:
			prefix, ok, reason := rejection(to.schema, p)
			switch {
			case !ok && strings.HasPrefix(reason, "opaque"):
				class, shown = ClassOpaque, reason
			case !ok && reason == "every key is declared":
				class = "declared"
			case !ok && strings.HasPrefix(reason, "open"):
				class = "open"
			case !ok:
				class, shown = ClassOpaque, reason
			default:
				pk := strings.Join(prefix, "\x00")
				if prefixes[pk] {
					class = "same-prefix"
					break
				}
				prefixes[pk] = true
				shown = helmvaluespath.DisplayPath(prefix)
				m, expressible := helmvaluespath.Member(prefix)
				switch {
				case present(to.values, prefix):
					class = ClassStillDefaulted
				case from.schema != nil && wasRejected(from.schema, prefix):
					class = ClassWasRejected
				case !expressible:
					class = ClassUnexpressible
				default:
					class = ClassRejected
					members = append(members, m)
				}
			}
		}
		rec.Counts[class]++
		if class != "declared" && class != "open" && class != "same-prefix" {
			rec.Keys = append(rec.Keys, KeyClass{Path: helmvaluespath.DisplayPath(p), Class: class, Detail: shown})
		}
	}
	if len(members) == 0 {
		rec.Outcome = "no rule: the later schema refuses no key the earlier chart used"
		return rec, nil
	}
	members = sortedUnique(members)
	if len(members) > maxRuleMembers {
		rec.Outcome = fmt.Sprintf("no rule: %d keys, over the bound of %d members per rule", len(members), maxRuleMembers)
		return rec, nil
	}
	id, err := x.ruleID(pair, "removed-values")
	if err != nil {
		rec.Outcome = "no rule: " + err.Error()
		return rec, nil
	}
	rec.Outcome = "rule"
	t := x.target
	sources := []extract.SourceRef{{ID: "values-yaml-" + slug(pair.From), Repo: pair.Repo, Commit: pair.FromCommit, Path: from.valuesYAML}}
	if from.schema != nil {
		sources = append(sources, extract.SourceRef{ID: "values-schema-" + slug(pair.From), Repo: pair.Repo, Commit: pair.FromCommit, Path: from.schemaJSON})
	}
	sources = append(sources, extract.SourceRef{ID: "values-schema-" + slug(pair.To), Repo: pair.Repo, Commit: pair.ToCommit, Path: to.schemaJSON})
	return rec, &chartrun.Candidate{
		Project:       t.Project,
		Description:   fmt.Sprintf("The values schema of the %s chart %s (%s) no longer admits %d key(s) that chart %s's values or schema used: each lies in an object the schema closes (additionalProperties false), so Helm refuses supplied values that set one. Derived from values.yaml and values.schema.json at both release tags; keys under subchart or global values are not checked. Helm's --skip-schema-validation bypasses the check.", t.Chart.Name, pair.To, t.Name, len(members), pair.From) + placeholderNote(from, to),
		RequiredFacts: []extract.Fact{x.valuesFact()},
		Rule: chartrun.Rule{
			ID: id, Operator: constraintengine.OperatorForbidSetMember, Subject: x.subject(pair),
			SetCondition: &extract.SetCondition{Side: "proposed", Component: t.Component, FactID: t.FactID(), Members: members},
			ReasonCode:   ReasonNotAllowed,
			NextAction:   boundNext(fmt.Sprintf("remove or rename every listed key in the values supplied for the %s chart %s; its values schema no longer admits them", t.Chart.Name, toLabel)),
		},
		Sources: sources,
	}
}

// wasRejected reports whether the earlier schema already refused prefix:
// a user could not have set it, so the later refusal changes nothing.
func wasRejected(s schemaNode, prefix []string) bool {
	got, ok, _ := rejection(s, prefix)
	return ok && len(got) <= len(prefix)
}

// schemaPaths lists every key path the schema declares through properties
// of readable objects.
func schemaPaths(root schemaNode) [][]string {
	var out [][]string
	var visit func(n schemaNode, p []string)
	visit = func(n schemaNode, p []string) {
		if n.opaqueReason(len(p) == 0) != "" {
			return
		}
		props, _ := n["properties"].(map[string]any)
		keys := make([]string, 0, len(props))
		for k := range props {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			q := helmvaluespath.AppendPath(p, k)
			out = append(out, q)
			if child, _, reason := n.property(k); reason == "" && !child.leaf() {
				visit(child, q)
			}
		}
	}
	visit(root, nil)
	return out
}

func sortedUnique(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	return compactStrings(out)
}

// softFacts records what changed that Helm does not refuse: defaults the
// later chart removed or changed, and values the later templates no longer
// reference. They are never rules.
func softFacts(from, to *side) *SoftRecord {
	rec := &SoftRecord{DefaultsRemoved: []string{}, DefaultsChanged: []string{}, ReferencesRemoved: []string{}}
	removed := map[string]bool{}
	for _, p := range helmvaluespath.ValuePaths(from.values) {
		if len(p) > 1 && removed[strings.Join(p[:len(p)-1], "\x00")] {
			removed[strings.Join(p, "\x00")] = true
			continue
		}
		v, ok := helmvaluespath.ValueAt(to.values, p)
		if !ok || v == nil {
			removed[strings.Join(p, "\x00")] = true
			rec.DefaultsRemoved = append(rec.DefaultsRemoved, helmvaluespath.DisplayPath(p))
			continue
		}
		old, _ := helmvaluespath.ValueAt(from.values, p)
		if scalar(old) && scalar(v) && fmt.Sprint(old) != fmt.Sprint(v) {
			rec.DefaultsChanged = append(rec.DefaultsChanged, helmvaluespath.DisplayPath(p))
		}
	}
	toRefs := map[string]bool{}
	for _, p := range to.templates.Paths {
		toRefs[p] = true
	}
	for _, p := range from.templates.Paths {
		if !toRefs[p] {
			rec.ReferencesRemoved = append(rec.ReferencesRemoved, p)
		}
	}
	return rec
}

func scalar(v any) bool {
	switch v.(type) {
	case map[string]any, []any, nil:
		return false
	}
	return true
}

// completeness accounts for every key the derivation considered: each
// required key and each earlier key has exactly one class.
func completeness(p *PairProof) *Completeness {
	c := &Completeness{}
	if p.Required != nil {
		c.RequiredKeys = len(p.Required.Keys)
		c.SchemaOpaque = len(p.Required.Opaque)
	}
	if p.Removed != nil {
		c.EarlierKeys = p.Removed.Candidates
		for _, n := range p.Removed.Counts {
			c.EarlierKeysClassified += n
		}
	}
	if earlier, later := p.From, p.To; earlier != nil && later != nil {
		c.TemplatesRefused = len(earlier.Templates.Refused) + len(later.Templates.Refused)
	}
	return c
}
