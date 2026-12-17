// SPDX-License-Identifier: AGPL-3.0-only

package helmvalues

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/helmvaluespath"
)

// chartMeta is what the extractor reads from Chart.yaml (or a single
// Chart.<word>.yaml template).
type chartMeta struct {
	Name       string
	Version    string // strict X.Y.Z after removing one leading "v"
	RawVersion string // version as written in the metadata file
	// VersionLine is the 1-based line of the top-level version key.
	VersionLine int
	// PlaceholderLine and PlaceholderStatement record the 1-based line and
	// trimmed comment text of a recognized placeholder statement in the
	// contiguous comment block immediately above VersionLine, if any.
	PlaceholderLine      int
	PlaceholderStatement string
	// AppVersion is the appVersion as written, "" when absent or null. A
	// value that is not a string is kept as read (rendered), so it is never
	// taken for an absent one; being no strict X.Y.Z, it corroborates nothing.
	AppVersion string
	// KubeVersion is the kubeVersion constraint as written, "" when
	// absent; KubeVersionLine is its line.
	KubeVersion     string
	KubeVersionLine int
	// Dependencies are the names and aliases of the declared
	// dependencies: the top-level values keys Helm fills with subchart
	// values.
	Dependencies []string
}

var strictVersionRE = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)

// normalVersion removes one leading "v" and accepts strict X.Y.Z only:
// pre-releases, build metadata and two-part versions are not guessed at.
func normalVersion(v string) (string, bool) {
	v = strings.TrimPrefix(v, "v")
	return v, strictVersionRE.MatchString(v)
}

const maxPlaceholderStatementBytes = 200

// placeholderStatementPatterns is the closed set of deterministic comment
// patterns recognized in the contiguous comment block immediately above the
// top-level version field. Every pattern requires the comment to name the
// version field and state that it is set or replaced at build or release time
// or by a build or release tool.
var placeholderStatementPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bversion\b.{0,80}\b(?:is|are)\s+(?:(?:replaced|overwritten|injected|populated)\b.{0,80}\b(?:release|build)\b|(?:set|updated)\b.{0,40}\b(?:by\s+(?:the\s+|a\s+|an\s+|our\s+)?(?:\w+\s+){0,2}(?:tool|script|pipeline|workflow|automation)\b|at\s+(?:build|release)[-\s]?time|during\s+(?:build|release)))`),
	regexp.MustCompile(`(?i)\bversion\b.{0,120}\b(?:replace|set|overwrite|update)\s+(?:it|this|them|the\s+version)\b.{0,40}\b(?:at\s+(?:build|release)[-\s]?time|during\s+(?:build|release)|by\s+(?:the\s+)?(?:release|build))\b`),
}

// placeholderNegationRE refuses a comment that negates the replacement action:
// a negation word directly before the verb, or "no", "nothing" or "nobody"
// earlier in the same sentence, at most 40 bytes before the verb and never
// across a full stop or a semicolon ("no tool will replace it").
var placeholderNegationRE = regexp.MustCompile(`(?i)\b(?:(?:not|never|do\s+not|don't|won't|cannot|can't|isn't|unless)\s+(?:be\s+)?|(?:nothing|nobody|no)\b[^.;]{0,40}\b)(?:set|replaced|replace|updated|update|overwritten|overwrite|injected|populated)\b`)

// findPlaceholderStatement scans the contiguous comment block immediately
// preceding versionLine (1-based) and returns the first line (in file order)
// that matches placeholderStatementPatterns without matching
// placeholderNegationRE. Comments separated from versionLine by a blank line
// or another YAML key are ignored.
func findPlaceholderStatement(data []byte, versionLine int) (int, string) {
	if versionLine <= 1 {
		return 0, ""
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	if versionLine > len(lines) {
		return 0, ""
	}
	start := versionLine - 1
	for start > 0 {
		trimmed := strings.TrimSpace(lines[start-1])
		if !strings.HasPrefix(trimmed, "#") {
			break
		}
		start--
	}
	for i := start; i < versionLine-1; i++ {
		trimmed := strings.TrimSpace(lines[i])
		if len(trimmed) > maxPlaceholderStatementBytes {
			continue
		}
		if placeholderNegationRE.MatchString(trimmed) {
			continue
		}
		for _, re := range placeholderStatementPatterns {
			if re.MatchString(trimmed) {
				return i + 1, trimmed
			}
		}
	}
	return 0, ""
}

// parseChartYAML reads Chart.yaml in the strict subset. name and version
// must be strings; kubeVersion, when present, a string; dependencies, when
// present, a list of mappings each with a string name and optional string
// alias.
func parseChartYAML(data []byte) (chartMeta, error) {
	root, v, err := helmvaluespath.DecodeYAML(data)
	if err != nil {
		return chartMeta{}, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return chartMeta{}, fmt.Errorf("Chart.yaml is not a mapping")
	}
	var c chartMeta
	name, ok := m["name"].(string)
	if !ok || name == "" {
		return chartMeta{}, fmt.Errorf("Chart.yaml has no string name")
	}
	c.Name = name
	raw, ok := m["version"].(string)
	if !ok {
		return chartMeta{}, fmt.Errorf("Chart.yaml has no string version")
	}
	if c.Version, ok = normalVersion(raw); !ok {
		return chartMeta{}, fmt.Errorf("Chart.yaml version %q is not X.Y.Z", raw)
	}
	c.RawVersion = raw
	c.VersionLine = helmvaluespath.MappingLine(root, "version")
	c.PlaceholderLine, c.PlaceholderStatement = findPlaceholderStatement(data, c.VersionLine)
	switch av := m["appVersion"].(type) {
	case string:
		c.AppVersion = av
	case nil:
	default:
		// Not a string: kept as read, so a sentinel beside it is refused
		// rather than read as beside no appVersion.
		c.AppVersion = fmt.Sprint(av)
	}
	if kv, present := m["kubeVersion"]; present && kv != nil {
		s, ok := kv.(string)
		if !ok {
			return chartMeta{}, fmt.Errorf("Chart.yaml kubeVersion is not a string")
		}
		c.KubeVersion, c.KubeVersionLine = s, helmvaluespath.MappingLine(root, "kubeVersion")
	}
	deps, err := dependencyKeys(m["dependencies"])
	if err != nil {
		return chartMeta{}, fmt.Errorf("Chart.yaml: %w", err)
	}
	c.Dependencies = deps
	return c, nil
}

// dependencyKeys returns the sorted names and aliases of a dependencies
// list (Chart.yaml, or requirements.yaml of an apiVersion v1 chart).
func dependencyKeys(v any) ([]string, error) {
	if v == nil {
		return nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("dependencies is not a list")
	}
	var out []string
	for _, item := range list {
		d, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("a dependency is not a mapping")
		}
		name, ok := d["name"].(string)
		if !ok || name == "" {
			return nil, fmt.Errorf("a dependency has no string name")
		}
		out = append(out, name)
		if a, present := d["alias"]; present && a != nil {
			alias, ok := a.(string)
			if !ok || alias == "" {
				return nil, fmt.Errorf("a dependency alias is not a string")
			}
			out = append(out, alias)
		}
	}
	sort.Strings(out)
	return compactStrings(out), nil
}

func compactStrings(in []string) []string {
	var out []string
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
}

// minimumRE is the one kubeVersion shape a rule is derived from: a single
// lower bound that admits pre-release versions (the "-0" suffix), so a
// cluster version with a vendor suffix (1.30.2-gke.1) is admitted exactly
// when its X.Y.Z is. Missing minor and patch parts are 0.
var minimumRE = regexp.MustCompile(`^\s*>=\s*v?(0|[1-9][0-9]{0,8})(?:\.(0|[1-9][0-9]{0,8})(?:\.(0|[1-9][0-9]{0,8}))?)?(-0)?\s*$`)

// KubeMinimum is the parse of a kubeVersion constraint.
type KubeMinimum struct {
	// Constraint is the constraint as written.
	Constraint string `json:"constraint"`
	// Minimum is the X.Y.Z lower bound, "" when the constraint is absent
	// or not a single lower bound.
	Minimum string `json:"minimum,omitempty"`
	// PreRelease reports the "-0" suffix.
	PreRelease bool `json:"preRelease"`
	// Shape is "absent", "minimum" or "other".
	Shape string `json:"shape"`
}

// ValidKubeMinimum reports whether a recorded classification matches its constraint.
func ValidKubeMinimum(k KubeMinimum) bool { return parseKubeVersion(k.Constraint) == k }

// parseKubeVersion classifies a kubeVersion constraint. Any upper bound,
// "||", "~", "^", wildcard, hyphen range or exact match is "other": Helm
// refuses versions such a constraint excludes that a lower bound alone
// would admit, so no rule is derived from it.
func parseKubeVersion(c string) KubeMinimum {
	k := KubeMinimum{Constraint: c, Shape: "absent"}
	if strings.TrimSpace(c) == "" {
		return k
	}
	m := minimumRE.FindStringSubmatch(c)
	if m == nil {
		k.Shape = "other"
		return k
	}
	parts := [3]string{m[1], m[2], m[3]}
	for i := range parts {
		if parts[i] == "" {
			parts[i] = "0"
		}
	}
	k.Shape, k.Minimum, k.PreRelease = "minimum", parts[0]+"."+parts[1]+"."+parts[2], m[4] != ""
	return k
}

// compareVersions compares two strict X.Y.Z versions.
func compareVersions(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < 3; i++ {
		x, _ := strconv.ParseUint(pa[i], 10, 64)
		y, _ := strconv.ParseUint(pb[i], 10, 64)
		switch {
		case x < y:
			return -1
		case x > y:
			return 1
		}
	}
	return 0
}

// present reports whether the defaults hold path, null included: Helm keeps a
// chart's own null default through the merge, so the key exists for the schema.
func present(values any, path []string) bool {
	_, ok := helmvaluespath.ValueAt(values, path)
	return ok
}
