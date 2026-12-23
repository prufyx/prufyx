// SPDX-License-Identifier: AGPL-3.0-only

// Package valuechecks reads two chart packages and the values a user sets and
// answers three questions about the step from the old chart to the new one:
//
//   - which values the user sets are no longer read by the new chart;
//   - which values the new chart's values schema refuses;
//   - whether the new chart's kubeVersion admits the user's Kubernetes version.
//
// The package is pure: it reads only what it is given and uses no file, network
// or process. Nothing is rendered or run. It gives no verdict. A rule answers
// for something only when the result has neither a finding nor a gap for it;
// whatever was not compared is listed in NotChecked with a reason. The dropped
// values rule and the schema rule read chart text only and therefore always
// carry a gap: they can report a finding, never that there is none.
//
// Values are never copied into the result; a finding names a key path and
// points at its line.
package valuechecks

import "errors"

// Bounds of the input.
const (
	// MaxFileBytes bounds the user's values and one file of a chart. A larger
	// chart file is not read, and the result says so.
	MaxFileBytes = 1 << 20
	// MaxChartBytes bounds all files of one chart.
	MaxChartBytes = 32 << 20
)

// ErrInput reports values or a whole chart over the bound. Anything else that
// cannot be read is a gap, not an error.
var ErrInput = errors.New("a chart or the values are over the size limit")

// Chart is one unpacked chart package: slash separated paths relative to the
// chart root ("Chart.yaml", "templates/a.yaml", "charts/x/values.yaml") and
// the bytes of each file.
type Chart map[string][]byte

// Input holds what is compared.
type Input struct {
	// Old is the installed chart.
	Old Chart
	// New is the proposed chart.
	New Chart
	// Values is the user's values file, one YAML document.
	Values []byte
	// Kubernetes is the version of the user's cluster, "1.33" or "1.33.2".
	Kubernetes string
}

// The rules.
const (
	RuleDroppedValue = "dropped-value"
	RuleValuesSchema = "values-schema"
	RuleKubeVersion  = "kube-version"
)

// Position is a place in one input.
type Position struct {
	// Present is false when the input does not have the place.
	Present bool
	File    string
	// Line is 1-based, or 0 when not known.
	Line int
}

// Finding is one thing the step changes for this user.
type Finding struct {
	Rule string
	// Path is a values key path, or "kubeVersion".
	Path string
	// Old is the place in the old chart, New the place in the new chart.
	Old Position
	New Position
	// Values is the place in the user's values file.
	Values Position
}

// Reason says why something was not compared.
type Reason string

const (
	// NotRendered: the chart was read as text and not rendered.
	NotRendered Reason = "CHART_NOT_RENDERED"
	// ChartUnreadable: a chart is empty or its Chart.yaml cannot be read.
	ChartUnreadable Reason = "CHART_UNREADABLE"
	// DefaultsUnreadable: a values.yaml of the chart cannot be read.
	DefaultsUnreadable Reason = "DEFAULT_VALUES_UNREADABLE"
	// NoTemplates: a chart has no template.
	NoTemplates Reason = "NO_TEMPLATES"
	// TemplateUnreadable: a template does not parse or is too large.
	TemplateUnreadable Reason = "TEMPLATE_UNREADABLE"
	// ValuesEmpty: the user's values set no key.
	ValuesEmpty Reason = "VALUES_EMPTY"
	// ValuesUnreadable: the user's values are not one plain YAML mapping.
	ValuesUnreadable Reason = "VALUES_UNREADABLE"
	// Subchart: the key belongs to a subchart, is global, or is read only by
	// a subchart or library chart.
	Subchart Reason = "SUBCHART"
	// DependencyNotRead: a dependency is declared and not carried unpacked.
	DependencyNotRead Reason = "DEPENDENCY_NOT_READ"
	// WholeObject: the key is read only through a use of a whole object.
	WholeObject Reason = "READ_ONLY_THROUGH_WHOLE_OBJECT"
	// TemplatedKey: the new chart builds a key or a template at run time.
	TemplatedKey Reason = "TEMPLATED_KEY"
	// NotReadByInstalled: the old chart is not seen to read the key either.
	NotReadByInstalled Reason = "NOT_READ_BY_INSTALLED_CHART"
	// ReadOnlyInString: the old chart names the key only in a string it may
	// or may not evaluate.
	ReadOnlyInString Reason = "READ_ONLY_IN_A_STRING"
	// NotesOnly: only the notes of the new chart name the key.
	NotesOnly Reason = "READ_ONLY_BY_NOTES"
	// TooManyReads: a chart reads more, or deeper, than is kept.
	TooManyReads Reason = "TOO_MANY_READS"
	// NullValue: the user sets the key to null.
	NullValue Reason = "NULL_VALUE"
	// SchemaAbsent: the new chart carries no values schema.
	SchemaAbsent Reason = "SCHEMA_ABSENT"
	// SchemaUnreadable: the values schema is not a JSON object.
	SchemaUnreadable Reason = "SCHEMA_UNREADABLE"
	// SchemaNotFollowed: the schema uses something that is not read here.
	SchemaNotFollowed Reason = "SCHEMA_NOT_FOLLOWED"
	// SchemaRefusesDefault: the schema refuses the chart's own default.
	SchemaRefusesDefault Reason = "SCHEMA_REFUSES_OWN_DEFAULT"
	// SchemaValuesNotChecked: only key names are compared with the schema, not
	// types, required keys, enumerations or list items.
	SchemaValuesNotChecked Reason = "SCHEMA_TYPES_AND_REQUIRED_NOT_READ"
	// NoKubeVersion: the new chart states no kubeVersion.
	NoKubeVersion Reason = "NO_KUBEVERSION_STATED"
	// ConstraintNotUnderstood: the kubeVersion has a form not read here.
	ConstraintNotUnderstood Reason = "KUBEVERSION_NOT_UNDERSTOOD"
	// SubchartKubeVersion: a subchart states a kubeVersion of its own.
	SubchartKubeVersion Reason = "SUBCHART_KUBEVERSION_NOT_READ"
	// VersionNotGiven: no Kubernetes version was given.
	VersionNotGiven Reason = "KUBERNETES_VERSION_NOT_GIVEN"
	// VersionNotUnderstood: the Kubernetes version cannot be read.
	VersionNotUnderstood Reason = "KUBERNETES_VERSION_NOT_UNDERSTOOD"
	// VersionPreRelease: the version is, or reads as, a pre-release.
	VersionPreRelease Reason = "KUBERNETES_VERSION_PRERELEASE"
	// VersionPatchNotGiven: the answer depends on the patch version.
	VersionPatchNotGiven Reason = "KUBERNETES_PATCH_NOT_GIVEN"
)

// Gap is one thing that was not compared. Path is empty when the gap is about a
// whole rule.
type Gap struct {
	Rule   string
	Path   string
	Reason Reason
	// Side is "old", "new", "values" or empty.
	Side string
}

// Compared is something a rule looked at and found nothing in. It is not an
// answer for a rule that also has a gap without a path.
type Compared struct {
	Rule string
	Path string
}

// Result is what a comparison saw.
type Result struct {
	Checked    []Compared
	Findings   []Finding
	NotChecked []Gap
}
