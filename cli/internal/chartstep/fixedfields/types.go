// SPDX-License-Identifier: AGPL-3.0-only

// Package fixedfields compares two rendered Kubernetes manifest streams and
// names every object in which a field that the API server does not allow to
// change differs, with the place of the validation code that refuses it.
//
// The package is pure: it reads only the bytes it is given and uses no file,
// network or process. It gives no verdict. A finding holds only if the cluster
// holds what the old render shows and the new render is applied by a normal
// update, not by a replacement. What was not compared is listed, with a reason.
//
// Values are never copied into the result; a finding points at their lines.
package fixedfields

import "errors"

// Bounds of one input stream. The document, node and depth bounds of the
// manifest reader apply as well.
const MaxRenderBytes = 8 << 20

var (
	// ErrTarget reports a target minor that the tables do not cover.
	ErrTarget = errors.New("the target Kubernetes minor is not covered")
	// ErrRenderedFor reports renders that were not made for the target minor.
	ErrRenderedFor = errors.New("the renders were not made for the target Kubernetes minor")
	// ErrInput reports a stream that is missing, too large or cannot be read.
	ErrInput = errors.New("a rendered manifest stream cannot be read")
)

// Input holds the streams to compare.
type Input struct {
	// Old is the render of the installed version.
	Old []byte
	// OldAgain is a second render of the installed version, or nil. A field
	// that differs between Old and OldAgain is not compared.
	OldAgain []byte
	// New is the render of the proposed version.
	New []byte
	// Target is the Kubernetes minor of the cluster, for example "1.33".
	Target string
	// RenderedFor is the Kubernetes minor all renders were made for. It must
	// equal Target.
	RenderedFor string
}

// Object identifies one object.
type Object struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Namespace  string `json:"namespace"`
	Name       string `json:"name"`
}

// Position is where a field is written in one render.
type Position struct {
	// Present is false when the render does not write the field.
	Present bool `json:"present"`
	// Document is the 0-based index among the non-empty documents.
	Document int `json:"document"`
	// Item is the 0-based index inside a list document, or -1.
	Item int `json:"item"`
	// Line is the 1-based line of the field, or of the object when the field
	// is not written.
	Line int `json:"line"`
}

// Evidence is the place in the Kubernetes source that refuses the change.
type Evidence struct {
	File string `json:"file"`
	// Line is a line, a range ("902-920") or a list ("184,186").
	Line   string `json:"line"`
	Tag    string `json:"tag"`
	Commit string `json:"commit"`
}

// Finding is one field that differs and may not change.
type Finding struct {
	Object   Object   `json:"object"`
	Path     string   `json:"path"`
	Rule     string   `json:"rule"`
	Old      Position `json:"old"`
	New      Position `json:"new"`
	Evidence Evidence `json:"evidence"`
	// Repeated is true when a second render of the installed version was
	// given and wrote this field the same way.
	Repeated bool `json:"repeated"`
}

// Reason says why something was not compared.
type Reason string

const (
	// KindNotInTables: the tables say nothing about this kind.
	KindNotInTables Reason = "KIND_NOT_IN_TABLES"
	// APIVersionNotInTables: the kind is covered in another apiVersion only.
	APIVersionNotInTables Reason = "API_VERSION_NOT_IN_TABLES"
	// FieldNotInTables: the field differs and the tables say nothing about it
	// at the target minor.
	FieldNotInTables Reason = "FIELD_NOT_IN_TABLES"
	// DefaultNotCited: the renders differ only in what one of them leaves out,
	// or in how a value is spelled, and the value the server compares is not
	// known from a cited source.
	DefaultNotCited Reason = "DEFAULT_NOT_CITED"
	// LivingState: whether the change is refused depends on the object in the
	// cluster.
	LivingState Reason = "LIVING_STATE"
	// FeatureGate: whether the change is refused depends on a feature gate.
	FeatureGate Reason = "FEATURE_GATE"
	// PayloadNotRead: Secret payloads are not read.
	PayloadNotRead Reason = "SECRET_PAYLOAD_NOT_READ"
	// SelfDifference: two renders of the installed version wrote the object
	// differently.
	SelfDifference Reason = "OLD_RENDERS_DIFFER"
	// NoSecondRender: no second render of the installed version was given.
	NoSecondRender Reason = "NO_SECOND_OLD_RENDER"
	// DocumentNotRead: the manifest reader did not use a document.
	DocumentNotRead Reason = "DOCUMENT_NOT_READ"
	// DuplicateObject: a render writes the same object twice.
	DuplicateObject Reason = "DUPLICATE_OBJECT"
	// NameMissing: an object without metadata.name cannot be paired.
	NameMissing Reason = "NAME_MISSING"
	// NamespaceOneSide: an object states its namespace in one render only.
	NamespaceOneSide Reason = "NAMESPACE_STATED_ON_ONE_SIDE"
	// Hook: the annotations say the object is created anew, not updated.
	Hook Reason = "HOOK_OR_RECREATED"
)

// Gap is one thing that was not compared. Object is empty when the gap is not
// about one object.
type Gap struct {
	Object Object `json:"object"`
	Path   string `json:"path"`
	Rule   string `json:"rule"`
	Reason Reason `json:"reason"`
	// Side and Document locate an unread document: "old", "old-again", "new".
	Side     string `json:"side"`
	Document int    `json:"document"`
}

// Unfixed is a checked object of a kind in which no field is fixed.
type Unfixed struct {
	Object   Object   `json:"object"`
	Evidence Evidence `json:"evidence"`
}

// Result is what a comparison saw.
type Result struct {
	// Checked names the built-in objects written by both renders whose kind is
	// in the tables. A field of one of them that was not compared is listed in
	// NotChecked.
	Checked []Object `json:"checked"`
	// NoFixedField names those of Checked whose kind has no fixed field beyond
	// its name and namespace, with the check of an update that shows it.
	NoFixedField []Unfixed `json:"noFixedField"`
	Findings     []Finding `json:"findings"`
	// NotCovered names the changed custom resources: objects of an API group
	// the Kubernetes project does not ship. The tables say nothing about them.
	NotCovered []Object `json:"notCovered"`
	NotChecked []Gap    `json:"notChecked"`
	// LeftOut names the objects that are created anew, not updated.
	LeftOut []Gap `json:"leftOut"`
	// Added and Removed name the objects written by one side only. A renamed
	// object appears in both.
	Added   []Object `json:"added"`
	Removed []Object `json:"removed"`
}
