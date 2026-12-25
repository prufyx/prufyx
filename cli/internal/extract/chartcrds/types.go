// SPDX-License-Identifier: AGPL-3.0-only

// Package chartcrds lists the CustomResourceDefinitions a packaged chart
// carries, and how they differ between two pinned chart versions: added, no
// longer shipped and changed. It states no verdict and writes no rule.
//
// It reads only bytes given to it, and each input must match its pinned
// digest. Anything it cannot read is reported as a gap and makes the report
// incomplete; an incomplete report says nothing about what it does not list.
package chartcrds

import "errors"

// ErrRefused marks input that is refused outright: a digest that does not
// match, a malformed archive, or input beyond a bound.
var ErrRefused = errors.New("chart definition input refused")

// Bounds of one read. Input beyond any of them is refused, never truncated.
const (
	MaxArchiveBytes  = 32 << 20  // one compressed archive or manifest file
	MaxUnpackedBytes = 128 << 20 // all files of an archive and its nested archives
	MaxFiles         = 4096      // all entries of an archive and its nested archives
	MaxFileBytes     = 4 << 20   // one file that is parsed
	MaxSubchartDepth = 4         // nested charts
	MaxDocuments     = 256       // documents of one file
	MaxNodes         = 500000    // YAML nodes of one document
	MaxDepth         = 100       // YAML nesting of one document
	MaxDefinitions   = 1024      // definitions of one side
)

// Where a definition ships inside a chart.
const (
	// ShipsCRDs is the crds/ directory: installed on first install, never
	// added or updated by an upgrade.
	ShipsCRDs = "crds"
	// ShipsTemplates is a manifest under templates/.
	ShipsTemplates = "templates"
	// ShipsManifest is a definition from a manifest file that is not a chart.
	ShipsManifest = "manifest"
)

// Source is one pinned input: a chart archive, or a manifest file.
type Source struct {
	Data   []byte
	SHA256 string // "sha256:<hex>" of Data; required
}

// Requirement is a set of definitions that the chart does not have to carry
// but that the application needs from a given version on. It cannot be derived
// from a chart: the caller states it and cites where it comes from.
type Requirement struct {
	Name    string
	Cite    string
	AppFrom string // first application version that needs After
	Before  Source // the manifest in use before AppFrom
	After   Source // the manifest needed from AppFrom on
}

// Hop is one chart step.
type Hop struct {
	From, To     Source // chart archives of the same chart
	Requirements []Requirement
}

// Version is one version of a definition.
type Version struct {
	Name         string `json:"name"`
	Served       bool   `json:"served"`
	Storage      bool   `json:"storage"`
	SchemaSHA256 string `json:"schemaSha256"` // without descriptive text
}

// Definition is one CustomResourceDefinition.
type Definition struct {
	Name  string `json:"name"`
	Group string `json:"group"`
	Kind  string `json:"kind"`
	// Chart is the subchart directory, empty for the chart itself.
	Chart string `json:"chart,omitempty"`
	File  string `json:"file"`
	Ships string `json:"ships"`
	// Conditional is true under a subchart declared with a condition or tags.
	Conditional bool      `json:"conditional,omitempty"`
	Versions    []Version `json:"versions"`
	// RestSHA256 covers the spec apart from each version's schema, served and
	// storage.
	RestSHA256 string `json:"restSha256"`
}

// Change is a definition both sides carry, differently.
type Change struct {
	Name string     `json:"name"`
	From Definition `json:"from"`
	To   Definition `json:"to"`
	// Version names.
	SchemaChanged   []string `json:"schemaChanged,omitempty"`
	VersionsAdded   []string `json:"versionsAdded,omitempty"`
	VersionsRemoved []string `json:"versionsRemoved,omitempty"`
	ServedAdded     []string `json:"servedAdded,omitempty"`
	ServedRemoved   []string `json:"servedRemoved,omitempty"`
	StorageChanged  bool     `json:"storageChanged,omitempty"`
	OtherChanged    bool     `json:"otherChanged,omitempty"` // spec outside the versions
	ShipsChanged    bool     `json:"shipsChanged,omitempty"`
}

// SetDiff is the difference between two sets of definitions.
type SetDiff struct {
	Added []Definition `json:"added,omitempty"`
	// Removed definitions are no longer shipped. Whether they leave a cluster
	// depends on how they were installed; an upgrade never deletes one that
	// came from crds/.
	Removed   []Definition `json:"removed,omitempty"`
	Changed   []Change     `json:"changed,omitempty"`
	Unchanged []string     `json:"unchanged,omitempty"`
}

// ChartSide identifies one read chart.
type ChartSide struct {
	Version     string `json:"version"`
	AppVersion  string `json:"appVersion,omitempty"`
	SHA256      string `json:"sha256"`
	Definitions int    `json:"definitions"`
}

// RequiredDiff is a requirement the hop crosses.
type RequiredDiff struct {
	Name         string `json:"name"`
	Cite         string `json:"cite"`
	AppFrom      string `json:"appFrom"`
	BeforeSHA256 string `json:"beforeSha256"`
	AfterSHA256  string `json:"afterSha256"`
	// Needed is every definition the required manifest carries. The difference
	// below is against a baseline that a cluster may not match, so this list,
	// not the difference, is what has to be in place.
	Needed []string `json:"needed"`
	// BaselineFromChart is true when the difference starts from the required
	// definitions the old chart ships, not from the stated manifest.
	BaselineFromChart bool `json:"baselineFromChart,omitempty"`
	SetDiff
}

// Report is the result for one hop.
type Report struct {
	Chart string    `json:"chart"`
	From  ChartSide `json:"from"`
	To    ChartSide `json:"to"`
	SetDiff
	Required []RequiredDiff `json:"required,omitempty"`
	// Complete is false when any part of an input could not be read. An empty
	// list then proves nothing.
	Complete bool     `json:"complete"`
	Gaps     []string `json:"gaps,omitempty"`
}
