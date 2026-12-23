// SPDX-License-Identifier: AGPL-3.0-only

// Package pieces finds two images of one release that the new render holds at
// different versions, although the published install of the new release ships
// them at one version.
//
// Which images belong together is read from the published install alone: the
// images it writes under one registry and repository prefix with one version
// tag. No list of projects or images is written in the code.
//
// The package is pure: it reads only the bytes it is given and uses no file,
// network or process. It gives no verdict and does not claim that anything
// fails. What was not compared is listed, with a reason. Image references are
// the only values copied from the renders.
package pieces

import (
	"errors"

	"github.com/prufyx/prufyx/cli/internal/chartstep/fixedfields"
)

// maxContainers bounds the containers read from one stream. The byte, document
// and depth bounds of the manifest reader apply as well.
const maxContainers = 4096

// ErrInput reports a stream that is missing, too large or cannot be read.
var ErrInput = errors.New("a rendered manifest stream cannot be read")

// Input holds the streams to compare.
type Input struct {
	// Old is the render of the installed version and New the render of the
	// proposed version, both with the user's settings.
	Old, New []byte
	// Install is the published install of the new release: the project's own
	// manifests or its default render. Empty is answered with a gap.
	Install []byte
	// Redact replaces names, namespaces and images with digests.
	Redact bool
}

// The sides a gap names.
const (
	SideOld     = "old"
	SideNew     = "new"
	SideInstall = "install"
)

// Place is where an image is written in the new render.
type Place struct {
	// Document is the 1-based number among the non-empty documents.
	Document int
	// Line is the 1-based line of the image key.
	Line int
}

// Change says what a container's version did from the old render to the new.
type Change string

const (
	Raised    Change = "RAISED"
	Unchanged Change = "UNCHANGED"
	Lowered   Change = "LOWERED"
	// NotKnown: the old render has no readable counterpart, or the versions
	// cannot be put in order.
	NotKnown Change = "NOT_KNOWN"
)

// Use is one container of the new render that runs an image of a group.
type Use struct {
	Object    fixedfields.Object
	Container string
	// Image is the reference as the render writes it.
	Image  string
	Path   string
	Place  Place
	Change Change
}

// Suggestion is one line to change.
type Suggestion struct {
	Object    fixedfields.Object
	Container string
	Path      string
	Place     Place
	// Image is what the line holds now, Suggested what it should hold.
	Image     string
	Suggested string
}

// Direction says whether the finding can say which side to change.
type Direction string

const (
	// ToRaised: some were raised to one version and the others were not.
	ToRaised       Direction = "TO_RAISED"
	NoneChanged    Direction = "NONE_CHANGED"
	AllChanged     Direction = "ALL_CHANGED"
	DirectionUnset Direction = "NOT_KNOWN"
)

// Group is a set of images the published install ships at one version.
type Group struct {
	// Repositories are registry and repository path, in the order the install
	// writes them.
	Repositories []string
	Version      string
}

// Finding is one group whose images are at different versions in the new render.
type Finding struct {
	Group     Group
	Uses      []Use
	Direction Direction
	// Suggestions is empty unless Direction is ToRaised.
	Suggestions []Suggestion
}

// Reason says why something was not compared.
type Reason string

const (
	NoInstall           Reason = "NO_PUBLISHED_INSTALL"
	NoGroup             Reason = "NO_GROUP_IN_PUBLISHED_INSTALL"
	TwoVersions         Reason = "REPOSITORY_AT_TWO_VERSIONS_IN_INSTALL"
	DocumentNotRead     Reason = "DOCUMENT_NOT_READ"
	TemplateText        Reason = "TEMPLATE_TEXT"
	NameMissing         Reason = "NAME_MISSING"
	DuplicateObject     Reason = "DUPLICATE_OBJECT"
	ContainersNotRead   Reason = "CONTAINERS_NOT_READ"
	ContainerNotRead    Reason = "CONTAINER_NOT_READ"
	DuplicateContainer  Reason = "DUPLICATE_CONTAINER_NAME"
	DigestOnly          Reason = "DIGEST_ONLY"
	NotAVersionTag      Reason = "NOT_A_VERSION_TAG"
	TagVariant          Reason = "TAGS_DIFFER_IN_FORM_ONLY"
	OtherRepositoryPath Reason = "OTHER_REPOSITORY_PATH"
	ImageNotSeen        Reason = "GROUP_IMAGE_NOT_IN_NEW_RENDER"
	LineNotSuggested    Reason = "NO_LINE_SUGGESTED"
)

// Gap is one thing that was not compared. Fields that do not apply are empty.
type Gap struct {
	Reason    Reason
	Side      string
	Object    fixedfields.Object
	Container string
	// Image is an image reference or a repository of a group.
	Image string
	// Document is the 1-based number of a document that was not read.
	Document int
}

// Result is what a comparison saw.
type Result struct {
	Groups     []Group
	Findings   []Finding
	NotChecked []Gap
}
