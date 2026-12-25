// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// ProjectImages are the image repositories the user ties to a component with
// --project-image COMPONENT=REPOSITORY: a mirror or a renamed build that scan
// cannot recognise by itself. It is keyed by repository, spelled as
// repositoryOf spells it.
type ProjectImages map[string]string

// Has reports that the user tied the repository of the image reference to the
// component.
func (p ProjectImages) Has(component, reference string) bool {
	repository, ok := repositoryOf(reference)
	return ok && reference != "" && p[repository] == component
}

// Tied reports that the user tied the image to some component.
func (p ProjectImages) Tied(reference string) bool {
	repository, ok := repositoryOf(reference)
	return ok && reference != "" && p[repository] != ""
}

// projectImageComponents are the components whose reader takes the option. A
// repository tied to any other name would drop out of the "not recognised"
// count with nothing reading it, so such a name is refused.
var projectImageComponents = []string{"cortex", "prometheus", "thanos"}

// componentText are the characters a component name is written with.
var componentText = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// repositoryText are the characters a repository is written with.
var repositoryText = regexp.MustCompile(`^[A-Za-z0-9._:/\[\]-]+$`)

const usageProjectImageComponent = "--project-image: unknown component %s; known: %s"

const usageProjectImageTwice = "--project-image declares one repository for two components, %s and %s: declare it once, for the component whose images it holds"

const usageProjectImageOwner = "--project-image: the repository given for %s is one that %s publishes; declare only a mirror or your own build of %s"

// CheckProjectImageOwners refuses a declaration of a repository that another
// project is known to publish. The repository is not quoted: the message holds
// under --redact too.
func CheckProjectImageOwners(images ProjectImages) error {
	for _, repository := range slices.Sorted(maps.Keys(images)) {
		component := images[repository]
		if owner, other := OtherProgram(repository, component); other {
			return usage(usageProjectImageOwner, component, owner, component)
		}
	}
	return nil
}

// AddProjectImage records one --project-image value for a command other than
// scan, with the parsing and the refusals of scan.
func AddProjectImage(target *ProjectImages, value string) error {
	return addProjectImage(target, value)
}

// addProjectImage records COMPONENT=REPOSITORY. A repository carries no tag
// and no digest, and belongs to one component.
func addProjectImage(target *ProjectImages, value string) error {
	refused := usage(scanreport.UsageBadValue, "--project-image")
	component, reference, ok := strings.Cut(value, "=")
	if !ok || component == "" || len(component) > 128 || len(reference) > 512 || !printable(value) || strings.ContainsAny(value, " \t") {
		return refused
	}
	if !slices.Contains(projectImageComponents, component) {
		// Only a name is quoted. The "=" of a query can put a whole image
		// address here, with its user part.
		if !componentText.MatchString(component) {
			return refused
		}
		return usage(usageProjectImageComponent, quote(component), strings.Join(projectImageComponents, ", "))
	}
	// A colon after the last slash is a tag.
	if strings.Contains(reference, "@") || strings.LastIndexByte(reference, ':') > strings.LastIndexByte(reference, '/') {
		return refused
	}
	// The repository is repeated in the report: a text that holds more than a
	// repository, such as a query or an assignment, could hold a credential.
	repository, ok := repositoryOf(reference)
	if !ok || reference == "" || !repositoryText.MatchString(reference) {
		return refused
	}
	if *target == nil {
		*target = ProjectImages{}
	}
	if existing := (*target)[repository]; existing != "" && existing != component {
		return usage(usageProjectImageTwice, existing, component)
	}
	(*target)[repository] = component
	return nil
}
