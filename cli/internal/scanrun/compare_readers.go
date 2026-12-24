// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/intake"
)

// What the comparison of two renders takes from the scan's own readers. It
// decides nothing: the scan alone evaluates.

// ReaderComponents are the projects whose removed container args or
// configuration keys the scan reads from manifests.
func ReaderComponents() []string { return []string{"cortex", "prometheus", "thanos"} }

// RemovedFlags are the flags the container args reader of slug looks for.
func RemovedFlags(slug string) []string {
	return slices.Clone(argsProjects[slug].removedFlags)
}

// Repository is the repository of an image reference, spelled as scan spells it.
func Repository(reference string) (string, bool) { return repositoryOf(reference) }

// ContainerProject is the reader component a container may run: the one the
// user tied its image to, else the one the readers recognise it as.
func ContainerProject(container map[string]any, ties ProjectImages) (string, bool) {
	image, _ := container["image"].(string)
	for _, slug := range ReaderComponents() {
		if ties.Has(slug, image) {
			return slug, true
		}
	}
	for _, slug := range ReaderComponents() {
		if isProjectContainer(container, slug) {
			return slug, true
		}
	}
	return "", false
}

// knownRepositories are the repositories whose tags compare reads as the
// version of a reader component. A repository of the same name elsewhere is not
// taken for it.
var knownRepositories = map[string]string{
	"quay.io/cortexproject/cortex":   "cortex",
	"docker.io/cortexproject/cortex": "cortex",
	"quay.io/prometheus/prometheus":  "prometheus",
	"docker.io/prom/prometheus":      "prometheus",
	"quay.io/thanos/thanos":          "thanos",
	"docker.io/thanosio/thanos":      "thanos",
}

var plainRelease = regexp.MustCompile(`^v?((?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4}))$`)

// TaggedVersion returns the reader component an image reference is from, by its
// repository (one of the project's own, or one the user tied to it), and the
// version its tag names: "" for a tag that is no plain X.Y.Z, and for a
// reference with a digest. known is false for every other repository.
func TaggedVersion(reference string, ties ProjectImages) (slug, version string, known bool) {
	repository, ok := repositoryOf(reference)
	if slug, known = knownRepositories[repository]; !known {
		slug, known = ties[repository]
	}
	if !ok || !known {
		return "", "", false
	}
	if colon := strings.LastIndexByte(reference, ':'); !strings.Contains(reference, "@") && colon > strings.LastIndexByte(reference, '/') {
		if match := plainRelease.FindStringSubmatch(reference[colon+1:]); match != nil {
			version = match[1]
		}
	}
	return slug, version, true
}

// DetectedVersions returns, for each of slugs, the version the manifests give
// without a conflict, by the detection a scan uses for a current version.
func DetectedVersions(documents []intake.Document, slugs []string, now time.Time) (map[string]string, error) {
	charts, err := loadEmbeddedCharts()
	if err != nil {
		return nil, ErrIntegrity
	}
	out := map[string]string{}
	for slug, found := range detectVersions(documents, slugs, charts, now) {
		if !found.Conflict && found.Version != "" {
			out[slug] = found.Version
		}
	}
	return out, nil
}
