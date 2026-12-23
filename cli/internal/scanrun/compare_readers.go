// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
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
	var out []string
	for _, reader := range argsReaders {
		if reader.slug == slug {
			out = append(out, reader.removedFlags...)
		}
	}
	return out
}

// ContainerProject is the reader component a container may run, by the test
// the readers recognise a container with.
func ContainerProject(container map[string]any) (string, bool) {
	for _, slug := range ReaderComponents() {
		if isProjectContainer(container, slug) {
			return slug, true
		}
	}
	return "", false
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
