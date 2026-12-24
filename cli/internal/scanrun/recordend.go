// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"time"

	"github.com/prufyx/prufyx/cli/internal/chartidentity"
	"github.com/prufyx/prufyx/cli/internal/imageidentity"
	"github.com/prufyx/prufyx/cli/internal/knowledgeage"
)

// identityTableEnds is the end dates of the built-in chart and image identity
// records that are still in use. A missing or unreadable one is an error.
func identityTableEnds() ([]knowledgeage.Source, error) {
	charts, appVersions, err := chartidentity.LoadEmbedded()
	if err != nil {
		return nil, ErrIntegrity
	}
	images, err := imageidentity.Load()
	if err != nil {
		return nil, ErrIntegrity
	}
	var chartEnds, imageEnds []string
	for _, r := range charts.Records {
		if r.Evidence.State == chartidentity.StateActive {
			chartEnds = append(chartEnds, r.Evidence.ValidUntil)
		}
	}
	for _, r := range appVersions.Records {
		chartEnds = append(chartEnds, r.Evidence.ValidUntil)
	}
	for _, r := range images.Records {
		if r.Evidence.State == imageidentity.StateActive {
			imageEnds = append(imageEnds, r.Evidence.ValidUntil)
		}
	}
	var out []knowledgeage.Source
	for _, table := range []struct {
		id    string
		texts []string
	}{{"embedded-chart-identity", chartEnds}, {"embedded-image-identity", imageEnds}} {
		source := knowledgeage.Source{ID: table.id}
		for _, text := range table.texts {
			end, err := time.Parse(time.RFC3339, text)
			if err != nil {
				return nil, ErrIntegrity
			}
			source.Expiries = append(source.Expiries, end.UTC())
		}
		out = append(out, source)
	}
	return out, nil
}
