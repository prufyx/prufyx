// SPDX-License-Identifier: AGPL-3.0-only

package releasefreshness

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/prufyx/prufyx/cli/internal/chartidentity"
	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/imageidentity"
	"github.com/prufyx/prufyx/cli/internal/knowledgeage"
	"github.com/prufyx/prufyx/cli/internal/projectcheck"
)

const dueUsage = "usage: release-freshness --due-before RFC3339 --json"

// DueItem is one element of the due list.
type DueItem struct {
	Kind       string `json:"kind"`
	ID         string `json:"id"`
	ValidUntil string `json:"validUntil"`
	Origin     string `json:"origin"`
	ISOWeek    string `json:"isoWeek"`
}

// Due lists the entries whose end date is strictly before cut, sorted by end
// date, then id, then kind. It never returns nil.
func Due(entries []knowledgeage.Entry, cut time.Time) []DueItem {
	var due []knowledgeage.Entry
	for _, e := range entries {
		if e.ValidUntil.Before(cut) {
			due = append(due, e)
		}
	}
	sort.Slice(due, func(i, j int) bool {
		a, b := due[i], due[j]
		if !a.ValidUntil.Equal(b.ValidUntil) {
			return a.ValidUntil.Before(b.ValidUntil)
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.Kind < b.Kind
	})
	out := make([]DueItem, 0, len(due))
	for _, e := range due {
		end := e.ValidUntil.UTC()
		year, week := end.ISOWeek()
		out = append(out, DueItem{
			Kind:       e.Kind,
			ID:         e.ID,
			ValidUntil: end.Format(time.RFC3339),
			Origin:     e.Origin,
			ISOWeek:    fmt.Sprintf("%04d-W%02d", year, week),
		})
	}
	return out
}

// matchSources fails unless the entries carry exactly the end dates of the
// sources the release gate reads, each as often. The due list is then the
// gate's own evidence, entry for entry, and never a part of it.
func matchSources(sources []knowledgeage.Source, entries []knowledgeage.Entry) error {
	var want, got []time.Time
	for _, s := range sources {
		want = append(want, s.Expiries...)
	}
	for _, e := range entries {
		got = append(got, e.ValidUntil)
	}
	if len(want) != len(got) {
		return fmt.Errorf("entry list holds %d end dates, the release gate reads %d", len(got), len(want))
	}
	sort.Slice(want, func(i, j int) bool { return want[i].Before(want[j]) })
	sort.Slice(got, func(i, j int) bool { return got[i].Before(got[j]) })
	for i := range want {
		if !want[i].Equal(got[i]) {
			return errors.New("entry list end dates differ from the release gate's")
		}
	}
	return nil
}

// runDue prints the due list as a JSON array on stdout and one summary line
// on stderr. It fails, printing nothing, when the entries do not match the
// evidence the release gate reads.
func runDue(dueBefore string, stdout, stderr io.Writer) error {
	cut, err := time.Parse(time.RFC3339, dueBefore)
	if err != nil {
		return errors.New("--due-before is not RFC 3339")
	}
	sources, err := embedded()
	if err != nil {
		return fmt.Errorf("read embedded knowledge: %w", err)
	}
	earliest, err := Earliest(sources)
	if err != nil {
		return err
	}
	entries, err := embeddedEntries()
	if err != nil {
		return fmt.Errorf("read embedded knowledge entries: %w", err)
	}
	if err := matchSources(sources, entries); err != nil {
		return err
	}
	due := Due(entries, cut)
	body, err := json.MarshalIndent(due, "", "  ")
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(stdout, string(body)); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stderr, "due %d before %s; earliest %s\n", len(due), cut.UTC().Format(time.RFC3339), earliest.Format(time.RFC3339))
	return err
}

// embeddedEntries is the entries of the evidence embedded() reads.
func embeddedEntries() ([]knowledgeage.Entry, error) {
	cncf, err := cncfcheck.EmbeddedEvidenceEntries()
	if err != nil {
		return nil, err
	}
	projects, err := projectcheck.EmbeddedKnowledgeEntries()
	if err != nil {
		return nil, err
	}
	images, err := imageEntries()
	if err != nil {
		return nil, err
	}
	charts, err := chartEntries()
	if err != nil {
		return nil, err
	}
	out := append(cncf, projects...)
	out = append(out, images...)
	return append(out, charts...), nil
}

// imageEntries is imageSource with each record's project. An image identity
// record has no basis field, so its origin is unknown.
func imageEntries() ([]knowledgeage.Entry, error) {
	table, err := imageidentity.Load()
	if err != nil {
		return nil, err
	}
	var out []knowledgeage.Entry
	for _, r := range table.Records {
		if r.Evidence.State != imageidentity.StateActive {
			continue
		}
		end, err := parseEnd(r.Evidence.ValidUntil)
		if err != nil {
			return nil, err
		}
		if r.Project == "" {
			return nil, errors.New("embedded image identity record without a project")
		}
		out = append(out, knowledgeage.Entry{Kind: knowledgeage.KindImageIdentity, ID: r.Project, Origin: knowledgeage.OriginUnknown, ValidUntil: end})
	}
	return out, nil
}

// chartEntries is chartSource with each record's key. Image and chart
// identity records are outside the knowledge gate's packs, so the gate never
// re-derives them: their origin is always unknown, whatever basis an
// app-version record names, and no renewal treats them as mechanical.
func chartEntries() ([]knowledgeage.Entry, error) {
	sources, appVersions, err := chartidentity.LoadEmbedded()
	if err != nil {
		return nil, err
	}
	var out []knowledgeage.Entry
	for _, r := range sources.Records {
		if r.Evidence.State != chartidentity.StateActive {
			continue
		}
		end, err := parseEnd(r.Evidence.ValidUntil)
		if err != nil {
			return nil, err
		}
		if r.RepoURL == "" || r.Chart == "" {
			return nil, errors.New("embedded chart-source record without a repository or chart")
		}
		out = append(out, knowledgeage.Entry{Kind: knowledgeage.KindChartSource, ID: r.RepoURL + " " + r.Chart, Origin: knowledgeage.OriginUnknown, ValidUntil: end})
	}
	for _, r := range appVersions.Records {
		end, err := parseEnd(r.Evidence.ValidUntil)
		if err != nil {
			return nil, err
		}
		if r.Component == "" || r.Chart == "" || r.ChartVersion == "" {
			return nil, errors.New("embedded chart app-version record without a component, chart or chart version")
		}
		out = append(out, knowledgeage.Entry{
			Kind:       knowledgeage.KindChartAppVersion,
			ID:         r.Component + " " + r.Chart + " " + r.ChartVersion,
			Origin:     knowledgeage.OriginUnknown,
			ValidUntil: end,
		})
	}
	return out, nil
}
