// SPDX-License-Identifier: AGPL-3.0-only

package coveragereport

import (
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// The validUntil of one generated batch is spread over weekly steps: record i
// lapses (90 - 7*(i mod k)) days after the batch. k is the fewest steps, at
// least minStaggerSteps, for which no ISO week holds more than weekCap
// records (lapses exactly 7 days apart always fall in different ISO weeks).
// Batches of up to 60 records lapse 55 to 90 days out; a larger batch takes
// one or two more steps (down to 41 days) to stay under the week cap.
const (
	minStaggerSteps = 6
	maxStaggerSteps = 11
)

// staggerSteps returns k for a batch of n records.
func staggerSteps(n int) int {
	for k := minStaggerSteps; k < maxStaggerSteps; k++ {
		if (n+k-1)/k <= weekCap(n) {
			return k
		}
	}
	return maxStaggerSteps
}

// RegenerateDeclared derives the declared-unknown file (schema v2) from the
// committed public machine sources only: the project-class table and the
// lines snapshot (the pinned file and the additions). generatedAt is the
// batch time the file records; it is the only input that is not data.
//
// Each class row declares every consecutive pair of its project's snapshot
// lines with the class's reason and next action and the row's digest. A row
// for a project that has no lines in the snapshot is an error. The output
// is the canonical bytes of the file (indented, newline-ended) and decodes
// with ParseDeclared; the committed file must equal it byte for byte, so a
// hand edit, a removed source or a dangling digest is a difference.
func RegenerateDeclared(classRaw, linesRaw, additionsRaw []byte, generatedAt time.Time) ([]byte, error) {
	classes, err := ParseProjectClass(classRaw)
	if err != nil {
		return nil, err
	}
	lines, err := ParseLines(linesRaw)
	if err != nil {
		return nil, err
	}
	additions, err := ParseAdditions(additionsRaw)
	if err != nil {
		return nil, err
	}
	if err := CheckDisjoint(lines, additions); err != nil {
		return nil, err
	}
	union := map[string][]string{}
	for slug, p := range lines.Projects {
		union[slug] = p.Lines
	}
	for slug, e := range additions.Additions {
		union[slug] = e.Lines
	}
	at := generatedAt.UTC().Truncate(time.Second)
	type rec struct {
		Project    string         `json:"project"`
		Family     string         `json:"family"`
		From       string         `json:"from"`
		To         string         `json:"to"`
		Reason     string         `json:"reason"`
		NextAction string         `json:"nextAction"`
		Source     DeclaredSource `json:"source"`
		DeclaredAt string         `json:"declaredAt"`
		ValidUntil string         `json:"validUntil"`
	}
	recs := []rec{}
	for _, row := range classes.Rows {
		pl, ok := union[row.Project]
		if !ok || len(pl) < 2 {
			return nil, fmt.Errorf("%w: project class: %s has fewer than two lines in the snapshot", ErrInvalid, row.Project)
		}
		for i := 0; i+1 < len(pl); i++ {
			if !lineattest.ValidLine(pl[i]) || !lineattest.ValidLine(pl[i+1]) {
				return nil, fmt.Errorf("%w: project class: %s has a line that is not major.minor", ErrInvalid, row.Project)
			}
			recs = append(recs, rec{Project: row.Project, From: pl[i], To: pl[i+1], Reason: classReason[row.Class], NextAction: classAction[row.Class],
				Source: DeclaredSource{Kind: SourceKindProjectClass, Digest: row.Digest()}})
		}
	}
	sort.SliceStable(recs, func(i, j int) bool {
		a, b := recs[i], recs[j]
		if a.Project != b.Project {
			return a.Project < b.Project
		}
		return lineattest.LineLess(a.From, b.From)
	})
	stamp := at.Format(time.RFC3339)
	steps := staggerSteps(len(recs))
	for i := range recs {
		recs[i].DeclaredAt = stamp
		days := 90 - 7*(i%steps)
		recs[i].ValidUntil = at.Add(time.Duration(days) * 24 * time.Hour).Format(time.RFC3339)
	}
	out, err := json.MarshalIndent(struct {
		Schema       string `json:"schema"`
		GeneratedAt  string `json:"generatedAt"`
		Declarations []rec  `json:"declarations"`
	}{DeclaredSchemaV2, stamp, recs}, "", "  ")
	if err != nil {
		return nil, err
	}
	out = append(out, '\n')
	if _, err := ParseDeclared(out); err != nil {
		return nil, fmt.Errorf("the regenerated declared file does not decode: %w", err)
	}
	return out, nil
}
