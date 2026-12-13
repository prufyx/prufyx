// SPDX-License-Identifier: AGPL-3.0-only

package coveragereport

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

// The Kubernetes window row counts LINES of the follow window, never pairs.
// It is its own figure: it is not part of Fleet A+B, the CRD project count,
// a project floor, a completeness flag or the evaluation clock, and it never
// reads or changes any of them. The denominator comes from the lines
// snapshot, never from the pack.

// KubernetesWindowCounts is the count of follow-window lines that carry a
// current upstream-stated Kubernetes window.
type KubernetesWindowCounts struct {
	// Rows is the number of rows in the pack.
	Rows int `json:"rows"`
	// FollowWindowLines is the denominator: the lines of the follow window of
	// every project of the lines snapshot.
	FollowWindowLines int `json:"followWindowLines"`
	// Lines is Supported + UpstreamCI + MinOnly: lines with a current
	// whole-line row, each counted once under its best statement. It
	// includes the MinOnly lines and the UpstreamCI lines, so it is NOT the
	// number of lines the upstream says it supports: a claim that a line
	// "is supported on a Kubernetes window" must read Supported, never Lines.
	Lines int `json:"lines"`
	// Supported are lines whose row states a bounded window upstream calls
	// supported; UpstreamCI those whose bounded window is the one upstream's
	// own CI ran on; MinOnly lines with a minimum alone (no documented max).
	Supported  int `json:"supported"`
	UpstreamCI int `json:"upstreamCI"`
	MinOnly    int `json:"minOnly"`
	// Unmatched lists the rows whose component or line is not in the lines
	// snapshot. A row like that is refused by the gate, never counted.
	Unmatched []string `json:"unmatched,omitempty"`
}

type kubernetesWindowPack struct {
	Entries []struct {
		Rule json.RawMessage `json:"rule"`
	} `json:"entries"`
}

type kubernetesWindowRow struct {
	ID      string `json:"id"`
	Subject struct {
		Component string `json:"component"`
		Line      string `json:"line"`
		PatchFrom string `json:"patchFrom"`
		PatchTo   string `json:"patchTo"`
	} `json:"subject"`
	Window struct {
		KMin          string `json:"kMin"`
		KMax          string `json:"kMax"`
		StatementKind string `json:"statementKind"`
	} `json:"window"`
	Evidence evidenceShape `json:"evidence"`
}

// CountKubernetesWindow counts the lines of the follow window that carry a
// current upstream-stated Kubernetes window row. in supplies the lines
// snapshot, the additions, the window size and the evaluation clock, exactly
// as Compute reads them; pack is the window pack file. An absent or empty
// pack is the zero count. A row is current when it is active and the clock is
// inside its review lease; a stale, withdrawn or not yet reviewed row leaves
// the count.
func CountKubernetesWindow(in Input, pack []byte) (KubernetesWindowCounts, error) {
	var counts KubernetesWindowCounts
	var doc kubernetesWindowPack
	if len(pack) > 0 {
		if err := json.Unmarshal(pack, &doc); err != nil {
			return KubernetesWindowCounts{}, fmt.Errorf("%w: kubernetes window pack: %v", ErrInvalid, err)
		}
	}
	counts.Rows = len(doc.Entries)
	if counts.Rows == 0 {
		// An empty pack is the zero count and reads nothing else.
		return counts, nil
	}
	window := in.Window
	if window == 0 {
		window = DefaultWindow
	}
	if in.All || window < 2 || window > 64 || in.Now.IsZero() {
		return KubernetesWindowCounts{}, fmt.Errorf("%w: kubernetes window: the follow window and the clock are required", ErrInvalid)
	}
	linesFile, err := ParseLines(in.Lines)
	if err != nil {
		return KubernetesWindowCounts{}, err
	}
	additions, err := ParseAdditions(in.Additions)
	if err != nil {
		return KubernetesWindowCounts{}, err
	}
	if err := CheckDisjoint(linesFile, additions); err != nil {
		return KubernetesWindowCounts{}, err
	}
	for slug, e := range additions.Additions {
		linesFile.Projects[slug] = e.ProjectLines
	}
	type target struct {
		inSnapshot map[string]bool
		inWindow   map[string]bool
	}
	byComponent := map[string]*target{}
	slugs := make([]string, 0, len(linesFile.Projects))
	for slug := range linesFile.Projects {
		slugs = append(slugs, slug)
	}
	sort.Strings(slugs)
	for _, slug := range slugs {
		project := linesFile.Projects[slug]
		lines := project.Lines
		if len(lines) > window {
			lines = lines[len(lines)-window:]
		}
		counts.FollowWindowLines += len(lines)
		if project.Component == "" {
			continue
		}
		if _, taken := byComponent[project.Component]; taken {
			// Two projects claim one component: it attributes nothing.
			byComponent[project.Component] = &target{inSnapshot: map[string]bool{}, inWindow: map[string]bool{}}
			continue
		}
		t := &target{inSnapshot: map[string]bool{}, inWindow: map[string]bool{}}
		for _, l := range project.Lines {
			t.inSnapshot[l] = true
		}
		for _, l := range lines {
			t.inWindow[l] = true
		}
		byComponent[project.Component] = t
	}
	// Best statement per (component, line): supported over upstream CI over
	// a minimum alone.
	const (
		rankMinOnly = iota + 1
		rankUpstreamCI
		rankSupported
	)
	best := map[string]int{}
	for _, entry := range doc.Entries {
		var row kubernetesWindowRow
		if json.Unmarshal(entry.Rule, &row) != nil || row.ID == "" || row.Subject.Component == "" || row.Subject.Line == "" {
			return KubernetesWindowCounts{}, fmt.Errorf("%w: kubernetes window pack: a row cannot be read", ErrInvalid)
		}
		t := byComponent[row.Subject.Component]
		if t == nil || !t.inSnapshot[row.Subject.Line] {
			counts.Unmatched = append(counts.Unmatched, row.ID)
			continue
		}
		valid, _ := validAt(row.Evidence, in.Now.UTC())
		if !valid || !t.inWindow[row.Subject.Line] {
			continue
		}
		// Only a row that starts at the first patch of the line and has no
		// end states the whole line.
		if row.Subject.PatchFrom != row.Subject.Line+".0" || row.Subject.PatchTo != "" {
			continue
		}
		rank := 0
		switch {
		case row.Window.KMin != "" && row.Window.KMax != "" && row.Window.StatementKind == constraintengine.WindowKindSupported:
			rank = rankSupported
		case row.Window.KMin != "" && row.Window.KMax != "" && row.Window.StatementKind == constraintengine.WindowKindUpstreamTested:
			rank = rankUpstreamCI
		case row.Window.KMin != "" && row.Window.KMax == "" && (row.Window.StatementKind == constraintengine.WindowKindSupported || row.Window.StatementKind == constraintengine.WindowKindRequired):
			rank = rankMinOnly
		}
		key := row.Subject.Component + "\x00" + row.Subject.Line
		if rank > best[key] {
			best[key] = rank
		}
	}
	for _, rank := range best {
		switch rank {
		case rankSupported:
			counts.Supported++
		case rankUpstreamCI:
			counts.UpstreamCI++
		case rankMinOnly:
			counts.MinOnly++
		}
	}
	counts.Lines = counts.Supported + counts.UpstreamCI + counts.MinOnly
	sort.Strings(counts.Unmatched)
	return counts, nil
}

// kubernetesWindowBannedWord matches the words a window row never carries:
// the bare word "tested" belongs to the reproduced-test lane, and "deep",
// "full", "configuration-aware" and "safe" would promise more than a version
// statement states.
var kubernetesWindowBannedWord = regexp.MustCompile(`(?i)\b(tested|deep|full|configuration-aware|safe|safely|verified|pass|passes)\b`)

// RenderKubernetesWindowRow is the sentence of the window row of the README.
// It is empty while the pack holds no row. It counts lines, says the figure
// is an upstream statement, and is never summed into any other count.
func RenderKubernetesWindowRow(c KubernetesWindowCounts) (string, error) {
	if c.Rows == 0 {
		return "", nil
	}
	if c.Lines != c.Supported+c.UpstreamCI+c.MinOnly || c.Lines > c.FollowWindowLines || c.FollowWindowLines <= 0 {
		return "", fmt.Errorf("%w: kubernetes window: the line counts are inconsistent", ErrInvalid)
	}
	var b strings.Builder
	// Each kind says what its own upstream statement says: a supported line
	// is one the upstream says supports a window; an upstream CI line is one
	// the upstream says its CI ran on a window, which is no support
	// statement; a minimum-only line is one the upstream gives a minimum
	// for, which states no upper bound.
	fmt.Fprintf(&b, "Upstream-stated Kubernetes window: %d of %d lines of the follow window carry a current upstream statement about Kubernetes versions (%d where the upstream says the line supports a window, %d where the upstream says its CI ran on a window and states no support, %d where the upstream states a minimum only and no upper bound). These are upstream statements, not reproduced by Prufyx and not production fidelity, and they are counted apart from every other figure.\n", c.Lines, c.FollowWindowLines, c.Supported, c.UpstreamCI, c.MinOnly)
	text := b.String()
	if kubernetesWindowBannedWord.MatchString(text) {
		return "", fmt.Errorf("%w: kubernetes window: the row carries a word it never carries", ErrInvalid)
	}
	return text, nil
}
