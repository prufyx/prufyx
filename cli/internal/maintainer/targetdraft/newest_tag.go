// SPDX-License-Identifier: AGPL-3.0-only

package targetdraft

import (
	"regexp"
	"sort"
	"strconv"
)

// The "generate" command reads a tag list that may name several releases of a
// line and picks one. Generate itself does not: it keeps refusing such a list,
// so the record step and every recipe check take the picked tags as pinned and
// never pick again.

// releaseTagRE is the whole grammar the selection reads: a final tag
// <prefix>X.Y.Z, optionally followed by an alpha, beta or rc marker and by
// build metadata. Any other spelling stays a typed stop.
var releaseTagRE = regexp.MustCompile(`^([^0-9]*)(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(?:alpha|beta|rc)(?:\.?(?:0|[1-9][0-9]*))?)?(\+[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?$`)

// Reasons a listed tag was not picked.
const (
	skipOlderFinal = "older-final"
	skipPreRelease = "pre-release"
	skipBuild      = "build"
)

// LineSelection is the choice made for one release line.
type LineSelection struct {
	Line string `json:"line"`
	// Picked is the newest final tag of the line; absent when the line has
	// pre-releases only.
	Picked  string       `json:"picked,omitempty"`
	Skipped []SkippedTag `json:"skipped"`
}

// SkippedTag is a listed tag the selection did not pick.
type SkippedTag struct {
	Tag    string `json:"tag"`
	Reason string `json:"reason"`
}

type releaseTag struct {
	tag, major, minor, patch string
	pre, build               bool
}

// numberLess compares two decimal numbers without leading zeros.
func numberLess(a, b string) bool {
	if len(a) != len(b) {
		return len(a) < len(b)
	}
	return a < b
}

// pickNewestTags returns the newest final tag of every release line of the
// list. The selection is nil, and the list is returned as given, when every
// listed tag is picked. The result does not depend on the order of the list.
// A tag outside the grammar, a tag listed twice, a second prefix anywhere in
// the list, a line whose newest release carries build metadata only and a list
// with no final tag are typed stops: nothing is guessed.
func pickNewestTags(in []string) ([]string, []LineSelection, []Stop) {
	var tags []releaseTag
	var stops []Stop
	seen := map[string]bool{}
	prefixes := map[string]bool{}
	for _, t := range in {
		m := releaseTagRE.FindStringSubmatch(t)
		if m == nil {
			stops = append(stops, stop(StopTagGrammar, t, "tag is not <prefix>X.Y.Z, with an optional -alpha, -beta or -rc marker or build metadata"))
			continue
		}
		if seen[t] {
			stops = append(stops, stop(StopTagGrammar, t, "tag listed twice"))
			continue
		}
		seen[t] = true
		prefixes[m[1]] = true
		tags = append(tags, releaseTag{tag: t, major: m[2], minor: m[3], patch: m[4], pre: m[5] != "", build: m[6] != ""})
	}
	if len(stops) > 0 {
		return nil, nil, sortStops(stops)
	}
	if len(prefixes) > 1 {
		var list []string
		for p := range prefixes {
			list = append(list, strconv.Quote(p))
		}
		sort.Strings(list)
		return nil, nil, []Stop{stop(StopTagPrefixMixed, list[0]+" "+list[1], "the list uses more than one tag prefix; no scheme is chosen over another")}
	}
	// Version order of lines; within a line by patch, then by name.
	sort.Slice(tags, func(i, j int) bool {
		a, b := tags[i], tags[j]
		switch {
		case a.major != b.major:
			return numberLess(a.major, b.major)
		case a.minor != b.minor:
			return numberLess(a.minor, b.minor)
		case a.patch != b.patch:
			return numberLess(a.patch, b.patch)
		}
		return a.tag < b.tag
	})
	var picked []string
	var lines []LineSelection
	skipped := false
	for i := 0; i < len(tags); {
		j := i
		var final *releaseTag
		for ; j < len(tags) && tags[j].major == tags[i].major && tags[j].minor == tags[i].minor; j++ {
			if !tags[j].pre && !tags[j].build {
				final = &tags[j]
			}
		}
		line := LineSelection{Line: tags[i].major + "." + tags[i].minor, Skipped: []SkippedTag{}}
		if final != nil {
			line.Picked = final.tag
			picked = append(picked, final.tag)
		}
		for _, t := range tags[i:j] {
			var reason string
			switch {
			case t.pre:
				reason = skipPreRelease
			case t.build:
				if final == nil || numberLess(final.patch, t.patch) {
					stops = append(stops, stop(StopTagGrammar, t.tag, "build metadata tag newer than every plain final tag of line "+line.Line+"; it may be the release of the line, so no older tag is picked"))
					continue
				}
				reason = skipBuild
			case t.tag != final.tag:
				reason = skipOlderFinal
			default:
				continue
			}
			skipped = true
			line.Skipped = append(line.Skipped, SkippedTag{Tag: t.tag, Reason: reason})
		}
		lines = append(lines, line)
		i = j
	}
	if len(stops) > 0 {
		return nil, nil, sortStops(stops)
	}
	if len(picked) == 0 {
		return nil, nil, []Stop{stop(StopBadInput, "", "no final release tag in the list")}
	}
	if !skipped {
		return in, nil, nil
	}
	return picked, lines, nil
}
