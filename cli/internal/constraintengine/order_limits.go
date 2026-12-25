// SPDX-License-Identifier: AGPL-3.0-only

package constraintengine

import (
	"encoding/json"
	"strconv"
	"strings"
)

// A rule reviews settings of one version pair. It says nothing about the order
// in which a project wants its versions installed. The limits below are the
// upstream limits in orderLimitData. A test holds that it has every limit the
// quality oracle probes (scripts/qa-auto/source_floors.json), identical or
// stricter; it may also hold limits of its own, each named in that test. A
// pair that breaks one is never PASS: the claim becomes UNKNOWN. Nothing else
// changes, so the limits can only tighten a report. A list, an entry or a
// version this file cannot interpret counts as breaking the limit.

const (
	orderLimitReason = "RULE_TRANSITION_NOT_REVIEWED"
	orderLimitPrefix = "upgrade order limit: "
	orderLimitSchema = "prufyx.io/qa-source-floors/v1"

	orderNoSkip       = "no-skip"
	orderReleaseOrder = "release-order"
)

// OrderLimitText reports whether a next action is the sentence of a limit
// that withholds a PASS: an upgrade order limit or an open matter
// (pass_limits.go).
func OrderLimitText(action string) bool {
	return strings.HasPrefix(action, orderLimitPrefix) || PassLimitText(action)
}

// OrderLimitWithheld reports whether a claim is UNKNOWN because such a limit
// withheld its PASS. It shares its reason code with rules for other
// transitions, so a renderer must ask this before it collapses one: the
// sentence naming the limit and its source has to stay visible.
func OrderLimitWithheld(claim Claim) bool {
	return claim.Status == "UNKNOWN" && claim.ReasonCode == orderLimitReason && OrderLimitText(claim.NextAction)
}

type orderEntry struct {
	kind, source string
	basis        string
	readable     bool
	line, floor  [3]int
	below        [3]int
	listed       [][3]int
	days         map[[3]int]string
}

type orderLimits struct {
	broken      bool
	byComponent map[string][]orderEntry
}

var packagedOrderLimits = parseOrderLimits(orderLimitData)

// UpgradeOrderLimit reports whether the pair of component versions breaks a
// known upstream upgrade order limit, and if so says which one and where
// upstream states it.
func UpgradeOrderLimit(component, from, to string) (string, bool) {
	return packagedOrderLimits.check(component, from, to)
}

// UpgradeOrderChecked reports whether a known upstream limit checks this step
// and the step meets it. It is for wording only: it never changes a claim.
func UpgradeOrderChecked(component, from, to string) bool {
	return packagedOrderLimits.checked(component, from, to)
}

// checked is false wherever it is unsure. A floor speaks for steps into its own
// line only, a no-skip list for sources below its bound, and the release order
// check (publication dates) says nothing about what a step passes over.
func (l orderLimits) checked(component, from, to string) bool {
	if _, broken := l.check(component, from, to); broken {
		return false
	}
	source, _, sourceOK := looseVersion(from)
	target, _, targetOK := looseVersion(to)
	if !sourceOK || !targetOK {
		return false
	}
	for _, entry := range l.byComponent[component] {
		switch entry.kind {
		case orderNoSkip:
			if versionOrder(source, entry.below) < 0 {
				return true
			}
		case orderReleaseOrder:
		default:
			if target[0] == entry.line[0] && target[1] == entry.line[1] {
				return true
			}
		}
	}
	return false
}

func parseOrderLimits(raw []byte) orderLimits {
	var document struct {
		Schema      string                       `json:"schema"`
		RuleSources json.RawMessage              `json:"ruleSources"`
		Floors      []map[string]json.RawMessage `json:"floors"`
	}
	out := orderLimits{byComponent: map[string][]orderEntry{}}
	if json.Unmarshal(raw, &document) != nil || document.Schema != orderLimitSchema || len(document.Floors) == 0 {
		out.broken = true
		return out
	}
	for _, floor := range document.Floors {
		var component string
		if json.Unmarshal(floor["component"], &component) != nil || component == "" {
			// The entry could belong to any component.
			out.broken = true
			continue
		}
		out.byComponent[component] = append(out.byComponent[component], parseOrderEntry(floor))
	}
	return out
}

func parseOrderEntry(fields map[string]json.RawMessage) orderEntry {
	entry := orderEntry{}
	known := map[string]bool{"id": true, "project": true, "component": true, "basis": true, "note": true, "probes": true, "citations": true}
	text := func(key string) string {
		var value string
		known[key] = true
		if json.Unmarshal(fields[key], &value) != nil {
			return ""
		}
		return value
	}
	var citations []struct {
		URL  string `json:"url"`
		Line int    `json:"line"`
	}
	if json.Unmarshal(fields["citations"], &citations) == nil && len(citations) > 0 && citations[0].URL != "" {
		entry.source = shortCommit(citations[0].URL) + "#L" + strconv.Itoa(citations[0].Line)
	}
	if _, ordered := fields["kind"]; ordered {
		entry.kind = text("kind")
	}
	entry.basis = text("basis")
	readable := entry.source != "" && (entry.basis == "upstream" || entry.basis == "derived")
	switch {
	case fields["kind"] == nil:
		known["safeFacts"] = true
		line, lineOK := plainVersion(text("targetLine") + ".0")
		floor, floorOK := plainVersion(text("minimumSource"))
		entry.line, entry.floor = line, floor
		readable = readable && lineOK && floorOK
	case entry.kind == orderNoSkip:
		known["releases"] = true
		below, ok := plainVersion(text("blockedBelow"))
		entry.below = below
		var releases []string
		readable = readable && ok && json.Unmarshal(fields["releases"], &releases) == nil && len(releases) > 1
		for _, release := range releases {
			version, ok := plainVersion(release)
			readable = readable && ok
			entry.listed = append(entry.listed, version)
		}
	case entry.kind == orderReleaseOrder:
		known["releases"] = true
		var releases map[string]string
		readable = readable && json.Unmarshal(fields["releases"], &releases) == nil && len(releases) > 1
		entry.days = map[[3]int]string{}
		for release, day := range releases {
			version, ok := plainVersion(release)
			readable = readable && ok && len(day) == len("2006-01-02")
			entry.days[version] = day
		}
	default:
		readable = false
	}
	for key := range fields {
		readable = readable && known[key]
	}
	entry.readable = readable
	return entry
}

// shortCommit abbreviates the pinned commit of a GitHub file link, so that the
// limit and its source fit in one next action (maxStringBytes).
func shortCommit(url string) string {
	head, rest, found := strings.Cut(url, "/blob/")
	if !found || len(rest) < 41 || rest[40] != '/' {
		return url
	}
	return head + "/blob/" + rest[:12] + rest[40:]
}

// plainVersion reads exactly X.Y.Z.
func plainVersion(value string) ([3]int, bool) {
	var out [3]int
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return out, false
	}
	for index, part := range parts {
		number, err := strconv.Atoi(part)
		if err != nil || number < 0 || strconv.Itoa(number) != part {
			return out, false
		}
		out[index] = number
	}
	return out, true
}

// looseVersion splits an optional leading v and a pre-release or build suffix
// from X.Y.Z.
func looseVersion(value string) (version [3]int, suffix string, ok bool) {
	value = strings.TrimPrefix(value, "v")
	if cut := strings.IndexAny(value, "-+"); cut >= 0 {
		value, suffix = value[:cut], value[cut:]
	}
	version, ok = plainVersion(value)
	return version, suffix, ok
}

func versionOrder(a, b [3]int) int {
	for index := range a {
		if a[index] != b[index] {
			if a[index] < b[index] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func dotted(v [3]int) string {
	return strconv.Itoa(v[0]) + "." + strconv.Itoa(v[1]) + "." + strconv.Itoa(v[2])
}

func (l orderLimits) check(component, from, to string) (string, bool) {
	if l.broken {
		return orderLimitPrefix + "the list of upstream limits cannot be read, so no pair is confirmed; use a build whose list reads", true
	}
	for _, entry := range l.byComponent[component] {
		if why := entry.violation(from, to); why != "" {
			return entry.sentence(why), true
		}
	}
	return "", false
}

func (e orderEntry) sentence(why string) string {
	return boundedAction(orderLimitPrefix+why+"; source: "+e.source,
		orderLimitPrefix+"this step could not be confirmed against the project's upgrade limit; read its upgrade notes")
}

// chartHop is the sentence for a chart hop of a limited component: a chart
// version is not the version the limit is about.
func (l orderLimits) chartHop(component string) (string, bool) {
	if l.broken {
		return l.check(component, "", "")
	}
	entries := l.byComponent[component]
	if len(entries) == 0 {
		return "", false
	}
	return entries[0].sentence("a chart hop cannot be checked against the project's upgrade limit"), true
}

// violation says why the pair breaks the entry, or "".
func (e orderEntry) violation(from, to string) string {
	if !e.readable {
		return "this program cannot read the upstream limit of this project, so the pair is not confirmed"
	}
	source, sourceSuffix, sourceOK := looseVersion(from)
	target, targetSuffix, targetOK := looseVersion(to)
	if !sourceOK || !targetOK {
		return "the versions cannot be compared with the upstream limit; declare them as X.Y.Z"
	}
	plain := sourceSuffix == "" && targetSuffix == ""
	switch e.kind {
	case orderNoSkip:
		if versionOrder(source, target) >= 0 {
			return dotted(target) + " is not newer than " + dotted(source)
		}
		if versionOrder(source, e.below) >= 0 {
			return ""
		}
		if !plain {
			return "below " + dotted(e.below) + " only listed releases can be compared"
		}
		found := map[[3]int]bool{}
		var skipped []string
		for _, release := range e.listed {
			found[release] = true
			if versionOrder(source, release) < 0 && versionOrder(release, target) < 0 {
				skipped = append(skipped, dotted(release))
			}
		}
		for _, version := range [][3]int{source, target} {
			if versionOrder(version, e.below) < 0 && !found[version] {
				return dotted(version) + " is not in this program's list of releases"
			}
		}
		if len(skipped) > 0 {
			named := strings.Join(skipped, ", ")
			if len(skipped) > 2 {
				named = strings.Join(skipped[:2], ", ") + " and " + strconv.Itoa(len(skipped)-2) + " more"
			}
			return "no skipping below " + dotted(e.below) + "; this step skips " + named
		}
	case orderReleaseOrder:
		if versionOrder(source, target) >= 0 {
			return dotted(target) + " is not newer than " + dotted(source)
		}
		if !plain || e.days[source] == "" || e.days[target] == "" {
			return "one of the two versions is not in this program's list of releases"
		}
		if e.days[source] > e.days[target] {
			latest := strconv.Itoa(target[0]) + "." + strconv.Itoa(target[1])
			return dotted(target) + " was published before " + dotted(source) + " (" + e.days[target] + ", " + e.days[source] + "); upstream supports the latest " + latest + " release only"
		}
	default:
		// A pre-release of the source's own numbers is older than the source.
		backwardsPreRelease := source == target && strings.HasPrefix(targetSuffix, "-") &&
			(!strings.HasPrefix(sourceSuffix, "-") || targetSuffix < sourceSuffix)
		if versionOrder(target, source) < 0 || backwardsPreRelease {
			return to + " is older than " + from
		}
		below := versionOrder(source, e.floor) < 0 || (source == e.floor && strings.HasPrefix(sourceSuffix, "-"))
		// The listed line and every later one: a hop beyond the line skips
		// the floor just the same.
		if versionOrder([3]int{target[0], target[1], 0}, e.line) >= 0 && below {
			line := strconv.Itoa(e.line[0]) + "." + strconv.Itoa(e.line[1])
			if e.basis == "derived" {
				return "this program's bound for " + line + " is " + dotted(e.floor) + " or later, not " + dotted(source) + " (upstream names no number)"
			}
			return "upstream's steps to " + line + " start at " + dotted(e.floor) + " or later, not at " + dotted(source)
		}
	}
	return ""
}

// withholdPass turns the PASS of a claim whose component pair breaks an upgrade
// order limit into UNKNOWN. Every other status is left as it is.
func withholdPass(input inputDocument, limits orderLimits, component string, claim Claim) Claim {
	if claim.Status != "PASS" {
		return claim
	}
	current, currentFound := findComponent(input, "current", component)
	proposed, proposedFound := findComponent(input, "proposed", component)
	if !currentFound || !proposedFound {
		return claim
	}
	var why string
	var broken bool
	if current.Chart != nil || proposed.Chart != nil {
		why, broken = limits.chartHop(component)
	} else {
		why, broken = limits.check(component, current.Version, proposed.Version)
	}
	if !broken {
		return claim
	}
	claim.Status, claim.ReasonCode, claim.NextAction = "UNKNOWN", orderLimitReason, why
	claim.SubjectMatch, claim.CrossingMatch = nil, nil
	return claim
}
