// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"crypto/sha256"
	"encoding/hex"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
	"github.com/prufyx/prufyx/cli/internal/upgradepath"
)

// A removed option blocks only where the component itself was seen to refuse
// it (a "seen" entry of its row) and the manifests give it to that component
// the same way: on its own command line. Everything else stays a gap.

// seenRefusal records that one component refused one option of its row: the
// message word for word, the release that accepted the option, the release
// that refused it and the date. The upstream source is the row's.
type seenRefusal struct {
	Component string `json:"component"`
	Name      string `json:"name"`
	Message   string `json:"message"`
	Accepted  string `json:"accepted"`
	Refused   string `json:"refused"`
	Date      string `json:"date"`
}

var exactReleaseRE = regexp.MustCompile(`^1\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

// complete reports whether the entry holds everything a block needs and agrees
// with its row: accepted on the line before the row's release and refused on
// that release. An entry that does not can never block.
func (s seenRefusal) complete(row removedRow) bool {
	if row.Carrier != "flag" || row.minor == 0 || !strings.HasPrefix(row.Source, "https://") ||
		!slices.Contains(row.Components, s.Component) || !slices.Contains(row.Names, s.Name) ||
		!strings.Contains(s.Message, "--"+s.Name) {
		return false
	}
	if _, err := time.Parse("2006-01-02", s.Date); err != nil {
		return false
	}
	return onLine(s.Accepted, row.minor-1) && onLine(s.Refused, row.minor)
}

// onLine reports whether version is an exact release of 1.minor.
func onLine(version string, minor uint64) bool {
	found := exactReleaseRE.FindStringSubmatch(version)
	return found != nil && found[1] == strconv.FormatUint(minor, 10)
}

// seenFor returns the complete entry of the row for the component and option.
func (row removedRow) seenFor(component, name string) *seenRefusal {
	for i := range row.Seen {
		if s := row.Seen[i]; s.Component == component && s.Name == name && s.complete(row) {
			return &s
		}
	}
	return nil
}

// directCommand is a container that runs a Kubernetes component by name, from
// an image of that component at a readable release: the component, the minor
// version of the image and the long options given to it, spelled as written.
type directCommand struct {
	component string
	minor     uint64
	options   map[string]bool
}

var imageReleaseRE = regexp.MustCompile(`^v1\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

// directCommandOf reads a container, or returns nil: a shell or another
// wrapper, another program, another image and an image without a release are
// not the component that was seen.
func directCommandOf(object map[string]any) *directCommand {
	var argv []string
	for _, key := range []string{"command", "args"} {
		if object[key] == nil {
			continue
		}
		items, ok := object[key].([]any)
		if !ok {
			return nil
		}
		for _, item := range items {
			word, ok := item.(string)
			if !ok {
				return nil
			}
			argv = append(argv, word)
		}
	}
	if len(argv) == 0 {
		return nil
	}
	program := path.Base(argv[0])
	if !slices.Contains(componentNames, program) {
		return nil
	}
	image, _ := object["image"].(string)
	image, _, _ = strings.Cut(image, "@")
	image = image[strings.LastIndexByte(image, '/')+1:]
	name, tag, _ := strings.Cut(image, ":")
	arch, suffixed := strings.CutPrefix(name, program+"-")
	if name != program && !(suffixed && slices.Contains(imageArchitectures, arch)) {
		return nil
	}
	release := imageReleaseRE.FindStringSubmatch(tag)
	if release == nil {
		return nil
	}
	minor, err := strconv.ParseUint(release[1], 10, 64)
	if err != nil {
		return nil
	}
	command := &directCommand{component: program, minor: minor, options: map[string]bool{}}
	for _, word := range argv[1:] {
		if word == "--" {
			break
		}
		if option, ok := strings.CutPrefix(word, "--"); ok {
			option, _, _ = strings.Cut(option, "=")
			command.options[option] = true
		}
	}
	return command
}

// seenBlock gathers the manifests that give one seen option to its component.
type seenBlock struct {
	use     removedUse
	sources []intake.Source
}

// blocksSeen reports whether this use blocks the upgrade: a complete sighting,
// an upstream distribution, the evidence basis admitted, two releases that
// cross the removal, neither a pre-release, and an image that runs with the
// cluster (at the current line or later, not one pinned behind it).
func (r *kubernetesRun) blocksSeen(use removedUse, from, to string) bool {
	if use.seen == nil || !r.declarations.distributionSet || r.declarations.distribution != "official_upstream" ||
		!r.policy.Admits(constraintengine.BasisEmpirical) || constraintengine.PreRelease(from) || constraintengine.PreRelease(to) {
		return false
	}
	fromMajor, fromMinor, fromOK := majorMinor(from)
	toMajor, toMinor, toOK := majorMinor(to)
	return fromOK && toOK && fromMajor == 1 && toMajor == 1 && fromMinor < use.minor && toMinor >= use.minor && use.imageMinor >= fromMinor
}

// addSeenFindings records one finding for each seen option, at the first hop
// that reaches the release, with the later hops: the component refuses the
// option on each of them. It reports false when no planned hop reaches the
// release, so the use stays a gap.
func (r *kubernetesRun) addSeenFinding(path *scanreport.Path, block seenBlock) bool {
	var refs []scanreport.HopRef
	for i := range path.Hops {
		hop := &path.Hops[i]
		line, ok := endpointLine(upgradepath.Endpoint{Version: hop.To.Version, Line: hop.To.Line})
		if !ok {
			continue
		}
		if _, minor, ok := majorMinor(line); !ok || minor < block.use.minor {
			continue
		}
		hop.Status = scanreport.HopBlocked
		refs = append(refs, scanreport.HopRef{Index: hop.Index, From: hop.From.String(), To: hop.To.String()})
	}
	if len(refs) == 0 {
		return false
	}
	seen := *block.use.seen
	release := "1." + strconv.FormatUint(block.use.minor, 10)
	id := scanreport.RemovedFlagRulePrefix + seen.Component + "." + seen.Name
	title, fix, computed := scanreport.RemovedFlagText(seen.Component, seen.Name, release, seen.Accepted, seen.Refused, seen.Date, seen.Message, block.use.source)
	sum := sha256.Sum256([]byte(strings.Join([]string{"prufyx/removed-flag/v1", id, seen.Message, seen.Accepted, seen.Refused, seen.Date, block.use.source}, "\x00")))
	finding := scanreport.Finding{
		RuleID: id, Component: kubernetesSlug, Hop: refs[0], AlsoAt: refs[1:], Title: title, Fix: fix, Computed: computed,
		Match: "range", Locations: []scanreport.Location{}, Basis: constraintengine.BasisEmpirical,
		Citations: []constraintengine.SourceEvidence{}, RuleDigest: "sha256:" + hex.EncodeToString(sum[:]),
	}
	for _, source := range block.sources {
		finding.Locations = append(finding.Locations, r.location(source))
	}
	r.report.Findings = append(r.report.Findings, finding)
	return true
}
