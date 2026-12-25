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
//
// In a feature gate row one entry holds what a component did with every gate of
// the row: it has no name, and NAME and VALUE in its message stand for the
// gate and the value given to it.
type seenRefusal struct {
	Component string `json:"component"`
	Name      string `json:"name"`
	Message   string `json:"message"`
	Accepted  string `json:"accepted"`
	Refused   string `json:"refused"`
	Date      string `json:"date"`
}

// gateRefusal ends the message of every entry of a feature gate row.
const gateRefusal = "unrecognized feature gate: NAME"

var exactReleaseRE = regexp.MustCompile(`^1\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

// complete reports whether the entry holds everything a block needs and agrees
// with its row: accepted on the line before the row's release and refused on
// that release. An entry that does not can never block.
func (s seenRefusal) complete(row removedRow) bool {
	if !s.dated(row) {
		return false
	}
	switch row.Carrier {
	case "flag":
		if !slices.Contains(row.Names, s.Name) || !strings.Contains(s.Message, "--"+s.Name) {
			return false
		}
	case "feature-gate":
		if s.Name != "" || !strings.HasSuffix(strings.TrimSuffix(s.Message, `"`), gateRefusal) {
			return false
		}
	default:
		return false
	}
	return true
}

// dated checks what every entry needs, on whatever route it was seen: the row
// and its source, a component of the row, the date and the two releases.
func (s seenRefusal) dated(row removedRow) bool {
	if row.minor == 0 || !strings.HasPrefix(row.Source, "https://") || !slices.Contains(row.Components, s.Component) {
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

// seenForGate returns the complete entry of the row for the component and the
// gate, its message worded with the gate and its value.
func (row removedRow) seenForGate(component, gate, value string) *seenRefusal {
	if row.Carrier != "feature-gate" || !slices.Contains(row.Names, gate) {
		return nil
	}
	for i := range row.Seen {
		if s := row.Seen[i]; s.Component == component && s.complete(row) {
			return s.wordedFor(gate, value)
		}
	}
	return nil
}

// directCommand is a container that runs a Kubernetes component by name, from
// an image of that component at a readable release: the component, the minor
// version of the image, the long options given to it, spelled as written, and
// the feature gates its command line sets.
type directCommand struct {
	component string
	minor     uint64
	options   map[string]bool
	gates     []gateSetting
	// distribution is set for the options of a k3s or RKE2 configuration file.
	distribution string
}

// gateSetting is one Name=true or Name=false of --feature-gates.
type gateSetting struct{ name, value string }

// gateSettings reads the --feature-gates options of a command line as the
// components read them: every occurrence counts, the value is attached or is
// the next word, and it is a comma-separated list. A list with an entry the
// component cannot parse gives nothing: the component stops on that entry, with
// another message than the one seen.
func gateSettings(words []string) []gateSetting {
	var out []gateSetting
	for i := 0; i < len(words) && words[i] != "--"; i++ {
		option, ok := strings.CutPrefix(words[i], "--")
		if !ok {
			continue
		}
		option, value, attached := strings.Cut(option, "=")
		if option != "feature-gates" {
			continue
		}
		if !attached {
			if i+1 >= len(words) {
				break
			}
			i++
			value = words[i]
		}
		out = append(out, gateList(value)...)
	}
	return out
}

// gateList reads one value of --feature-gates. Only the values that were seen,
// true and false, are returned.
func gateList(list string) []gateSetting {
	var out []gateSetting
	for _, entry := range strings.Split(list, ",") {
		if entry == "" {
			continue
		}
		name, value, ok := strings.Cut(entry, "=")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if _, err := strconv.ParseBool(value); !ok || err != nil {
			return nil
		}
		if value == "true" || value == "false" {
			out = append(out, gateSetting{name: name, value: value})
		}
	}
	return out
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
	// kube-proxy with a configuration file takes its gates from the file and
	// not from the command line, which was not seen to refuse them.
	if !(program == "kube-proxy" && command.options["config"]) {
		command.gates = gateSettings(argv[1:])
	}
	return command
}

// seenBlock gathers the manifests that give one seen option to its component.
type seenBlock struct {
	use     removedUse
	sources []intake.Source
	// indirect: some source is not a component's own command line.
	// kubeadmKubelet: some source gives it to the kubelet through kubeadm.
	indirect, kubeadmKubelet bool
}

// blocksSeen reports whether this use blocks the upgrade: a complete sighting,
// the distribution the sighting is of (official_upstream, or for a node
// configuration file the distribution seen), the evidence basis admitted, two
// releases that cross the removal, neither a pre-release, and for the route:
// on a command line an image that runs with the cluster (at the current line or
// later, not one pinned behind it); for kubeadm and a component configuration,
// nothing saying the images are not the upstream ones (upstream).
func (r *kubernetesRun) blocksSeen(use removedUse, from, to string, upstream bool) bool {
	want := "official_upstream"
	if use.route == routeNode {
		want = use.distribution
	}
	if use.seen == nil || !r.declarations.distributionSet || r.declarations.distribution != want ||
		!r.policy.Admits(constraintengine.BasisEmpirical) || constraintengine.PreRelease(from) || constraintengine.PreRelease(to) {
		return false
	}
	fromMajor, fromMinor, fromOK := majorMinor(from)
	toMajor, toMinor, toOK := majorMinor(to)
	if !fromOK || !toOK || fromMajor != 1 || toMajor != 1 || fromMinor >= use.minor || toMinor < use.minor {
		return false
	}
	switch use.route {
	case routeCommand:
		return use.imageMinor >= fromMinor
	case routeKubeadm, routeConfig:
		return upstream
	case routeNode:
		return true
	}
	return false
}

// addSeenFinding records one finding for each seen option, at the first hop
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
	domain := "prufyx/removed-flag/v1"
	id := scanreport.RemovedFlagRulePrefix + seen.Component + "." + seen.Name
	text := scanreport.RemovedFlagText
	if block.use.isGate {
		domain = "prufyx/removed-feature-gate/v1"
		id = scanreport.RemovedGateRulePrefix + seen.Component + "." + seen.Name
		text = scanreport.RemovedGateText
	}
	title, fix, computed := text(seen.Component, seen.Name, release, seen.Accepted, seen.Refused, seen.Date, seen.Message, block.use.source)
	if block.indirect {
		fix = scanreport.RemovedSettingFix(seen.Component, seen.Name, release, block.use.source, block.use.isGate)
	}
	if block.kubeadmKubelet {
		fix = scanreport.RemovedKubeadmKubeletFix(seen.Name, release, block.use.source, block.use.isGate)
	}
	digested := []string{domain, id, seen.Message, seen.Accepted, seen.Refused, seen.Date, block.use.source}
	if block.use.route == routeNode {
		// The releases are those of the distribution, not of upstream.
		computed = scanreport.RemovedDistributionSeenText(block.use.distribution, seen.Component, seen.Accepted, seen.Refused, seen.Date, seen.Message, block.use.isGate)
		digested = append(digested, block.use.distribution)
	}
	sum := sha256.Sum256([]byte(strings.Join(digested, "\x00")))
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
