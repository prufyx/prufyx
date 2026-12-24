// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"slices"
	"strconv"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// What the comparison of two renders takes from the list of removed options
// and feature gates a Kubernetes component was seen to refuse, for one
// container whose image moves from one release of that component to another.
// It reads the same table and the same command line as a scan does.

// componentRegistries hold the upstream images of the Kubernetes components:
// the registry of today and the one it replaced. A repository of the same name
// elsewhere is not taken for the program that was seen.
var componentRegistries = []string{"registry.k8s.io/", "k8s.gcr.io/"}

// ComponentImage returns the Kubernetes component an image reference is the
// upstream image of, and the release its tag names: "" for a tag that is no
// plain vX.Y.Z and for a reference with a digest. ok is false for every other
// repository.
func ComponentImage(reference string) (component, release string, ok bool) {
	repository, known := repositoryOf(reference)
	if !known {
		return "", "", false
	}
	for _, registry := range componentRegistries {
		name, found := strings.CutPrefix(repository, registry)
		if !found {
			continue
		}
		for _, candidate := range componentNames {
			arch, suffixed := strings.CutPrefix(name, candidate+"-")
			if name == candidate || suffixed && slices.Contains(imageArchitectures, arch) {
				component = candidate
			}
		}
	}
	if component == "" {
		return "", "", false
	}
	if colon := strings.LastIndexByte(reference, ':'); !strings.Contains(reference, "@") && colon > strings.LastIndexByte(reference, '/') {
		if tag := reference[colon+1:]; imageReleaseRE.MatchString(tag) {
			release = tag[1:]
		}
	}
	return component, release, true
}

// ImageRefusal is one option or feature gate the container sets and its
// component was seen to refuse on a release the step of the image reaches.
// Every text is made of the table alone: no value of the container is in it.
type ImageRefusal struct {
	Rule, Title, Fix, Seen, Source string
}

// ImageOptions is what the command line of one component container shows.
type ImageOptions struct {
	// Read is false when the line is not the component followed by its options:
	// then nothing was looked for.
	Read bool
	// Variables says that some word of the line comes from a variable or a
	// file, which is not read.
	Variables bool
	// GatesInFile says that the feature gates come from a configuration file.
	GatesInFile bool
	Refused     []ImageRefusal
}

// SeenRefusedOnImageStep returns what container, the new side of a step of a
// component image from one release to another, sets that was seen refused. An
// entry that is not complete, a setting seen on one run only (which the table
// does not hold as seen) and a release the step does not cross give nothing.
func SeenRefusedOnImageStep(container map[string]any, from, to string) (ImageOptions, error) {
	out := ImageOptions{}
	rows, err := removedTable()
	if err != nil {
		return out, ErrIntegrity
	}
	command := directCommandOf(container)
	if command == nil {
		return out, nil
	}
	out.Read = true
	switch readProgram(container).Unreadable {
	case argsVariable, argsSecret, argsFile:
		out.Variables = true
	}
	out.GatesInFile = command.component == "kube-proxy" && command.options["config"]
	fromMajor, fromMinor, fromOK := majorMinor(from)
	toMajor, toMinor, toOK := majorMinor(to)
	if !fromOK || !toOK || fromMajor != 1 || toMajor != 1 {
		return out, nil
	}
	seenRules := map[string]bool{}
	add := func(row removedRow, seen *seenRefusal, name string, gate bool) {
		prefix, text := scanreport.RemovedFlagRulePrefix, scanreport.RemovedFlagText
		if gate {
			prefix, text = scanreport.RemovedGateRulePrefix, scanreport.RemovedGateText
		}
		rule := prefix + command.component + "." + name
		if seenRules[rule] {
			return
		}
		seenRules[rule] = true
		release := "1." + strconv.FormatUint(row.minor, 10)
		title, fix, line := text(command.component, name, release, seen.Accepted, seen.Refused, seen.Date, seen.Message, row.Source)
		out.Refused = append(out.Refused, ImageRefusal{Rule: rule, Title: title, Fix: fix, Seen: line, Source: row.Source})
	}
	for _, row := range rows {
		if row.minor <= fromMinor || row.minor > toMinor {
			continue
		}
		for _, name := range row.Names {
			if row.Carrier != "flag" || !command.options[name] {
				continue
			}
			if seen := row.seenFor(command.component, name); seen != nil {
				add(row, seen, name, false)
			}
		}
		for _, gate := range command.gates {
			if seen := row.seenForGate(command.component, gate.name, gate.value); seen != nil {
				add(row, seen, gate.name, true)
			}
		}
	}
	return out, nil
}
