// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// What the comparison of two renders takes from the list of removed options
// and feature gates a Kubernetes component was seen to refuse, for one
// container of an upstream component image. It reads the same table and the
// same command line as a scan does.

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
// component was seen to refuse on the release of the image or an earlier one.
// Every text is made of the table alone: no value of the container is in it.
type ImageRefusal struct {
	Rule, Title, Fix, Seen, Source string
}

// ListedRemoval is one option or feature gate the container sets that the
// table lists as removed and that was not seen refused: it never blocks. Its
// texts are made of the table alone.
type ListedRemoval struct {
	Name, Verb, Release, Source string
	Gate                        bool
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
	// LookedOptions and LookedGates say that the table holds a seen refusal of
	// an option, or of a feature gate, that the command line was searched for.
	LookedOptions, LookedGates bool
	Refused                    []ImageRefusal
	Listed                     []ListedRemoval
}

var expansionRE = regexp.MustCompile(`\$\$|\$\(([^()]*)\)`)

// expandVariables returns the container with each $(NAME) of its command and
// args replaced as Kubernetes replaces it, where env gives NAME literally. A
// variable that comes from somewhere else, one that names another, and one
// whose name withheld reports stay as written and are reported as unread, as
// is a word that names a file.
func expandVariables(container map[string]any, withheld func(string) bool) (map[string]any, bool) {
	literal := map[string]string{}
	env, _ := container["env"].([]any)
	for _, item := range env {
		entry, _ := item.(map[string]any)
		name, _ := entry["name"].(string)
		value, written := entry["value"].(string)
		delete(literal, name)
		if written && entry["valueFrom"] == nil && !strings.Contains(value, "$(") && !withheld(name) {
			literal[name] = value
		}
	}
	unread := false
	out := maps.Clone(container)
	for _, key := range []string{"command", "args"} {
		list, ok := container[key].([]any)
		if !ok {
			continue
		}
		words := slices.Clone(list)
		for index, item := range words {
			word, ok := item.(string)
			if !ok {
				continue
			}
			word = expansionRE.ReplaceAllStringFunc(word, func(match string) string {
				if match == "$$" {
					return "$"
				}
				if value, found := literal[match[2:len(match)-1]]; found {
					return value
				}
				unread = true
				return match
			})
			unread = unread || strings.HasPrefix(word, "@")
			words[index] = word
		}
		out[key] = words
	}
	return out, unread
}

// SeenRefusedByImage returns what a container of a component image at release
// sets that the component was seen to refuse on that release or an earlier
// one. An entry that is not complete and a setting seen on one machine only
// (which the table does not hold as seen) are listed and never refused.
// withheld names the variables whose values are not used.
func SeenRefusedByImage(container map[string]any, release string, withheld func(string) bool) (ImageOptions, error) {
	out := ImageOptions{}
	rows, err := removedTable()
	if err != nil {
		return out, ErrIntegrity
	}
	expanded, unread := expandVariables(container, withheld)
	out.Variables = unread
	command := directCommandOf(expanded)
	if command == nil {
		return out, nil
	}
	out.Read = true
	out.GatesInFile = command.component == "kube-proxy" && command.options["config"]
	major, minor, ok := majorMinor(release)
	if !ok || major != 1 {
		return out, nil
	}
	// said holds the rules already answered.
	said := map[string]bool{}
	refuse := func(row removedRow, seen *seenRefusal, name string, gate bool) {
		prefix, text := scanreport.RemovedFlagRulePrefix, scanreport.RemovedFlagText
		if gate {
			prefix, text = scanreport.RemovedGateRulePrefix, scanreport.RemovedGateText
		}
		rule := prefix + command.component + "." + name
		if said[rule] {
			return
		}
		said[rule] = true
		removed := "1." + strconv.FormatUint(row.minor, 10)
		title, fix, line := text(command.component, name, removed, seen.Accepted, seen.Refused, seen.Date, seen.Message, row.Source)
		out.Refused = append(out.Refused, ImageRefusal{Rule: rule, Title: title, Fix: fix, Seen: line, Source: row.Source})
	}
	var listed []ListedRemoval
	list := func(row removedRow, name string, gate bool) {
		verb := row.Verb
		if verb == "" {
			verb = "removed in"
		}
		listed = append(listed, ListedRemoval{Name: name, Verb: verb, Release: "1." + strconv.FormatUint(row.minor, 10), Source: row.Source, Gate: gate})
	}
	for _, row := range rows {
		if row.minor > minor || !slices.Contains(row.Components, command.component) {
			continue
		}
		switch row.Carrier {
		case "flag":
			for _, name := range row.Names {
				seen := row.seenFor(command.component, name)
				out.LookedOptions = out.LookedOptions || seen != nil
				switch {
				case !command.options[name]:
				case seen != nil:
					refuse(row, seen, name, false)
				default:
					list(row, name, false)
				}
			}
		case "feature-gate":
			if !out.GatesInFile && len(row.Names) > 0 {
				out.LookedGates = out.LookedGates || row.seenForGate(command.component, row.Names[0], "true") != nil
			}
			for _, gate := range command.gates {
				if !slices.Contains(row.Names, gate.name) {
					continue
				}
				if seen := row.seenForGate(command.component, gate.name, gate.value); seen != nil {
					refuse(row, seen, gate.name, true)
				} else {
					list(row, gate.name, true)
				}
			}
		}
	}
	for _, removal := range listed {
		prefix := scanreport.RemovedFlagRulePrefix
		if removal.Gate {
			prefix = scanreport.RemovedGateRulePrefix
		}
		if rule := prefix + command.component + "." + removal.Name; !said[rule] {
			said[rule] = true
			out.Listed = append(out.Listed, removal)
		}
	}
	return out, nil
}
