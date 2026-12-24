// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"fmt"
	"maps"
	"reflect"
	"slices"

	"github.com/prufyx/prufyx/cli/internal/scanrun"
)

// argumentsField is the field of a finding about an option or a feature gate.
const argumentsField = "container arguments or configuration file"

// componentContainers holds every container of the new render that runs an
// upstream Kubernetes component image against the options and feature gates
// that component was seen to refuse, whatever changes in the step. It can only
// block: the application is never counted as checked. What was not looked at
// is said for a container that is new or changes.
func (c *comparison) componentContainers(check *Check, old, next map[containerID]podContainer) error {
	for _, id := range slices.SortedFunc(maps.Keys(next), containerID.compare) {
		is := next[id]
		component, release, ok := scanrun.ComponentImage(imageOf(is.value))
		if !ok {
			continue
		}
		if _, known := scanrun.ContainerProject(is.value, c.in.ProjectImages); known {
			continue
		}
		was, existed := old[id]
		changed := !existed
		for _, member := range []string{"image", "command", "args", "env", "envFrom"} {
			changed = changed || !reflect.DeepEqual(was.value[member], is.value[member])
		}
		who := fmt.Sprintf("%s, container %s", c.objectOf(is.document), c.private(id.name))
		if err := c.componentContainer(check, who, component, release, id.name, is, changed); err != nil {
			return err
		}
	}
	return nil
}

func (c *comparison) componentContainer(check *Check, who, component, release, name string, is podContainer, changed bool) error {
	if release == "" {
		if changed {
			check.notDone("write the image with its release tag vX.Y.Z and no digest, then run again",
				"%s: the release of %s is not read from the image tag (no tag vX.Y.Z, or a digest), so no option was checked", who, component)
		}
		return nil
	}
	options, err := scanrun.SeenRefusedByImage(is.value, release, secretPath)
	if err != nil {
		return err
	}
	document := is.document.Source
	for _, refused := range options.Refused {
		if c.scanNames(refused.Rule, document.Document, document.Item) {
			continue
		}
		finding := Finding{
			Blocked: c.renderedForTarget(), Object: c.objectOf(is.document), Field: argumentsField,
			Message: forCompare.Replace(refused.Title), Source: "rule " + refused.Rule + "; " + refused.Source,
			New: placeOf(is.document), readFrom: "new",
		}
		finding.Action = fmt.Sprintf("NEW %s, container %s: %s\n%s", where(c.in.New.place(finding.New, c.private)), c.private(name),
			forCompare.Replace(refused.Fix), forCompare.Replace(refused.Seen))
		check.Findings = append(check.Findings, finding)
	}
	if !changed {
		return nil
	}
	notes := "read the Kubernetes changelog for " + component + " up to " + release
	if !options.Read {
		check.notDone(notes, "%s: the command line is not written as %s followed by its options, so no option was checked", who, component)
		return nil
	}
	looked := ""
	switch {
	case options.LookedOptions && options.LookedGates:
		looked = "options and feature gates"
	case options.LookedOptions:
		looked = "options"
	case options.LookedGates:
		looked = "feature gates"
	}
	written := ""
	if options.Variables {
		written = ", in the words that could be read"
	}
	if looked == "" {
		check.notDone(notes, "%s: no option or feature gate was looked for: compare has no refusal of %s %s to look for in this command line", who, component, release)
	} else {
		check.notDone(notes, "%s: only the %s %s %s was seen to refuse were looked for%s; other options and environment variables were not checked",
			who, looked, component, release, written)
	}
	for _, removal := range options.Listed {
		kind := "option --"
		if removal.Gate {
			kind = "feature gate "
		}
		check.notDone("check it against "+removal.Source+" before the upgrade",
			"%s: the %s%s is listed as %s Kubernetes %s, and %s was not seen on two machines to refuse it, so it does not block",
			who, kind, removal.Name, removal.Verb, removal.Release, component)
	}
	if options.Variables {
		check.notDone("write every option out in the command and args, then run again",
			"%s: part of the command line comes from a variable or a file, which is not read, so it was not checked", who)
	}
	if options.GatesInFile {
		check.notDone(notes, "%s: the feature gates come from the file --config names, which was not checked", who)
	}
	return nil
}

// scanNames reports that the scan of the new render already has a finding of
// the rule at this object, so that it is not said twice.
func (c *comparison) scanNames(rule string, document, item int) bool {
	for _, finding := range c.scan.Report.Findings {
		if finding.RuleID != rule {
			continue
		}
		for _, location := range finding.Locations {
			if location.Document == document && location.Item == item {
				return true
			}
		}
	}
	return false
}
