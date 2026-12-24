// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"fmt"

	"github.com/prufyx/prufyx/cli/internal/scanrun"
)

// argumentsField is the field of a finding about an option or a feature gate.
const argumentsField = "container arguments or configuration file"

// A container of an upstream Kubernetes component image is held against the
// options and feature gates that component was seen to refuse. It can only
// block: the application is never counted as checked.

// componentImage adds to check what the step of one such container shows.
func (c *comparison) componentImage(check *Check, who, step, component string, was, is podContainer) error {
	before, from, old := scanrun.ComponentImage(imageOf(was.value))
	_, to, _ := scanrun.ComponentImage(imageOf(is.value))
	switch {
	case !old || before != component:
		check.notDone("write the old image as it is deployed, from registry.k8s.io if it is the upstream one, then run again",
			"%s: %s: the old image is not an upstream %s image, so the step is not known and no option was checked", who, step, component)
		return nil
	case from == "" || to == "":
		check.notDone("write both images with their release tag vX.Y.Z and no digest, then run again",
			"%s: %s: the two releases of %s are not read from the image tags (no tag vX.Y.Z, or a digest), so no option was checked", who, step, component)
		return nil
	}
	options, err := scanrun.SeenRefusedOnImageStep(is.value, from, to)
	if err != nil {
		return err
	}
	notes := "read the Kubernetes changelog from " + from + " to " + to + " for " + component
	if !options.Read {
		check.notDone(notes, "%s: %s: the command line is not written as %s followed by its options, so no option was checked", who, step, component)
		return nil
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
		finding.Action = fmt.Sprintf("NEW %s: %s\n%s", where(c.in.New.place(finding.New, c.private)), forCompare.Replace(refused.Fix), forCompare.Replace(refused.Seen))
		check.Findings = append(check.Findings, finding)
	}
	check.notDone(notes, "%s: %s: only the options and feature gates %s was seen to refuse were looked for; other options and environment variables were not checked",
		who, step, component)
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
