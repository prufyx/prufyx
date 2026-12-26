// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
	"github.com/prufyx/prufyx/cli/internal/scanrun"
)

const kubernetes = "kubernetes"

// The field of a finding of the check of API versions. Only FieldAPIVersion is
// about an API version the API server does not serve.
const (
	FieldAPIVersion  = "apiVersion"
	FieldOption      = "option of a Kubernetes component"
	FieldFeatureGate = "feature gate of a Kubernetes component"
	FieldRemoved     = "something the target removed"
)

func findingField(ruleID string) string {
	switch {
	case strings.HasPrefix(ruleID, scanreport.RemovedFlagRulePrefix):
		return FieldOption
	case strings.HasPrefix(ruleID, scanreport.RemovedGateRulePrefix):
		return FieldFeatureGate
	}
	return FieldAPIVersion
}

// gapPlace is where the scan's text of a removed thing says it stands.
var gapPlace = regexp.MustCompile(` in "(?:[^"\\]|\\.)*" line ([0-9]+)`)

// removedThing is a thing other than an API version that the target removed,
// which the scan counts as a gap. It is never BLOCKED, and it is printed
// because it holds the exit code. The line the scan names is one of the stream:
// the object that starts there is named, with its place in its own file.
func (c *comparison) removedThing(gap scanreport.Gap) Finding {
	finding := Finding{Field: FieldRemoved, Message: plainText(gap.Detail), Action: scanStep(gap.Action), readFrom: "new"}
	match := gapPlace.FindStringSubmatchIndex(finding.Message)
	if match == nil {
		return finding
	}
	line, err := strconv.Atoi(finding.Message[match[2]:match[3]])
	if err != nil {
		return finding
	}
	var at []intake.Document
	for _, d := range c.next.documents {
		if d.Source.Line == line {
			at = append(at, d)
		}
	}
	if len(at) != 1 {
		return finding
	}
	finding.Object, finding.New = c.objectOf(at[0]), placeOf(at[0])
	finding.Message = finding.Message[:match[0]] + finding.Message[match[1]:]
	finding.Action = "NEW " + where(c.in.New.place(finding.New, c.private)) + ": " + finding.Action
	return finding
}

func groupOf(apiVersion string) string { return customresources.GroupOf(apiVersion) }

// scanRequest is the scan of the new render: the request "prufyx scan -" makes
// for the target, with the new render as what is applied, in full.
func scanRequest(in Input) scanrun.Request {
	declared := true
	request := scanrun.Request{
		Paths: []string{"-"}, Format: "human", FailOn: scanrun.FailOnUnknown,
		Permissions: intake.RefuseWritable, PermissionsName: "refuse-writable",
		To:                    map[string]string{kubernetes: in.To},
		ResourceScopeComplete: &declared, TargetApplyRequired: &declared,
		Redact: in.Redact,
	}
	if in.From != "" {
		request.From = map[string]string{kubernetes: in.From}
	}
	if in.Distribution != "" {
		request.Distribution = &in.Distribution
	}
	return request
}

// apiVersions is the check of API versions the target does not serve. It
// decides nothing of its own: a finding is BLOCKED only when the scan of the
// new render blocks, and an object the scan counts as not served is named.
func apiVersions(c *comparison) (Check, error) {
	check := Check{ID: "api-versions", Name: "API versions the target serves", Done: true}
	if c.in.Target == "" {
		c.needsVersion(&check)
		c.unreadReasons(&check, c.next)
		return check, nil
	}
	options := c.in.Scan
	options.Stdin, options.RenderedInput = stdin(c.next.raw), true
	result, err := scanrun.Run(scanRequest(c.in), options)
	if err != nil {
		return Check{}, err
	}
	c.scan = result
	renderedForTarget := c.renderedForTarget()
	switch {
	case renderedForTarget:
	case c.in.RenderedFor == "":
		check.notDone(c.renderAgain(), "it is not declared which Kubernetes version the sides were rendered for (--rendered-for X.Y, or --plain-files)")
	default:
		check.notDone(c.renderAgain(), "the renders were made for Kubernetes %s, not for the target %s", c.renderedFor(), c.in.Target)
	}

	type at struct{ document, item int }
	documents := map[at]intake.Document{}
	for _, d := range c.next.documents {
		documents[at{d.Source.Document, d.Source.Item}] = d
	}
	named := map[at]bool{}
	for _, f := range result.Report.Findings {
		source := "rule " + f.RuleID
		for _, citation := range f.Citations {
			source += fmt.Sprintf("; %s lines %d-%d", citation.URL, citation.StartLine, citation.EndLine)
		}
		base := Finding{Blocked: renderedForTarget, readFrom: "new", Field: findingField(f.RuleID), Message: forCompare.Replace(f.Title), Source: source, Action: forCompare.Replace(f.Fix)}
		if len(f.Locations) == 0 {
			check.Findings = append(check.Findings, base)
			continue
		}
		for _, location := range f.Locations {
			key := at{location.Document, location.Item}
			finding := base
			finding.Object = Object{Kind: clean(location.Kind), Namespace: clean(location.Namespace), Name: clean(location.Name)}
			finding.New = &Place{Document: location.Document + 1, Line: location.Line}
			if d, found := documents[key]; found {
				finding.Object = c.objectOf(d)
			}
			finding.Action = "NEW " + where(c.in.New.place(finding.New, c.private)) + ": " + base.Action
			named[key] = true
			check.Findings = append(check.Findings, finding)
		}
	}
	builtIn, customs := 0, 0
	for _, d := range c.next.documents {
		if custom(d) {
			customs++
		} else {
			builtIn++
		}
		line, removed := scanrun.RemovedAt(d.APIVersion, d.Kind, c.in.Target)
		if !removed || named[at{d.Source.Document, d.Source.Item}] {
			continue
		}
		action := "NEW " + where(c.in.New.place(placeOf(d), c.private)) + ": "
		if served := scanrun.ServedInstead(d.APIVersion, d.Kind, c.in.Target); len(served) > 0 {
			action += "change apiVersion to " + strings.Join(served, " or ") + " before the upgrade, and check the fields of that version"
		} else {
			action += "write the object at a version Kubernetes " + c.in.Target + " serves before the upgrade; see " + deprecationGuide
		}
		if c.in.From == "" || c.in.Distribution == "" {
			action += "; with --from kubernetes=X.Y.Z and --distribution official_upstream a rule can decide it"
		}
		check.Findings = append(check.Findings, Finding{
			Object: c.objectOf(d), Field: FieldAPIVersion, New: placeOf(d), readFrom: "new", Action: action,
			Message: fmt.Sprintf("Kubernetes %s does not serve %s %s (removed in %s)", c.in.Target, clean(d.APIVersion), clean(d.Kind), line),
		})
	}
	for _, gap := range result.Report.Gaps {
		if gap.Reason == scanreport.ReasonRemovedInTarget {
			check.Findings = append(check.Findings, c.removedThing(gap))
		}
	}
	c.notServed = scanrun.ReportHasNotServedGap(result.Report)
	for _, finding := range check.Findings {
		c.notServed = c.notServed || !finding.Blocked
	}

	// The check is done only when every object was held against the reviewed
	// list of the target. The scan holds them against it when it evaluates
	// the upgrade, and names a gap for a list it cannot use and for an object
	// the list does not decide.
	evaluated := false
	for _, path := range result.Report.Paths {
		evaluated = evaluated || path.Component == kubernetes
	}
	lookUp := "check the apiVersion of each object of the new render against Kubernetes " + c.in.Target + " (" + deprecationGuide + ")"
	switch {
	case builtIn == 0:
		check.notDone("give everything that is applied in the new version, not only its custom resources", "the new render holds no built-in object")
	case !evaluated:
		check.notDone(lookUp, "the scan did not evaluate the new render for Kubernetes %s", c.in.Target)
	}
	for _, gap := range result.Report.Gaps {
		if gap.Reason == scanreport.ReasonAPIVersionNotReviewed || gap.Reason == scanreport.ReasonAlphaAPINotCovered {
			check.notDone(lookUp, "%s", forCompare.Replace(gap.Detail))
		}
	}
	if customs > 0 {
		check.notDone("compare the apiVersion of each with the versions its new definition serves (in the new render if it holds it; "+
			"the installed one, reads only: kubectl get crd NAME -o yaml)", "%d custom resources have no list of served versions here", customs)
	}
	c.unreadReasons(&check, c.next)
	if len(result.Report.Omitted) > 0 && c.next.unread == "" {
		check.notDone(lookUp, "the scan left %d document(s) of the new render out", len(result.Report.Omitted))
	}
	return check, nil
}
