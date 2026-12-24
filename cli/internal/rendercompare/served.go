// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"fmt"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
	"github.com/prufyx/prufyx/cli/internal/scanrun"
)

const kubernetes = "kubernetes"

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
		base := Finding{Blocked: renderedForTarget, readFrom: "new", Field: "apiVersion", Message: forCompare.Replace(f.Title), Source: source, Action: forCompare.Replace(f.Fix)}
		// The scan also blocks on an option or a feature gate that was seen
		// refused. That is no apiVersion and no refusal by the API server: the
		// application check says it, and the object is still held against the
		// served versions.
		seen := scanreport.IsSeenRefusalRule(f.RuleID)
		into := &check.Findings
		if seen {
			base.Field, into = argumentsField, &c.seenRefusals
		}
		if len(f.Locations) == 0 {
			*into = append(*into, base)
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
			named[key] = named[key] || !seen
			*into = append(*into, finding)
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
			Object: c.objectOf(d), Field: "apiVersion", New: placeOf(d), readFrom: "new", Action: action,
			Message: fmt.Sprintf("Kubernetes %s does not serve %s %s (removed in %s)", c.in.Target, clean(d.APIVersion), clean(d.Kind), line),
		})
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
		check.notDone("give everything that is applied as --new, not only its custom resources", "the new render holds no built-in object")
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
