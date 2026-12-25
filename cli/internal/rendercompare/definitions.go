// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/intake"
)

// crdsFolder matches a file of the crds/ folder of a chart or of a subchart.
var crdsFolder = regexp.MustCompile(`^[^/]+(/charts/[^/]+)*/crds/`)

// noApplyCommand is why no command is printed for a definition of crds/: the
// plain server-side apply is refused with a conflict after an ordinary install.
const noApplyCommand = "the way the project's upgrade notes for that version say (no command is given here: " +
	"a plain server-side apply can be refused with a conflict after an ordinary Helm install)"

// serverSide is how a definition is applied by hand: a large one does not fit
// in the annotation that a plain apply writes.
const serverSide = "server-side apply (--server-side): a large definition is refused without it; if it reports a conflict, STOP and read the project's upgrade notes"

func isDefinition(d intake.Document) bool {
	return d.Kind == "CustomResourceDefinition" && groupOf(d.APIVersion) == "apiextensions.k8s.io"
}

func spec(object map[string]any) any { return object["spec"] }

// noDefinition reports that neither side holds a definition.
func (c *comparison) noDefinition() bool {
	before, _ := c.old.byIdentity(isDefinition)
	after, _ := c.next.byIdentity(isDefinition)
	return len(before) == 0 && len(after) == 0
}

// versions returns the versions of an apiextensions.k8s.io/v1 definition and
// whether each is served.
func versions(d intake.Document) (map[string]bool, bool) {
	body, _ := d.Value["spec"].(map[string]any)
	list, _ := body["versions"].([]any)
	if d.APIVersion != "apiextensions.k8s.io/v1" || len(list) == 0 {
		return nil, false
	}
	out := map[string]bool{}
	for _, entry := range list {
		version, _ := entry.(map[string]any)
		name, named := version["name"].(string)
		served, stated := version["served"].(bool)
		if _, twice := out[name]; !named || !stated || twice {
			return nil, false
		}
		out[name] = served
	}
	return out, true
}

// definedVersion is the name of a version of a definition as the report writes
// it.
func (c *comparison) definedVersion(d intake.Document, version string) string {
	if !c.allowed(apiKind{d.APIVersion, d.Kind}, []string{"spec", "versions", "name"}, version) {
		return withheld
	}
	return version
}

// definitions is the check of the custom resource definitions the renders
// hold. It says only what the renders show.
func definitions(c *comparison) (Check, error) {
	check := Check{ID: "definitions", Name: "custom resource definitions", Done: true}
	switch {
	case c.in.CRDsIncluded:
	case c.helm:
		check.notDone("render all sides with helm template --include-crds and add --renders-include-crds",
			"it is not declared that the renders hold the chart's crds/ folder (helm template --include-crds, then --renders-include-crds)")
	default:
		check.notDone("if both sides hold every definition the step applies, add --renders-include-crds; if a tool leaves some out, make it write them",
			"it is not declared that both sides hold every definition the step applies (--renders-include-crds)")
	}
	c.unreadReasons(&check, c.renders()...)
	noSource := "render with helm template, which writes # Source: lines; if no tool renders these files, use --plain-files"
	if !c.helm {
		noSource = "find out how this definition is installed and update it the same way; if no tool made these files, use --plain-files"
	}
	before, unpairedOld := c.old.byIdentity(isDefinition)
	after, unpairedNew := c.next.byIdentity(isDefinition)
	if unpairedOld || unpairedNew {
		check.notDone("keep one definition of each name in each render, then run again", "a render writes a definition twice or without a name")
	}
	if c.onlyAgain(before, isDefinition) {
		check.notDone("render the installed version twice with the same command, then run again",
			"two renders of the old version write different sets of definitions")
	}
	for _, key := range keys(before, after) {
		old, inOld := before[key]
		next, inNew := after[key]
		shownObject := c.objectOf(next)
		if !inNew {
			shownObject = c.objectOf(old)
		}
		if inOld && c.again != nil && !c.sameAs(old, spec) {
			check.notDone(c.compareOld()+", fix the value that is made anew and render again",
				"two renders of the old version write %s differently", shownObject)
		}
		if inOld && inNew {
			c.compared[key] = true
		}
		if inOld && inNew && reflect.DeepEqual(spec(old.Value), spec(next.Value)) {
			continue
		}
		finding := Finding{Object: shownObject, Field: "spec"}
		var oldFile, newFile string
		if inOld {
			finding.Old, oldFile = placeOf(old), c.old.sourceFile(old)
			if oldFile == "" && !c.in.PlainFiles {
				check.notDone(noSource, "the old render does not say which file %s was written from", shownObject)
			}
		}
		if inNew {
			finding.New, newFile = placeOf(next), c.next.sourceFile(next)
			if newFile == "" && !c.in.PlainFiles {
				check.notDone(noSource, "the new render does not say which file %s was written from", shownObject)
			}
		}
		// Under --redact, and for a text that is no name, no name is filled into
		// a command.
		raw := next.Name
		if !inNew {
			raw = old.Name
		}
		argument := c.nameArg(raw)
		applied := "find out how this definition is installed and update it the same way (" + ownAction + "); where you apply it by hand, use " + serverSide
		switch {
		case c.in.PlainFiles:
			applied = "apply the definition with your files, using " + serverSide + " (" + ownAction + ")"
		case newFile == "":
		case crdsFolder.MatchString(newFile):
			applied = "written from crds/: if a GitOps tool applies this chart, check that it is set to apply definitions. " +
				"If you use Helm itself: helm upgrade does not install or update it, so update it yourself (" + ownAction + "), " + noApplyCommand
		default:
			applied = "written from templates: it is applied with the rest of the chart"
		}
		switch {
		case !inOld:
			finding.Message, finding.Action = "the definition is written by the new render only", applied
		case !inNew:
			finding.Message = "the definition is written by the old render only"
			switch {
			case crdsFolder.MatchString(oldFile):
				finding.Action = "it was written from crds/: check that the new version no longer needs it. If a GitOps tool applies this chart, check whether it would remove it, " +
					"and with it every object of its kind; if you use Helm itself, helm upgrade leaves it in the cluster as it is"
			case !c.helm:
				finding.Action = "check before the upgrade that the new version no longer needs it: removing a definition removes every object of its kind. " +
					"Look (reads only): kubectl get crd " + argument + " -o yaml"
			default:
				finding.Action = "check before the upgrade whether the release would delete it, and with it every object of its kind (reads only): kubectl get crd " + argument + " -o yaml\n" +
					"look for the annotation helm.sh/resource-policy: keep; without it, expect Helm to delete the definition: STOP and read the project's migration guide"
			}
		default:
			oldVersions, oldRead := versions(old)
			newVersions, newRead := versions(next)
			if !oldRead || !newRead {
				check.notDone("compare spec.versions of the two definitions by hand: a definition is read only as apiextensions.k8s.io/v1 with name and served for every version",
					"the versions of %s cannot be read", shownObject)
			}
			var lost, kept []string
			for version, served := range oldVersions {
				if newRead && served && !newVersions[version] {
					lost = append(lost, version)
				}
			}
			for version, served := range newVersions {
				if served {
					kept = append(kept, c.definedVersion(next, version))
				}
			}
			slices.Sort(lost)
			slices.Sort(kept)
			if len(lost) == 0 {
				finding.Message, finding.Action = "the definition is changed", applied
				break
			}
			for _, version := range lost {
				each := finding
				said := c.definedVersion(old, version)
				each.Field = "spec.versions[" + said + "]"
				each.Message = "version " + said + " is served by the old definition and not by the new one"
				each.Action = "first see which versions objects are stored at (reads only): kubectl get crd " + argument + " -o jsonpath='{.status.storedVersions}'\n" +
					"if " + said + " is listed, STOP and follow the project's migration guide before the upgrade\n"
				if len(kept) > 0 {
					each.Action += "write your own objects at a version the new definition serves (" + strings.Join(kept, ", ") + ")\n"
				}
				each.Action += "then: " + applied
				check.Findings = append(check.Findings, each)
			}
			continue
		}
		check.Findings = append(check.Findings, finding)
	}
	// Nothing to compare is not a check done.
	if len(before) == 0 && len(after) == 0 {
		check.Notes = append(check.Notes, "neither render holds a definition, so there was none to compare; definitions applied by hand, outside these files, are not seen")
		if check.Done {
			check.Done, check.State = false, StateNone
		}
	}
	return check, nil
}
