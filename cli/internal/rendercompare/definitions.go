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

// applyCommand applies the definitions of a chart version. The user names the
// chart and the version: the renders do not say them for certain.
const applyCommand = "helm show crds CHART --version NEW_CHART_VERSION | kubectl apply --server-side -f - " +
	"(with the chart and version you render from; if it reports conflicts, stop and read them)"

func isDefinition(d intake.Document) bool {
	return d.Kind == "CustomResourceDefinition" && groupOf(d.APIVersion) == "apiextensions.k8s.io"
}

func spec(object map[string]any) any { return object["spec"] }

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

// definitions is the check of the custom resource definitions the renders
// hold. It says only what the renders show.
func definitions(c *comparison) (Check, error) {
	check := Check{ID: "definitions", Name: "custom resource definitions", Done: true}
	if !c.in.CRDsIncluded {
		check.notDone("render all sides with helm template --include-crds and add --renders-include-crds",
			"it is not declared that the renders hold the chart's crds/ folder (helm template --include-crds, then --renders-include-crds)")
	}
	unreadReasons(&check, c.renders()...)
	before, unpairedOld := c.old.byIdentity(isDefinition)
	after, unpairedNew := c.next.byIdentity(isDefinition)
	if unpairedOld || unpairedNew {
		check.notDone("keep one definition of each name in each render, then run again", "a render writes a definition twice or without a name")
	}
	if c.onlyAgain(before, isDefinition) {
		check.notDone("render the installed version twice with the same values, --kube-version and --api-versions, then run again",
			"two renders of the old version write different sets of definitions")
	}
	for _, key := range keys(before, after) {
		old, inOld := before[key]
		next, inNew := after[key]
		shownObject := c.objectOf(next)
		if !inNew {
			shownObject = c.objectOf(old)
		}
		name := shownObject.Name
		if inOld && c.again != nil && !c.sameAs(old, spec) {
			check.notDone("compare your two renders of the old version (diff OLDFILE OLDAGAINFILE), fix the value the chart makes anew in your values and render again",
				"two renders of the old version write %s differently", shownObject)
		}
		if inOld && inNew && reflect.DeepEqual(spec(old.Value), spec(next.Value)) {
			continue
		}
		finding := Finding{Object: shownObject, Field: "spec"}
		var oldFile, newFile string
		if inOld {
			finding.Old, oldFile = placeOf(old), c.old.sourceFile(old)
			if oldFile == "" && !c.in.PlainFiles {
				check.notDone("render with helm template, which writes # Source: lines; if no tool renders these files, use --plain-files",
					"the old render does not say which file %s was written from", shownObject)
			}
		}
		if inNew {
			finding.New, newFile = placeOf(next), c.next.sourceFile(next)
			if newFile == "" && !c.in.PlainFiles {
				check.notDone("render with helm template, which writes # Source: lines; if no tool renders these files, use --plain-files",
					"the new render does not say which file %s was written from", shownObject)
			}
		}
		// Under --redact, and for a text that is no name, no name is filled into
		// a command.
		raw := next.Name
		if !inNew {
			raw = old.Name
		}
		argument := c.nameArg(raw)
		applied := "find out how this definition is installed and update it the same way (" + ownAction + ")"
		switch {
		case c.in.PlainFiles:
			applied = "apply the definition with your files (" + ownAction + ")"
		case newFile == "":
		case crdsFolder.MatchString(newFile):
			applied = "written from crds/: helm upgrade does not install or update it, so apply it yourself (" + ownAction + "): " + applyCommand
		default:
			applied = "written from templates: helm upgrade applies it with the release"
		}
		switch {
		case !inOld:
			finding.Message, finding.Action = "the definition is written by the new render only", applied
		case !inNew:
			finding.Message = "the definition is written by the old render only"
			switch {
			case crdsFolder.MatchString(oldFile):
				finding.Action = "it was written from crds/: helm upgrade leaves it in the cluster as it is; check that the new version no longer needs it"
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
					kept = append(kept, clean(version))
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
				each.Field = "spec.versions[" + clean(version) + "]"
				each.Message = "version " + clean(version) + " is served by the old definition and not by the new one"
				each.Action = "first see which versions objects are stored at (reads only): kubectl get crd " + argument + " -o jsonpath='{.status.storedVersions}'\n" +
					"if " + clean(version) + " is listed, STOP and follow the project's migration guide before the upgrade\n"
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
	if len(before) == 0 && len(after) == 0 {
		check.Notes = append(check.Notes, "neither render holds a definition")
	}
	return check, nil
}
