// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/chartstep/fixedfields"
	"github.com/prufyx/prufyx/cli/internal/intake"
)

// The next steps of findings and of "not done" lines. A step is text for the
// user: the program runs nothing. No step here deletes a volume, a claim or a
// definition, a command that changes a cluster says that it is the user's own
// upgrade action, and no step reads as a pass.

const (
	// ownAction marks a command or a step that changes a cluster.
	ownAction        = "your own upgrade action, it changes the cluster"
	deprecationGuide = "https://kubernetes.io/docs/reference/using-api/deprecation-guide/"
	// refusedIsPartial is said where a refusal is certain without a step by the
	// user.
	refusedIsPartial = "do it before the upgrade: a refused upgrade can be partly applied, other objects may already be changed"
)

var (
	argName      = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
	argNamespace = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// fill returns a name of the input as an argument of a command. Under --redact,
// and for a text that is no Kubernetes name (it could read as an option), the
// placeholder stays.
func (c *comparison) fill(value string, form *regexp.Regexp, placeholder string) string {
	if c.in.Redact || !form.MatchString(value) {
		return placeholder
	}
	return value
}

func (c *comparison) nameArg(name string) string { return c.fill(name, argName, "NAME") }

func (c *comparison) namespaceArg(namespace string) string {
	return c.fill(namespace, argNamespace, "NS")
}

// renderAgain is the advice for renders whose Kubernetes version is not the
// target or is not declared.
func (c *comparison) renderAgain() string {
	if !c.helm {
		return "if a tool renders these files, render all sides for Kubernetes " + c.in.To + " and add --rendered-for " + c.in.Target +
			" (if they were rendered that way already, just add it; do not add it otherwise); if no tool renders them, use --plain-files"
	}
	return "render all sides with: helm template ... --kube-version " + c.in.To + ", then add --rendered-for " + c.in.Target +
		" (if they were rendered that way already, only add it; do not add it otherwise)"
}

// secondRender is the command of the second render of the installed version.
func (c *comparison) secondRender() string {
	if !c.helm {
		return "render the installed version a second time with the command that made --old, write it to old-again.yaml, " +
			"and add --old-again old-again.yaml"
	}
	return "render the installed version a second time with the command that made --old, for example: " +
		"helm template RELEASE CHART --version OLD --namespace NS -f values.yaml --is-upgrade --include-crds --kube-version " +
		c.in.To + " > old-again.yaml, and add --old-again old-again.yaml"
}

// compareOld is the advice to look at the two renders of the installed version.
// Who gave folders has no two files to compare.
func (c *comparison) compareOld() string {
	const look = "compare your two renders of the old version "
	again := c.in.OldAgain != nil && c.in.OldAgain.Folder
	switch {
	case c.in.Old.Folder && again:
		return look + "(diff -r OLDDIR OLDAGAINDIR)"
	case c.in.Old.Folder || again:
		return look + "(what --old and --old-again name)"
	}
	return look + "(diff OLDFILE OLDAGAINFILE)"
}

// gapStep is the next step of one reason of the fields check.
func (c *comparison) gapStep(reason fixedfields.Reason) string {
	switch reason {
	case fixedfields.DefaultNotCited:
		return "write the field in the new version with the value the object in the cluster has (read it: kubectl get KIND NAME -o yaml, with -n NS if it has a namespace), render and run again"
	case fixedfields.SelfDifference:
		return c.compareOld() + "; if a value is made at random or from the time, set it to a fixed one, render all sides and run again"
	case fixedfields.NoSecondRender:
		return c.secondRender()
	case fixedfields.DocumentNotRead:
		if c.in.PlainFiles {
			return "take the template text out of that document and run again"
		}
		return "render that document, or take the template text out, and run again"
	case fixedfields.DuplicateObject:
		return "keep one of the two in that render and run again"
	case fixedfields.NameMissing:
		return "give the object metadata.name and run again; an object made from generateName is created, not updated: check it by hand"
	case fixedfields.NamespaceOneSide:
		return "write metadata.namespace in both renders or in neither, and run again"
	case fixedfields.TemplateText:
		if c.in.PlainFiles {
			return "write the value in place of the template text and run again"
		}
		return "render that field with your tool and compare the rendered files"
	}
	return "compare that part of the two sides by hand and read the project's upgrade notes for that version"
}

// fixedStep is the next step of a finding of the fields check. old and next are
// the places in the user's files.
func (c *comparison) fixedStep(f fixedfields.Finding, old, next *Place) string {
	first := "put back in NEW (" + where(next) + ") what OLD (" + where(old) + ") has"
	switch {
	case !f.Old.Present:
		first = "make NEW (" + where(next) + ") like OLD (" + where(old) + ") again: OLD does not write this field"
	case !f.New.Present:
		first = "put back in NEW (the object at " + where(next) + ") what OLD (" + where(old) + ") has"
	}
	switch {
	case f.Repeated && c.in.ClusterMatchesOld && !c.renderedForTarget():
		return c.renderAgain() + "\nif it is then BLOCKED: " + first
	case !f.Repeated && c.in.OldAgain != nil:
		// A second render was given: it is not to be added, it lacks the object.
		return c.compareOld() + ": --old-again does not hold this object once; render both the same way and run again\nif it is then BLOCKED: " + first
	case !f.Repeated:
		return c.secondRender() + "\nif it is then BLOCKED: " + first
	case !c.in.ClusterMatchesOld:
		look := "compare it with what the cluster holds"
		if f.Object.Kind != "Secret" {
			inNamespace := ""
			if !fixedfields.ClusterScoped(f.Object.APIVersion, f.Object.Kind) {
				inNamespace = " -n " + c.namespaceArg(f.Object.Namespace)
			}
			look = "look (reads only): kubectl get " + clean(f.Object.Kind) + " " + c.nameArg(f.Object.Name) + inNamespace +
				" -o yaml, and compare this field with OLD (" + where(old) + ")"
		}
		return look + "; if it matches, add --cluster-matches-old\nif it is then BLOCKED: " + first
	}
	if more := c.mustChange(f); more != "" {
		return first + "\n" + more
	}
	return first
}

func where(p *Place) string {
	if p == nil {
		return "the object"
	}
	if p.File != "" {
		return p.File + " line " + strconv.Itoa(p.Line)
	}
	return "line " + strconv.Itoa(p.Line)
}

// mustChange says what is left when the new value must stay, or "".
func (c *comparison) mustChange(f fixedfields.Finding) string {
	const otherwise = "if it must change: "
	switch f.Rule {
	case "deployment.selector", "daemonset.selector", "replicaset.selector", "statefulset.selector":
		text := otherwise + "the " + clean(f.Object.Kind) + " has to be removed and created again (" + ownAction +
			"); the program is down in between; " + refusedIsPartial + ". The labels of the pod template must match the selector"
		if f.Rule == "statefulset.selector" {
			text += ". Look first whether persistentVolumeClaimRetentionPolicy deletes the claims with it, and back up the data"
		}
		return c.selected(f) + "\n" + text
	case "statefulset.volumeClaimTemplates":
		return c.claimSteps(f)
	case "statefulset.serviceName", "statefulset.podManagementPolicy", "statefulset.revisionHistoryLimit":
		return otherwise + "the StatefulSet has to be removed and created again (" + ownAction + "); " + refusedIsPartial +
			". Removing it the usual way stops the program, and persistentVolumeClaimRetentionPolicy can delete its claims: plan it first"
	}
	switch kind, _, _ := strings.Cut(f.Rule, "."); kind {
	case "job":
		return otherwise + "give the Job a new name, or remove it before the upgrade and let the upgrade create it again, and then it runs again (" + ownAction + ")"
	case "service":
		if f.Path == "spec.clusterIP" || f.Path == "spec.clusterIPs" {
			return "or leave the field out of the new version, the cluster then keeps its own address"
		}
	case "pv", "pvc":
		return otherwise + "that is a new claim or volume with a new name and a copy of the data, which you plan; leave the existing one in place"
	case "pod":
		return otherwise + "the Pod has to be removed and created again (" + ownAction + "); it is down in between"
	case "secret", "configmap":
		return otherwise + "give the new one a new name and change what uses it"
	case "storageclass", "csidriver", "priorityclass", "ingressclass":
		return otherwise + "the object has to be removed and created again (" + ownAction + "); " + refusedIsPartial
	case "rolebinding", "clusterrolebinding":
		return otherwise + "the binding has to be removed and created again (" + ownAction + "); the rights are missing in between; " + refusedIsPartial
	case "crd":
		return "STOP: do not remove the definition, every object of its kind goes with it. Read the project's own migration guide"
	}
	return ""
}

// selected names what goes with a selector: the labels of the pod template and
// the Services that select the pods of the old render.
func (c *comparison) selected(f fixedfields.Finding) string {
	match := func(d intake.Document) bool {
		return d.Kind == f.Object.Kind && d.Name == f.Object.Name && d.Namespace == f.Object.Namespace
	}
	labelsOf := func(r render, path ...string) map[string]any {
		found, _ := r.byIdentity(match)
		for _, d := range found {
			node := d.Value
			for _, step := range path {
				node, _ = node[step].(map[string]any)
			}
			return node
		}
		return nil
	}
	was := labelsOf(c.old, "spec", "selector", "matchLabels")
	is := labelsOf(c.next, "spec", "selector", "matchLabels")
	var changed []string
	for key, value := range was {
		if !reflect.DeepEqual(value, is[key]) {
			changed = append(changed, c.shownKey(key))
		}
	}
	for key := range is {
		if _, found := was[key]; !found {
			changed = append(changed, c.shownKey(key))
		}
	}
	text := "with it, put back the labels of the pod template"
	if len(changed) > 0 && !c.in.Redact {
		text += " (" + named(changed) + ")"
	}
	pods := labelsOf(c.old, "spec", "template", "metadata", "labels")
	var services []string
	for _, r := range []render{c.old, c.next} {
		for _, d := range r.documents {
			if d.Kind != "Service" || groupOf(d.APIVersion) != "" || d.Namespace != f.Object.Namespace {
				continue
			}
			spec, _ := d.Value["spec"].(map[string]any)
			selector, _ := spec["selector"].(map[string]any)
			selects := len(selector) > 0
			for key, value := range selector {
				selects = selects && reflect.DeepEqual(pods[key], value)
			}
			if selects {
				services = append(services, c.objectOf(d).String())
			}
		}
	}
	if len(services) > 0 {
		text += ", and the selectors of the Services that select these pods: " + named(services) +
			". A refused upgrade can already have changed a Service; it then has no endpoints"
	} else {
		text += ", and the selector of any Service, outside these renders too, that selects these pods"
	}
	return text
}

// claimSteps are the steps for a larger volume claim template of a
// StatefulSet. They are given only when the storage size is the one thing that
// differs and no render lets the claims be deleted with the StatefulSet.
func (c *comparison) claimSteps(f fixedfields.Finding) string {
	const none = "no step is given for this change of the claim templates: keep the old ones"
	match := func(d intake.Document) bool {
		return d.Kind == "StatefulSet" && d.Name == f.Object.Name && d.Namespace == f.Object.Namespace
	}
	old, _ := c.old.byIdentity(match)
	next, _ := c.next.byIdentity(match)
	if len(old) != 1 || len(next) != 1 {
		return none
	}
	var before, after intake.Document
	for _, d := range old {
		before = d
	}
	for _, d := range next {
		after = d
	}
	a, b := withoutSize(before), withoutSize(after)
	if a == nil || !reflect.DeepEqual(a, b) || deletesClaims(before) || deletesClaims(after) {
		return none
	}
	return "only if the new size is larger and more disk is what you need:\n" +
		"1. enlarge each claim of this StatefulSet (" + ownAction + "). If a claim cannot be enlarged, STOP: the next two steps give no more disk, and the upgrade would still report success\n" +
		"2. " + ownAction + ": kubectl delete statefulset " + c.nameArg(f.Object.Name) + " -n " + c.namespaceArg(f.Object.Namespace) + " --cascade=orphan (pods and claims stay)\n" +
		"3. upgrade (" + ownAction + "). The upgrade does not enlarge a claim"
}

// withoutSize is the claim templates with the requested storage size taken
// out, or nil when there is none to take out.
func withoutSize(d intake.Document) []any {
	spec, _ := d.Value["spec"].(map[string]any)
	list, _ := spec["volumeClaimTemplates"].([]any)
	var out []any
	for _, entry := range list {
		template := copied(entry)
		claim, _ := template["spec"].(map[string]any)
		resources, _ := claim["resources"].(map[string]any)
		requests, _ := resources["requests"].(map[string]any)
		if requests == nil || requests["storage"] == nil {
			return nil
		}
		requests = copied(requests)
		delete(requests, "storage")
		resources, claim = copied(resources), copied(claim)
		resources["requests"], claim["resources"], template["spec"] = requests, resources, claim
		out = append(out, template)
	}
	return out
}

func copied(value any) map[string]any {
	out := map[string]any{}
	object, _ := value.(map[string]any)
	for key, item := range object {
		out[key] = item
	}
	return out
}

// deletesClaims reports a retention policy under which the claims go with the
// StatefulSet, or one that cannot be read.
func deletesClaims(d intake.Document) bool {
	spec, _ := d.Value["spec"].(map[string]any)
	value, found := spec["persistentVolumeClaimRetentionPolicy"]
	if !found {
		return false
	}
	policy, ok := value.(map[string]any)
	return !ok || policy["whenDeleted"] != nil && policy["whenDeleted"] != "Retain"
}
