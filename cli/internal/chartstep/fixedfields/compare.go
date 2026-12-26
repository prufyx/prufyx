// SPDX-License-Identifier: AGPL-3.0-only

package fixedfields

import (
	"cmp"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/intake"
)

var targetRE = regexp.MustCompile(`^1\.([1-9][0-9])$`)

// clusterScoped are the built-in kinds that have no namespace, whatever a
// manifest writes.
var clusterScoped = map[string]bool{
	"/ComponentStatus": true, "/Namespace": true, "/Node": true, "/PersistentVolume": true,
	"admissionregistration.k8s.io/MutatingAdmissionPolicy":          true,
	"admissionregistration.k8s.io/MutatingAdmissionPolicyBinding":   true,
	"admissionregistration.k8s.io/MutatingWebhookConfiguration":     true,
	"admissionregistration.k8s.io/ValidatingAdmissionPolicy":        true,
	"admissionregistration.k8s.io/ValidatingAdmissionPolicyBinding": true,
	"admissionregistration.k8s.io/ValidatingWebhookConfiguration":   true,
	"apiextensions.k8s.io/CustomResourceDefinition":                 true,
	"apiregistration.k8s.io/APIService":                             true,
	"authentication.k8s.io/SelfSubjectReview":                       true,
	"authentication.k8s.io/TokenReview":                             true,
	"authorization.k8s.io/SelfSubjectAccessReview":                  true,
	"authorization.k8s.io/SelfSubjectRulesReview":                   true,
	"authorization.k8s.io/SubjectAccessReview":                      true,
	"certificates.k8s.io/CertificateSigningRequest":                 true,
	"certificates.k8s.io/ClusterTrustBundle":                        true,
	"extensions/PodSecurityPolicy":                                  true,
	"flowcontrol.apiserver.k8s.io/FlowSchema":                       true,
	"flowcontrol.apiserver.k8s.io/PriorityLevelConfiguration":       true,
	"internal.apiserver.k8s.io/StorageVersion":                      true,
	"networking.k8s.io/IPAddress":                                   true,
	"networking.k8s.io/IngressClass":                                true,
	"networking.k8s.io/ServiceCIDR":                                 true,
	"node.k8s.io/RuntimeClass":                                      true,
	"policy/PodSecurityPolicy":                                      true,
	"rbac.authorization.k8s.io/ClusterRole":                         true,
	"rbac.authorization.k8s.io/ClusterRoleBinding":                  true,
	"resource.k8s.io/DeviceClass":                                   true,
	"resource.k8s.io/DeviceTaintRule":                               true,
	"resource.k8s.io/ResourceSlice":                                 true,
	"scheduling.k8s.io/PriorityClass":                               true,
	"storage.k8s.io/CSIDriver":                                      true,
	"storage.k8s.io/CSINode":                                        true,
	"storage.k8s.io/StorageClass":                                   true,
	"storage.k8s.io/VolumeAttachment":                               true,
	"storage.k8s.io/VolumeAttributesClass":                          true,
	"storagemigration.k8s.io/StorageVersionMigration":               true,
}

// ClusterScoped reports a built-in kind that has no namespace. A kind it does
// not list, every custom kind among them, is not reported.
func ClusterScoped(apiVersion, kind string) bool {
	return clusterScoped[group(apiVersion)+"/"+kind]
}

// builtinGroups are the API groups the Kubernetes project itself ships.
var builtinGroups = map[string]bool{
	"": true, "apps": true, "batch": true, "policy": true, "autoscaling": true, "extensions": true,
	"admissionregistration.k8s.io": true, "apiextensions.k8s.io": true, "apiregistration.k8s.io": true,
	"authentication.k8s.io": true, "authorization.k8s.io": true, "certificates.k8s.io": true,
	"coordination.k8s.io": true, "discovery.k8s.io": true, "events.k8s.io": true,
	"flowcontrol.apiserver.k8s.io": true, "internal.apiserver.k8s.io": true, "networking.k8s.io": true,
	"node.k8s.io": true, "rbac.authorization.k8s.io": true, "resource.k8s.io": true,
	"scheduling.k8s.io": true, "storage.k8s.io": true, "storagemigration.k8s.io": true,
}

// custom reports the group of a custom resource. Such a group has a dot; a
// name without one that is not in the list stays among what was not checked.
func custom(group string) bool {
	return strings.Contains(group, ".") && !builtinGroups[group]
}

// pairingGroup is the group an object is paired under. The old extensions
// group served the same objects as the groups that replaced it.
func pairingGroup(apiVersion, kind string) string {
	name := group(apiVersion)
	if name != "extensions" {
		return name
	}
	switch kind {
	case "Deployment", "DaemonSet", "ReplicaSet":
		return "apps"
	case "Ingress", "NetworkPolicy":
		return "networking.k8s.io"
	}
	return name
}

// identity pairs an object of one render with one of another.
type identity struct{ group, kind, namespace, name string }

func (i identity) compare(other identity) int {
	return cmp.Or(cmp.Compare(i.group, other.group), cmp.Compare(i.kind, other.kind),
		cmp.Compare(i.namespace, other.namespace), cmp.Compare(i.name, other.name))
}

type side struct {
	stream  stream
	objects map[identity]intake.Document
	// twice holds the identities written more than once.
	twice map[identity]intake.Document
}

func object(document intake.Document) Object {
	return Object{APIVersion: document.APIVersion, Kind: document.Kind, Namespace: document.Namespace, Name: document.Name}
}

// index pairs the documents of one render with their identities and records
// what cannot be paired.
func index(name string, s stream, result *Result) side {
	out := side{stream: s, objects: map[identity]intake.Document{}, twice: map[identity]intake.Document{}}
	for _, omission := range s.omissions {
		result.NotChecked = append(result.NotChecked, Gap{Reason: DocumentNotRead, Side: name, Document: omission.Source.Document})
	}
	for _, document := range s.documents {
		// A namespace written on a cluster-scoped object says nothing: it takes
		// no part in pairing and is not shown.
		if ClusterScoped(document.APIVersion, document.Kind) {
			document.Namespace = ""
		}
		if document.Name == "" {
			result.NotChecked = append(result.NotChecked, Gap{Object: object(document), Reason: NameMissing, Side: name, Document: document.Source.Document})
			continue
		}
		key := identity{group: pairingGroup(document.APIVersion, document.Kind), kind: document.Kind, namespace: document.Namespace, name: document.Name}
		if _, found := out.objects[key]; found {
			out.twice[key] = document
		}
		out.objects[key] = document
	}
	return out
}

// forced reports the Argo CD sync option Force=true, under which the object
// that is applied is deleted and created anew. It is read from the new side
// only: Argo CD reads it from the object it applies. Replace=true alone is an
// update.
func forced(document intake.Document) bool {
	metadata, _ := document.Value["metadata"].(map[string]any)
	annotations, _ := metadata["annotations"].(map[string]any)
	options, _ := annotations["argocd.argoproj.io/sync-options"].(string)
	for _, option := range strings.Split(options, ",") {
		if strings.TrimSpace(option) == "Force=true" {
			return true
		}
	}
	return false
}

// recreated reports annotations of either side under which an object is created
// anew instead of being updated.
func recreated(document intake.Document) bool {
	metadata, _ := document.Value["metadata"].(map[string]any)
	annotations, _ := metadata["annotations"].(map[string]any)
	if _, found := annotations["helm.sh/hook"]; found {
		return true
	}
	if _, found := annotations["argocd.argoproj.io/hook"]; found {
		return true
	}
	if force, _ := annotations["kustomize.toolkit.fluxcd.io/force"].(string); strings.EqualFold(force, "enabled") {
		return true
	}
	return false
}

// Compare compares the streams of in.
func Compare(in Input) (Result, error) {
	match := targetRE.FindStringSubmatch(in.Target)
	if match == nil {
		return Result{}, ErrTarget
	}
	minor, err := strconv.Atoi(match[1])
	if err != nil || minor < firstMinor || minor > lastMinor {
		return Result{}, ErrTarget
	}
	if in.RenderedFor != in.Target {
		return Result{}, ErrRenderedFor
	}
	oldStream, err := read(in.Old)
	if err != nil {
		return Result{}, err
	}
	newStream, err := read(in.New)
	if err != nil {
		return Result{}, err
	}
	var again *stream
	if in.OldAgain != nil {
		s, err := read(in.OldAgain)
		if err != nil {
			return Result{}, err
		}
		again = &s
	}

	var result Result
	before := index("old", oldStream, &result)
	after := index("new", newStream, &result)
	var repeat side
	if again != nil {
		repeat = index("old-again", *again, &result)
	} else {
		result.NotChecked = append(result.NotChecked, Gap{Reason: NoSecondRender})
	}

	all := map[identity]bool{}
	for key := range before.objects {
		all[key] = true
	}
	for key := range after.objects {
		all[key] = true
	}
	keys := make([]identity, 0, len(all))
	for key := range all {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, identity.compare)

	// The names on one side only, to notice a namespace written on one side.
	type unplaced struct{ group, kind, name string }
	lone := map[unplaced]int{}

	for _, key := range keys {
		old, inOld := before.objects[key]
		next, inNew := after.objects[key]
		shown := next
		if !inNew {
			shown = old
		}
		_, oldTwice := before.twice[key]
		_, newTwice := after.twice[key]
		uncovered := custom(key.group)
		if oldTwice || newTwice {
			if uncovered {
				result.NotCovered = append(result.NotCovered, object(shown))
				continue
			}
			result.NotChecked = append(result.NotChecked, Gap{Object: object(shown), Reason: DuplicateObject})
			continue
		}
		if (inOld && recreated(old)) || (inNew && (recreated(next) || forced(next))) {
			result.LeftOut = append(result.LeftOut, Gap{Object: object(shown), Reason: Hook})
			continue
		}
		// Without a counterpart in the second render there is nothing to tell
		// which fields change by themselves.
		var second intake.Document
		unpaired := false
		if again != nil {
			var found bool
			second, found = repeat.objects[key]
			_, twice := repeat.twice[key]
			unpaired = twice || found != inOld
			if found && !twice && inOld && recreated(second) {
				result.LeftOut = append(result.LeftOut, Gap{Object: object(shown), Reason: Hook})
				continue
			}
		}
		if unpaired && !uncovered {
			result.NotChecked = append(result.NotChecked, Gap{Object: object(shown), Reason: SelfDifference})
		}
		switch {
		case !inOld:
			result.Added = append(result.Added, object(next))
		case !inNew:
			result.Removed = append(result.Removed, object(old))
		}
		if !inOld || !inNew {
			short := unplaced{key.group, key.kind, key.name}
			mask := 1
			if inNew {
				mask = 2
			}
			if key.namespace == "" {
				mask <<= 2
			}
			lone[short] |= mask
			// Removed without a namespace and added with one, or the reverse.
			if seen := lone[short]; seen&(1|8) == 1|8 || seen&(2|4) == 2|4 {
				if uncovered {
					result.NotCovered = append(result.NotCovered, object(shown))
				} else {
					result.NotChecked = append(result.NotChecked, Gap{Object: object(shown), Reason: NamespaceOneSide})
				}
			}
			continue
		}
		if uncovered {
			if !reflect.DeepEqual(old.Value, next.Value) {
				result.NotCovered = append(result.NotCovered, object(next))
			}
			continue
		}
		if unpaired {
			continue
		}
		p := &pair{
			minor: minor, object: object(next), old: old, next: next,
			oldStream: before.stream, newStream: after.stream,
			repeated: again != nil, result: &result,
		}
		from := len(result.Findings)
		if again == nil || reflect.DeepEqual(old.Value, second.Value) {
			p.check()
		} else {
			p.checkRepeated(second)
		}
		if again == nil {
			p.dropTemplated(nil, from)
		} else {
			p.dropTemplated(&second, from)
		}
	}
	return result, nil
}

// checkRepeated compares an object that the two renders of the installed
// version write differently. A finding stands only when both old renders give
// it and its field is written the same way by both; the fields that differ are
// listed.
func (p *pair) checkRepeated(second intake.Document) {
	var first, other Result
	one, two := *p, *p
	one.result, two.result = &first, &other
	two.old = second
	one.check()
	two.check()

	both := map[[2]string]bool{}
	for _, finding := range other.Findings {
		both[[2]string{finding.Path, finding.Rule}] = true
	}
	unstable := differingPlaces(nil, p.old.Value, second.Value)
	p.result.Checked = append(p.result.Checked, first.Checked...)
	p.result.NoFixedField = append(p.result.NoFixedField, first.NoFixedField...)
	p.result.NotChecked = append(p.result.NotChecked, first.NotChecked...)
	for _, finding := range first.Findings {
		moving := !both[[2]string{finding.Path, finding.Rule}]
		for _, path := range unstable {
			// The field itself, a part of it or what holds it.
			moving = moving || within(path.String(), finding.Path) || within(finding.Path, path.String())
		}
		if moving {
			p.result.NotChecked = append(p.result.NotChecked, Gap{Object: finding.Object, Path: finding.Path, Rule: finding.Rule, Reason: SelfDifference})
			continue
		}
		p.result.Findings = append(p.result.Findings, finding)
	}
	// Only an object whose kind the tables cover was checked; in another one no
	// field is known to be free.
	for _, path := range unstable {
		p.result.NotChecked = append(p.result.NotChecked, Gap{Object: p.object, Path: path.String(), Reason: SelfDifference,
			MayChange: len(first.Checked) == 1 && unreadAnnotation(p.object, path, p.old, second)})
	}
}

// annotationMaps are the maps of annotations, per kind, whose entries may
// change. An object of a kind not listed has those of its metadata alone.
var annotationMaps = map[string][]place{
	"apps/Deployment":  {at("metadata", "annotations"), at("spec", "template", "metadata", "annotations")},
	"apps/DaemonSet":   {at("metadata", "annotations"), at("spec", "template", "metadata", "annotations")},
	"apps/ReplicaSet":  {at("metadata", "annotations"), at("spec", "template", "metadata", "annotations")},
	"apps/StatefulSet": {at("metadata", "annotations"), at("spec", "template", "metadata", "annotations")},
	"batch/CronJob": {at("metadata", "annotations"), at("spec", "jobTemplate", "metadata", "annotations"),
		at("spec", "jobTemplate", "spec", "template", "metadata", "annotations")},
	// The check of an update names the annotations of a Pod.
	"/Pod": nil,
}

// readAnnotations are the prefixes of the annotations that a check, or the tool
// that applies the files, reads.
var readAnnotations = []string{"helm.sh/", "argocd.argoproj.io/", "kustomize.toolkit.fluxcd.io/", "volume.beta.kubernetes.io/"}

// unreadAnnotation reports that path is one entry of a map of annotations that
// may change, under a key no check reads, written as text or left out in both
// documents. Whatever else it is, it is not free.
func unreadAnnotation(object Object, path place, first, second intake.Document) bool {
	if len(path) == 0 {
		return false
	}
	key, ok := path[len(path)-1].(string)
	if !ok || slices.ContainsFunc(readAnnotations, func(prefix string) bool { return strings.HasPrefix(key, prefix) }) {
		return false
	}
	for _, document := range []intake.Document{first, second} {
		switch get(document, path).(type) {
		case nil, string:
		default:
			return false
		}
	}
	holders, listed := annotationMaps[pairingGroup(object.APIVersion, object.Kind)+"/"+object.Kind]
	if !listed {
		holders = []place{at("metadata", "annotations")}
	}
	return slices.ContainsFunc(holders, func(holds place) bool { return slices.Equal(holds, path[:len(path)-1]) })
}

// within reports whether the field at path is field or a part of it.
func within(path, field string) bool {
	rest, found := strings.CutPrefix(path, field)
	return found && (rest == "" || rest[0] == '.' || rest[0] == '[')
}

// differingPlaces returns, in order, the fields under prefix whose values
// differ.
func differingPlaces(prefix place, a, b any) []place {
	if reflect.DeepEqual(a, b) {
		return nil
	}
	var out []place
	switch left := a.(type) {
	case map[string]any:
		if right, ok := b.(map[string]any); ok {
			names := map[string]bool{}
			for name := range left {
				names[name] = true
			}
			for name := range right {
				names[name] = true
			}
			sorted := make([]string, 0, len(names))
			for name := range names {
				sorted = append(sorted, name)
			}
			slices.Sort(sorted)
			for _, name := range sorted {
				x, inA := left[name]
				y, inB := right[name]
				child := append(slices.Clip(prefix), name)
				if inA != inB {
					out = append(out, child)
					continue
				}
				out = append(out, differingPlaces(child, x, y)...)
			}
			return out
		}
	case []any:
		if right, ok := b.([]any); ok && len(right) == len(left) {
			for index := range left {
				out = append(out, differingPlaces(append(slices.Clip(prefix), index), left[index], right[index])...)
			}
			return out
		}
	}
	return []place{prefix}
}
