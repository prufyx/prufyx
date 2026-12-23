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

// clusterScoped kinds have no namespace, whatever a manifest writes.
var clusterScoped = map[string]bool{
	"/PersistentVolume": true, "storage.k8s.io/StorageClass": true, "storage.k8s.io/CSIDriver": true,
	"networking.k8s.io/IngressClass": true, "rbac.authorization.k8s.io/ClusterRoleBinding": true,
	"rbac.authorization.k8s.io/ClusterRole": true, "scheduling.k8s.io/PriorityClass": true,
	"apiextensions.k8s.io/CustomResourceDefinition": true, "/Namespace": true,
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
		if document.Name == "" {
			result.NotChecked = append(result.NotChecked, Gap{Object: object(document), Reason: NameMissing, Side: name, Document: document.Source.Document})
			continue
		}
		key := identity{group: group(document.APIVersion), kind: document.Kind, namespace: document.Namespace, name: document.Name}
		if clusterScoped[key.group+"/"+key.kind] {
			key.namespace = ""
		}
		if _, found := out.objects[key]; found {
			out.twice[key] = document
		}
		out.objects[key] = document
	}
	return out
}

// recreated reports annotations under which an object is created anew instead
// of being updated.
func recreated(document intake.Document) bool {
	metadata, _ := document.Value["metadata"].(map[string]any)
	annotations, _ := metadata["annotations"].(map[string]any)
	if _, found := annotations["helm.sh/hook"]; found {
		return true
	}
	if _, found := annotations["argocd.argoproj.io/hook"]; found {
		return true
	}
	options, _ := annotations["argocd.argoproj.io/sync-options"].(string)
	for _, option := range strings.Split(options, ",") {
		if option = strings.TrimSpace(option); option == "Force=true" || option == "Replace=true" {
			return true
		}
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
		if (inOld && recreated(old)) || (inNew && recreated(next)) {
			result.LeftOut = append(result.LeftOut, Gap{Object: object(shown), Reason: Hook})
			continue
		}
		differsByItself := false
		if again != nil {
			second, found := repeat.objects[key]
			_, twice := repeat.twice[key]
			differsByItself = twice || found != inOld || (found && !reflect.DeepEqual(second.Value, old.Value))
		}
		if differsByItself && !uncovered {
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
		if differsByItself {
			continue
		}
		p := &pair{
			minor: minor, object: object(next), old: old, next: next,
			oldStream: before.stream, newStream: after.stream,
			repeated: again != nil, result: &result,
		}
		p.check()
	}
	return result, nil
}
