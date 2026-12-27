// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/cncfprepare"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/k8sremovals"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// A patch is a fragment, never an applied object, and a patched object is not
// applied as written. For an object at an API version the target does not
// serve, neither shows what is applied: it decides no rule and is UNKNOWN.
// A patch reaches only what its kustomization includes among the input files;
// where that cannot be told, it reaches nothing and the block stays.

// patchTarget selects objects by what a patch states; an empty field states
// nothing.
type patchTarget struct {
	kind, name, group, namespace, labels string
	// by is the file of the patch or the kustomization.
	by string
	// reaches says whether the patch can apply to the objects of a file.
	reaches func(file string) bool
}

func (t patchTarget) selects(document intake.Document) bool {
	return t.reaches(inputFile(document.Source.Display)) &&
		selectorMatches(t.kind, document.Kind) && selectorMatches(t.name, document.Name) &&
		statedMatch(t.group, customresources.GroupOf(document.APIVersion)) && statedMatch(t.namespace, document.Namespace) &&
		labelsMayMatch(t.labels, document.Value)
}

// selectorMatches is kustomize's selector: empty, equal or an anchored
// regular expression.
func selectorMatches(selector, value string) bool {
	if selector == "" || selector == value {
		return true
	}
	expression, err := regexp.Compile("^(?:" + selector + ")$")
	return err == nil && expression.MatchString(value)
}

// statedMatch is kustomize's comparison of a namespace or a group: a stated
// selector selects only an equal value, an object without one included; an
// empty selector selects everything.
func statedMatch(selector, value string) bool {
	return selector == "" || selector == value
}

// labelsMayMatch is false when an equality of the label selector does not hold
// on the labels the object states, and when the selector holds a requirement
// that is not one equality: it is not read, so it selects nothing here.
func labelsMayMatch(selector string, value map[string]any) bool {
	metadata, _ := value["metadata"].(map[string]any)
	labels, _ := metadata["labels"].(map[string]any)
	for _, requirement := range strings.Split(selector, ",") {
		if strings.TrimSpace(requirement) == "" {
			continue
		}
		key, wanted, found := strings.Cut(requirement, "=")
		if !found || strings.HasSuffix(key, "!") {
			return false
		}
		if labels[strings.TrimSpace(key)] != strings.TrimSpace(strings.TrimPrefix(wanted, "=")) {
			return false
		}
	}
	return true
}

func inputFile(display string) string { return path.Clean(filepath.ToSlash(display)) }

// patchSet is what the input says about patches.
type patchSet struct {
	// files are the documents of each input file.
	files map[string][]intake.Document
	// kustomizations are the kustomize files of each directory.
	kustomizations map[string][]intake.Document
	// listed files are named as patches; resources are included as objects.
	listed, resources map[string]bool
	targets           []patchTarget
}

func isKustomizeKind(document intake.Document) bool {
	return document.Kind == "Kustomization" || document.Kind == "Component"
}

// patches reads the kustomizations and patch documents of the input.
func patches(documents, auxiliary []intake.Document) patchSet {
	set := patchSet{files: map[string][]intake.Document{}, kustomizations: map[string][]intake.Document{}, listed: map[string]bool{}, resources: map[string]bool{}}
	for _, document := range documents {
		file := inputFile(document.Source.Display)
		set.files[file] = append(set.files[file], document)
	}
	var flux []intake.Document
	for _, document := range slices.Concat(documents, auxiliary) {
		base := path.Base(inputFile(document.Source.Display))
		named := base == "kustomization.yaml" || base == "kustomization.yml" || base == "Kustomization"
		if !named && !isKustomizeKind(document) {
			continue
		}
		// A Flux Kustomization holds its fields under spec.
		if _, ok := document.Value["spec"].(map[string]any); ok {
			flux = append(flux, document)
			continue
		}
		dir := path.Dir(inputFile(document.Source.Display))
		set.kustomizations[dir] = append(set.kustomizations[dir], document)
	}
	for _, kustomizations := range set.kustomizations {
		for _, kustomization := range kustomizations {
			included, members := map[string]bool{}, []intake.Document{kustomization}
			set.include(kustomization, included, &members, map[string]bool{})
			reaches := func(file string) bool { return included[file] }
			// A component's patches apply to what includes the component.
			for _, member := range members {
				set.read(member, member.Value, reaches)
			}
		}
	}
	for _, document := range flux {
		spec, _ := document.Value["spec"].(map[string]any)
		relative, _ := spec["path"].(string)
		root := path.Clean(relative)
		included := map[string]bool{}
		// The path is read from where the scan runs. The root of the source
		// ("." or no path) cannot be told from the input.
		if root != "." {
			for _, kustomization := range set.kustomizations[root] {
				set.include(kustomization, included, &[]intake.Document{}, map[string]bool{})
			}
			if len(set.kustomizations[root]) == 0 {
				for file := range set.files {
					included[file] = strings.HasPrefix(file, root+"/")
				}
			}
		}
		set.read(document, spec, func(file string) bool { return included[file] })
	}
	// A patch directive in a file no kustomization lists reaches the files
	// beside it.
	for file, held := range set.files {
		if set.listed[file] {
			continue
		}
		for _, patch := range held {
			if hasPatchDirective(patch.Value) {
				set.identity(patch, patch.Source.Display, func(other string) bool { return path.Dir(other) == path.Dir(file) })
			}
		}
	}
	return set
}

// include adds the input files a kustomization includes, and its components.
// A remote entry or one that is not in the input adds nothing.
func (s *patchSet) include(kustomization intake.Document, included map[string]bool, members *[]intake.Document, seen map[string]bool) {
	dir := path.Dir(inputFile(kustomization.Source.Display))
	for _, field := range []string{"resources", "bases", "components"} {
		entries, _ := kustomization.Value[field].([]any)
		for _, entry := range entries {
			relative, _ := entry.(string)
			if relative == "" {
				continue
			}
			target := path.Join(dir, relative)
			if _, found := s.files[target]; found && field != "components" {
				included[target], s.resources[target] = true, true
				continue
			}
			if seen[target] {
				continue
			}
			seen[target] = true
			for _, next := range s.kustomizations[target] {
				if field == "components" {
					*members = append(*members, next)
				}
				s.include(next, included, members, seen)
			}
		}
	}
}

// read adds the targets of the patches of one kustomization.
func (s *patchSet) read(kustomization intake.Document, spec map[string]any, reaches func(string) bool) {
	by := kustomization.Source.Display
	for _, field := range []string{"patches", "patchesStrategicMerge", "patchesJson6902"} {
		entries, _ := spec[field].([]any)
		for _, entry := range entries {
			switch typed := entry.(type) {
			case string:
				// A file, or the patch itself.
				if !s.inline(typed, by, reaches) {
					s.listedFile(kustomization, typed, true, reaches)
				}
			case map[string]any:
				// A target, when stated, replaces the identity in the patch.
				target, targeted := typed["target"].(map[string]any)
				if targeted {
					text := func(key string) string { value, _ := target[key].(string); return value }
					// A target by label or group alone names no object, and
					// takes no block away.
					if text("kind") != "" || text("name") != "" {
						s.targets = append(s.targets, patchTarget{text("kind"), text("name"), text("group"), text("namespace"), text("labelSelector"), by, reaches})
					}
				}
				if relative, ok := typed["path"].(string); ok {
					s.listedFile(kustomization, relative, !targeted, reaches)
				}
				if text, ok := typed["patch"].(string); ok && !targeted {
					s.inline(text, by, reaches)
				}
				if _, ok := typed["kind"].(string); ok {
					apiVersion, _ := typed["apiVersion"].(string)
					kind, _ := typed["kind"].(string)
					metadata, _ := typed["metadata"].(map[string]any)
					name, _ := metadata["name"].(string)
					namespace, _ := metadata["namespace"].(string)
					s.identity(intake.Document{APIVersion: apiVersion, Kind: kind, Name: name, Namespace: namespace}, by, reaches)
				}
			}
		}
	}
}

// identity adds what a patch document says it patches.
func (s *patchSet) identity(patch intake.Document, by string, reaches func(string) bool) {
	if patch.Name == "" {
		return
	}
	s.targets = append(s.targets, patchTarget{
		kind: patch.Kind, name: regexp.QuoteMeta(patch.Name), namespace: patch.Namespace,
		group: customresources.GroupOf(patch.APIVersion), by: by, reaches: reaches,
	})
}

// inline reads a patch given as text.
func (s *patchSet) inline(text, by string, reaches func(string) bool) bool {
	decoded, err := intake.Decode(by, []byte(text))
	if err != nil || len(decoded.Documents) == 0 {
		return false
	}
	for _, patch := range decoded.Documents {
		s.identity(patch, by, reaches)
	}
	return true
}

// listedFile notes a patch file. One outside the directory of its
// kustomization is not loaded by kustomize, so it is left as it is.
func (s *patchSet) listedFile(kustomization intake.Document, relative string, named bool, reaches func(string) bool) {
	clean := path.Clean(relative)
	if clean == ".." || strings.HasPrefix(clean, "../") || path.IsAbs(clean) {
		return
	}
	file := path.Join(path.Dir(inputFile(kustomization.Source.Display)), clean)
	s.listed[file] = true
	if !named {
		return
	}
	// A file the kustomization also lists as a resource is merged onto itself:
	// the object stays as written, so its own identity is no target.
	if listsAsResource(kustomization, file) {
		return
	}
	for _, patch := range s.files[file] {
		s.identity(patch, patch.Source.Display, reaches)
	}
}

// listsAsResource reports whether a kustomization names the file among its
// resources or bases.
func listsAsResource(kustomization intake.Document, file string) bool {
	dir := path.Dir(inputFile(kustomization.Source.Display))
	for _, field := range []string{"resources", "bases"} {
		entries, _ := kustomization.Value[field].([]any)
		for _, entry := range entries {
			relative, _ := entry.(string)
			if relative != "" && path.Join(dir, relative) == file {
				return true
			}
		}
	}
	return false
}

// isPatch reports a document that is not read as an applied object.
func (s patchSet) isPatch(document intake.Document) bool {
	file := inputFile(document.Source.Display)
	return s.listed[file] && !s.resources[file] || hasPatchDirective(document.Value)
}

// hasPatchDirective reports a strategic merge directive at any depth.
func hasPatchDirective(value any) bool {
	switch typed := value.(type) {
	case map[string]any:
		if _, found := typed["$patch"]; found {
			return true
		}
		for _, child := range typed {
			if hasPatchDirective(child) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(typed, hasPatchDirective)
	}
	return false
}

// patchedGap finds the objects at API versions the target line does not serve
// that are patches or that a patch touches, and names the files of both.
func (r *kubernetesRun) patchedGap(to string) {
	r.patched = map[intake.Source]bool{}
	targetLine, ok := lineattest.LineOf(to)
	if !ok {
		return
	}
	set := patches(r.apply.Documents, r.workspace.Auxiliary)
	removed := k8sremovals.AdmissionRemovedVersions()
	files := map[string]bool{}
	for _, document := range r.apply.Documents {
		group, version, found := strings.Cut(document.APIVersion, "/")
		if !found {
			group, version = "", document.APIVersion
		}
		if !slices.ContainsFunc(removed, func(removal k8sremovals.RemovedVersion) bool {
			return removalApplies(removal, group, version, document.Kind, targetLine)
		}) {
			continue
		}
		var by []string
		for _, target := range set.targets {
			if target.selects(document) {
				by = append(by, target.by)
			}
		}
		if len(by) == 0 && !set.isPatch(document) {
			continue
		}
		r.patched[document.Source] = true
		for _, file := range append(by, document.Source.Display) {
			if r.redact {
				file = scanreport.RedactValue(file)
			}
			files[file] = true
		}
	}
	if len(r.patched) == 0 {
		return
	}
	names := make([]string, 0, len(files))
	for file := range files {
		names = append(names, file)
	}
	slices.Sort(names)
	gap := func(list string) scanreport.Gap {
		return scanreport.NewGap(kubernetesSlug, nil, scanreport.GapAPIVersionPatched, len(r.patched), list)
	}
	r.rootGaps[scanreport.GapAPIVersionPatched] = gap(fileList(names, scanreport.MaxText-len(gap("").Detail)))
}

// onlyPatched reports a claim that rests on patches and patched objects alone.
func (r *kubernetesRun) onlyPatched(claim constraintengine.Claim, scan cncfprepare.KubernetesScan) bool {
	sources := 0
	for _, fact := range claim.RequiredFacts {
		for _, source := range scan.Sources[fact.FactID] {
			if !r.patched[source] {
				return false
			}
			sources++
		}
	}
	return sources > 0
}
