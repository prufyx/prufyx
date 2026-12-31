// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/cncfprepare"
	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// promUnrendered reports whether a document says what is applied without being
// it: scan renders none of these.
func promUnrendered(documents []intake.Document) bool {
	return slices.ContainsFunc(documents, unrenderedDocument)
}

// unrenderedDocument is promUnrendered for one document: a Kustomization or a
// HelmRelease of any group, a Component of a kustomize group, and every kind of
// the wrapper list of the custom-resource sets.
func unrenderedDocument(document intake.Document) bool {
	switch document.Kind {
	case "Kustomization", "HelmRelease":
		return true
	case "Component":
		return strings.HasPrefix(document.APIVersion, "kustomize.")
	}
	group, _, grouped := strings.Cut(document.APIVersion, "/")
	if !grouped {
		group = ""
	}
	return cncfprepare.IsCRInstanceWrapper(group, document.Kind)
}

// unrenderedGap holds the served-API check when the documents hold a deployer
// object: what it deploys is not in the input, so a pass over the other files
// would be a pass over part of what is applied. It names the files.
func (r *kubernetesRun) unrenderedGap(gaps map[scanreport.GapKey]scanreport.Gap) {
	var names []string
	seen := map[string]bool{}
	for _, document := range r.workspace.Documents {
		path := document.Source.Display
		if !unrenderedDocument(document) || seen[path] {
			continue
		}
		seen[path] = true
		if r.redact {
			path = scanreport.RedactValue(path)
		}
		names = append(names, path)
	}
	if len(names) == 0 {
		return
	}
	// Under redact the order must not show how the hidden paths sort.
	slices.Sort(names)
	gap := func(files string) scanreport.Gap {
		return scanreport.NewGap(kubernetesSlug, nil, scanreport.GapDocumentsUnrendered, files)
	}
	gaps[scanreport.GapDocumentsUnrendered] = gap(fileList(names, scanreport.MaxText-len(gap("").Detail)))
}

// fileList quotes as many of the names as fit in room bytes and counts the
// rest. A first name that does not fit alone is cut from the left, so the file
// name survives.
func fileList(names []string, room int) string {
	rest := func(n int) string {
		if n == 0 {
			return ""
		}
		return fmt.Sprintf(" and %d more file(s)", n)
	}
	list := strconv.Quote(names[0])
	if len(list)+len(rest(len(names)-1)) > room {
		tail := []rune(names[0])
		tail = tail[max(0, len(tail)-room):]
		for len(tail) > 0 && len(strconv.Quote("..."+string(tail)))+len(rest(len(names)-1)) > room {
			tail = tail[1:]
		}
		return strconv.Quote("..."+string(tail)) + rest(len(names)-1)
	}
	shown := 1
	for ; shown < len(names); shown++ {
		next := list + ", " + strconv.Quote(names[shown])
		if len(next)+len(rest(len(names)-shown-1)) > room {
			break
		}
		list = next
	}
	return list + rest(len(names)-shown)
}
