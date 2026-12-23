// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/scanlisted"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// spanOf words the span of the upgrade a component set aside was asked for.
func spanOf(u UnknownComponent) string {
	switch {
	case u.current != "" && u.target != "":
		return " from " + u.current + " to " + u.target
	case u.target != "":
		return " up to " + u.target
	case u.current != "":
		return " from " + u.current
	}
	return ""
}

// addSetAside reports a name that Prufyx lists and scan has no knowledge for:
// it is in the inventory, never covered, and it has a COMPONENT_NOT_COVERED gap.
// A gap keeps the whole answer from PASS and no finding or pass is made for it.
func addSetAside(report *scanreport.Report, u UnknownComponent) {
	component := scanreport.Component{
		Name: u.Component, Current: u.current, CurrentSource: u.currentSource,
		Target: u.target, TargetSource: u.targetSource, Chart: u.chart,
	}
	if isCommunity(u.Component) {
		component.Catalog = cncfcheck.CatalogCommunity
		report.Notes = append(report.Notes, scanreport.Text(scanreport.NoteCommunityCatalog, u.Component))
	}
	report.Inventory = append(report.Inventory, component)
	key := scanreport.GapNoScanKnowledge
	if scanlisted.HasProjectCheck(u.Component) {
		key = scanreport.GapNoScanKnowledgeProjectCheck
	}
	report.Gaps = append(report.Gaps, scanreport.NewGap(u.Component, nil, key, u.Component, spanOf(u)))
}

// noKnowledgeNext rewrites the next step of a custom resource whose owner scan
// has no knowledge for. Passing versions for it would only end in the same
// gap, so the sentence says so instead of asking for them.
func noKnowledgeNext(resources []scanreport.CustomResource, knowledge Knowledge, setAside map[string]bool) {
	for i := range resources {
		resource := &resources[i]
		if resource.Component == "" || resource.Status != scanreport.CRStatusNotEvaluated {
			continue
		}
		if !setAside[resource.Component] {
			if _, known := knowledge.Component(resource.Component); known || !scanlisted.Listed(resource.Component) {
				continue
			}
		}
		resource.Reason = scanreport.CRPairNotCovered
		resource.Next = "scan has no knowledge about " + resource.Component + " yet, so this object is not checked; read the " + resource.Component + " release notes by hand"
	}
}
