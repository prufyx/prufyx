// SPDX-License-Identifier: AGPL-3.0-only

package scanreport

import (
	"fmt"
	"strconv"
)

// droppedDocument is one document that was not read in full, worded: where it
// is, what it declares (empty when not literal) and what that means.
type droppedDocument struct {
	place, object, status string
	entry                 Omitted
}

// droppedDocuments lists every dropped document of a report, in its order.
// Files the walk did not open and the scan's own configuration are not
// documents of the input and are left to their gaps.
func droppedDocuments(report Report) []droppedDocument {
	var out []droppedDocument
	for _, entry := range report.Omitted {
		d := droppedDocument{entry: entry}
		switch entry.Reason {
		case omittedTemplated, omittedUnparseable:
			d.status = fmt.Sprintf(labelDroppedUnrendered, entry.Reason)
			if entry.PartlyRead {
				d.status = labelPartlyRead
			}
		case omittedNotShaped, omittedNestedList, omittedListShape:
			d.status = fmt.Sprintf(labelDroppedOther, entry.Reason)
		default:
			continue
		}
		d.place = short(entry.File)
		switch {
		case entry.Line > 0:
			d.place += ":" + strconv.Itoa(entry.Line)
		case entry.Reason != omittedUnparseable:
			// A file that does not parse has no document to number.
			d.place += "#" + strconv.Itoa(entry.Document)
			if entry.Item >= 0 {
				d.place += "/" + strconv.Itoa(entry.Item)
			}
		}
		if entry.APIVersion != "" && entry.Kind != "" {
			d.object = entry.APIVersion + " " + entry.Kind
		}
		out = append(out, d)
	}
	return out
}
