// SPDX-License-Identifier: AGPL-3.0-only

package knowledgepacket

import (
	"os"
	"testing"
)

// The packet reader finds its rows in the coverage block that is committed in
// this repository: unique labels, the floor row among them, and the counted
// upgrades row.
func TestReadmeRowsOfTheRepositoryREADME(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := readmeRows(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{
		"Projects with a published CRD rule or line attestation",
		"Upgrades counted: the last five minor upgrades of each tracked project",
		"Active rules for CNCF projects (the CNCF source-rule pack)",
		"Active rules for other projects (a separate registry; CNCF status not asserted)",
		"No answer yet",
	} {
		if _, ok := rows[label]; !ok {
			t.Errorf("the packet reader does not find the row %q (rows: %v)", label, rows)
		}
	}
}
