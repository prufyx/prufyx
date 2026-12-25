// SPDX-License-Identifier: AGPL-3.0-only

package knowledgepacket

import (
	"strings"
	"testing"
)

const (
	oldPackLabel  = "CNCF source rules, active"
	oldOtherLabel = "Rules for further, non-CNCF projects"
	oldWithLabel  = "Projects with a rule or attestation that decides at least one of their last five minor upgrades (A, B or S below), among the projects of the release-line snapshot that the table does not mark as community"
	newPackLabel  = "Active rules for projects of the main rule pack"
	newOtherLabel = "Active rules for other projects"
	newWithLabel  = "Projects with a rule or attestation that decides at least one of their last five minor upgrades (decided or exact pair only), among the projects of the release-line snapshot that the table does not mark as community"
)

// oldBlock is the coverage block as it was before the short block.
func oldBlock(with string) string {
	return "# x\n\n<!-- coverage:begin -->\nGenerated.\n\n| Executable rules | Count |\n| --- | --- |\n" +
		"| " + oldPackLabel + " | 265 across 53 projects (15 withdrawn, not used) |\n" +
		"| " + oldOtherLabel + " | 51 across 10 projects |\n" +
		"| Projects with at least one executable check | 67 |\n" +
		"| " + oldWithLabel + " | " + with + " of 258 |\n" +
		"| Projects with a published CRD rule or line attestation | 48 |\n<!-- coverage:end -->\n"
}

// newBlock is the short block: renamed rows, a new header, new rows.
func newBlock(with string) string {
	return "# x\n\n<!-- coverage:begin -->\nGenerated.\n\n| What | Count |\n| --- | --- |\n" +
		"| " + newPackLabel + " | 265 across 53 projects (15 withdrawn, not used) |\n" +
		"| " + newOtherLabel + " | 51 across 10 projects |\n" +
		"| Projects with a published CRD rule or line attestation | 48 |\n" +
		"| Decided: a rule or a reviewed line record covers every version of both release lines | 116 |\n" +
		"<details>\n\n| Other figures | Count |\n| --- | --- |\n" +
		"| Projects with at least one executable check | 67 |\n" +
		"| " + newWithLabel + " | " + with + " of 258 |\n</details>\n<!-- coverage:end -->\n"
}

func readmeBetween(t *testing.T, oldReadme, newReadme string) *Packet {
	t.Helper()
	dir, _ := newRepo(t)
	write(t, dir, "README.md", oldReadme)
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "old block")
	base := git(t, dir, "rev-parse", "HEAD")
	_, head := mergePR(t, dir, 20, map[string]string{"README.md": newReadme})
	p, err := build(t, dir, base, Input{Schema: InputSchema, PRs: []PRInput{prInput(20, head, "prufyx-bot")}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Renamed rows with equal numbers are no decrease; a really lower number is
// exactly one; a row that has no row of the same meaning is named, not compared.
func TestRenamedReadmeRowsAreNotDecreases(t *testing.T) {
	p := readmeBetween(t, oldBlock("54"), newBlock("54"))
	if p.Summary.Decreases != 0 {
		t.Fatalf("decreases = %d: %+v", p.Summary.Decreases, p.Deltas.Readme)
	}
	for _, d := range p.Deltas.Readme {
		if d.Decrease {
			t.Errorf("false decrease: %+v", d)
		}
		if d.Label == oldPackLabel || d.Label == oldOtherLabel || d.Label == oldWithLabel {
			t.Errorf("an old label is still reported as a row: %+v", d)
		}
	}
	named := false
	for _, d := range p.Deltas.Readme {
		if d.Label == "Executable rules" && strings.Contains(d.Note, "row renamed or gone, not compared") {
			named = true
		}
	}
	if !named {
		t.Errorf("the old header row is not named as not compared: %+v", p.Deltas.Readme)
	}

	p = readmeBetween(t, oldBlock("54"), newBlock("53"))
	var got []string
	for _, d := range p.Deltas.Readme {
		if d.Decrease {
			got = append(got, d.Label)
		}
	}
	if p.Summary.Decreases != 1 || len(got) != 1 || got[0] != newWithLabel {
		t.Fatalf("want exactly the lowered row, got %v (summary %+v)", got, p.Summary)
	}
}
