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
	newPackLabel  = "Active rules for CNCF projects (the CNCF source-rule pack)"
	newOtherLabel = "Active rules for other projects (a separate registry; CNCF status not asserted)"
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
		"| Decided: a rule or a release-line record, checked in our own process (mostly by automated programs), covers every version of both release lines | 116 |\n" +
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

func blk(header string, rows ...string) string {
	s := "# x\n\n<!-- coverage:begin -->\nGenerated.\n\n| " + header + " | Count |\n| --- | --- |\n"
	for _, r := range rows {
		s += r + "\n"
	}
	return s + "<!-- coverage:end -->\n"
}

// Each case below must be reported exactly as wanted; the controls show that
// the same machinery reports no decrease where there is none, so a case can
// fail in both directions.
func TestReadmeRowCases(t *testing.T) {
	cases := []struct {
		name       string
		base, head string
		decreases  []string // labels reported as a decrease
		notCompare []string // labels named as not compared
	}{
		{"row really removed",
			blk("X", "| Projects with a check | 67 |"), blk("X", "| Other | 1 |"),
			[]string{"Projects with a check"}, nil},
		{"old and new label both in the base, old one gone from the head",
			blk("X", "| "+oldPackLabel+" | 265 |", "| "+newPackLabel+" | 265 |"), blk("X", "| "+newPackLabel+" | 265 |"),
			[]string{oldPackLabel}, nil},
		{"old label still in the head and lower",
			blk("X", "| "+oldPackLabel+" | 265 |"), blk("X", "| "+oldPackLabel+" | 264 |", "| "+newPackLabel+" | 265 |"),
			[]string{oldPackLabel}, nil},
		{"new value is not a number",
			blk("X", "| "+oldWithLabel+" | 54 of 258 |"), blk("X", "| "+newWithLabel+" | n/a |"),
			[]string{newWithLabel}, nil},
		{"Executable rules is a real row with a number that vanished",
			blk("X", "| Executable rules | 12 |"), blk("X", "| Other | 1 |"),
			[]string{"Executable rules"}, nil},
		{"control: Executable rules is the old header",
			blk("Executable rules", "| "+oldPackLabel+" | 265 |"), blk("What", "| "+newPackLabel+" | 265 |"),
			nil, []string{"Executable rules"}},
		{"control: renamed row, equal number",
			blk("X", "| "+oldPackLabel+" | 265 |"), blk("X", "| "+newPackLabel+" | 265 |"),
			nil, nil},
		{"control: renamed row, higher number",
			blk("X", "| "+oldPackLabel+" | 265 |"), blk("X", "| "+newPackLabel+" | 266 |"),
			nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := readmeBetween(t, c.base, c.head)
			var dec, nc []string
			for _, d := range p.Deltas.Readme {
				if d.Decrease {
					dec = append(dec, d.Label)
					if d.Note != "" {
						t.Errorf("a decrease carries a note: %+v", d)
					}
				}
				if d.Note != "" {
					nc = append(nc, d.Label)
				}
			}
			if strings.Join(dec, "|") != strings.Join(c.decreases, "|") || p.Summary.Decreases != len(c.decreases) {
				t.Errorf("decreases %v (summary %d), want %v", dec, p.Summary.Decreases, c.decreases)
			}
			if strings.Join(nc, "|") != strings.Join(c.notCompare, "|") || p.Summary.NotCompared != len(c.notCompare) {
				t.Errorf("not compared %v (summary %d), want %v", nc, p.Summary.NotCompared, c.notCompare)
			}
		})
	}
}

// A person reading the packet sees every row that was not compared.
func TestNotComparedRowIsShown(t *testing.T) {
	p := readmeBetween(t, blk("Executable rules", "| "+oldPackLabel+" | 265 |"), blk("What", "| "+newPackLabel+" | 265 |"))
	md := p.Markdown()
	if !strings.Contains(md, "NOT COMPARED: Executable rules: row renamed or gone, not compared") {
		t.Errorf("the packet does not show the row:\n%s", md)
	}
	if !strings.Contains(md, "NOT-COMPARED=1") {
		t.Errorf("the summary does not count it:\n%s", md)
	}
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
