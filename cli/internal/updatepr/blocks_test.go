// SPDX-License-Identifier: AGPL-3.0-only

package updatepr

import (
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// hunk builds a one-file diff whose hunk header counts match the body.
func hunk(path string, body ...string) string {
	old, neu := 0, 0
	for _, line := range body {
		switch line[0] {
		case '-':
			old++
		case '+':
			neu++
		default:
			old, neu = old+1, neu+1
		}
	}
	return "diff --git a/" + path + " b/" + path + "\n--- a/" + path + "\n+++ b/" + path +
		"\n@@ -1," + strconv.Itoa(old) + " +1," + strconv.Itoa(neu) + " @@\n" + strings.Join(body, "\n") + "\n"
}

// Each run of changed lines is one block, with the old line numbers of the
// removed lines. A path is only a name: a traversal path reads the same.
func TestBlocks(t *testing.T) {
	got, err := Blocks([]byte(hunk("../../etc/x.yaml", " a: 1", "-  - tag: \"2\" # c", "+  - tag: 3", " b: 1", "+c: 4")))
	want := []Block{
		{OldPath: "../../etc/x.yaml", NewPath: "../../etc/x.yaml",
			Removed: []Line{{Num: 2, Text: `  - tag: "2" # c`, Key: "tag", Value: "2", Indent: 4, Item: true}},
			Added:   []Line{{Text: "  - tag: 3", Key: "tag", Value: "3", Indent: 4, Item: true}}},
		{OldPath: "../../etc/x.yaml", NewPath: "../../etc/x.yaml",
			Added: []Line{{Text: "c: 4", Key: "c", Value: "4"}}},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%+v %v", got, err)
	}
	added, err := Blocks([]byte("--- /dev/null\n+++ b/n.yaml\n@@ -0,0 +1 @@\n+a: 1\n"))
	if err != nil || len(added) != 1 || added[0].OldPath != "" || added[0].NewPath != "n.yaml" {
		t.Errorf("new file: %+v %v", added, err)
	}
}

// A diff that cannot be read exactly gives no block and a fixed reason.
func TestBlocksRefuses(t *testing.T) {
	good := hunk("a.yaml", "-a: 1", "+a: 2")
	for name, c := range map[string]struct{ diff, reason string }{
		"not a diff":        {"hello\n", reasonMalformed},
		"rename":            {"diff --git a/a b/b\nsimilarity index 90%\nrename from a\nrename to b\n" + good, reasonRename},
		"copy":              {"diff --git a/a b/b\ncopy from a\ncopy to b\n" + good, reasonRename},
		"binary":            {good + "diff --git a/x b/x\nBinary files a/x and b/x differ\n", reasonRename},
		"binary patch":      {"diff --git a/x b/x\nGIT binary patch\nliteral 0\n", reasonRename},
		"quoted path":       {"diff --git \"a/\\n.yaml\" \"b/\\n.yaml\"\n" + good, reasonMalformed},
		"combined":          {"diff --cc a.yaml\n@@@ -1,1 -1,1 +1,1 @@@\n", reasonMalformed},
		"short hunk":        {"--- a/a.yaml\n+++ b/a.yaml\n@@ -1,3 +1,3 @@\n a: 1\n", reasonMalformed},
		"long hunk":         {"--- a/a.yaml\n+++ b/a.yaml\n@@ -1 +1 @@\n-a: 1\n-b: 1\n+a: 2\n", reasonMalformed},
		"hunk without file": {"@@ -1 +1 @@\n-a: 1\n+a: 2\n", reasonMalformed},
		"huge count":        {"--- a/a\n+++ b/a\n@@ -1,999999999 +1 @@\n", reasonMalformed},
		"oversized":         {good + strings.Repeat(" ", MaxDiffBytes), reasonTooLarge},
		"long line":         {hunk("v.yaml", " a: "+strings.Repeat("x", 5000)), reasonTooLarge},
		"too many files":    {strings.Repeat("diff --git a/a b/a\n", maxFiles+1), reasonTooLarge},
		"nul":               {good + "\x00", reasonMalformed},
		"not UTF-8":         {good + "\xff", reasonMalformed},
	} {
		blocks, err := Blocks([]byte(c.diff))
		var unreadable *Unreadable
		if !errors.As(err, &unreadable) || unreadable.Reason != c.reason || blocks != nil {
			t.Errorf("%s: %+v %v", name, blocks, err)
		}
	}
}
