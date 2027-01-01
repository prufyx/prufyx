// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"path"
	"strings"
	"text/template/parse"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// A fail message is never rendered: fail stops the rendering with an error.
// A chart helper that names the kind only there can emit it no more than a
// helper that does not name it at all, which the scan does not report.

const (
	// maxFailTemplateBytes and maxFailTemplateDepth bound the template read.
	maxFailTemplateBytes = 64 << 10
	maxFailTemplateDepth = 32
	failMessageDetail    = "a chart template helper that names the CustomResourceDefinition kind only in messages of fail, which is never rendered"
)

// kindOnlyInFail reports that each of the words places data names the kind
// lies in the literal argument of an action that is fail of one string. The
// template is parsed as Helm parses it; a place this walk does not reach is
// not counted, so it keeps the file a finding.
func kindOnlyInFail(data []byte, words int) bool {
	if words == 0 || len(data) > maxFailTemplateBytes {
		return false
	}
	t := parse.New("root")
	t.Mode = parse.SkipFuncCheck
	trees := map[string]*parse.Tree{}
	if _, err := t.Parse(string(data), "", "", trees); err != nil {
		return false
	}
	found := 0
	for _, tree := range trees {
		found += failWords(tree.Root, 0)
	}
	return found == words
}

// failWords counts the places the fail messages under list name the kind.
func failWords(list *parse.ListNode, depth int) int {
	if list == nil || depth > maxFailTemplateDepth {
		return 0
	}
	found := 0
	branch := func(b *parse.BranchNode) {
		found += failWords(b.List, depth+1) + failWords(b.ElseList, depth+1)
	}
	for _, node := range list.Nodes {
		switch n := node.(type) {
		case *parse.IfNode:
			branch(&n.BranchNode)
		case *parse.RangeNode:
			branch(&n.BranchNode)
		case *parse.WithNode:
			branch(&n.BranchNode)
		case *parse.ActionNode:
			p := n.Pipe
			if p == nil || len(p.Decl) != 0 || p.IsAssign || len(p.Cmds) != 1 || len(p.Cmds[0].Args) != 2 {
				continue
			}
			fn, ok := p.Cmds[0].Args[0].(*parse.IdentifierNode)
			msg, literal := p.Cmds[0].Args[1].(*parse.StringNode)
			if ok && literal && fn.Ident == "fail" {
				found += len(wordRE.FindAllStringIndex(msg.Quoted, -1))
			}
		}
	}
	return found
}

// isChartHelper reports a .tpl file under the templates directory of a Helm
// chart: elsewhere another engine may read the same text, and render it.
func isChartHelper(r extract.PinnedReader, repo extract.RepoRef, commit, p string) (bool, error) {
	if !strings.HasSuffix(path.Base(p), ".tpl") {
		return false, nil
	}
	_, ok, err := specChartDir(r, repo, commit, p)
	return ok, err
}
