// SPDX-License-Identifier: AGPL-3.0-only

package valuechecks

import (
	"maps"
	"slices"
	"strings"
	"text/template/parse"
)

// The templates are parsed with the parser Helm's engine is built on and are
// never executed.

type refKind int

const (
	// exact names a key without reading what is under it.
	exact refKind = iota
	// whole may read everything under the key.
	whole
	// dynamic reads a member of the key whose name is computed.
	dynamic
)

type ref struct {
	path []string
	kind refKind
	file string
	line int
}

type refs []ref

type reading struct {
	// direct is a use that names the key or something under it.
	direct *ref
	// whole is a use of an object above the key, below the values root.
	whole   *ref
	root    bool
	dynamic bool
}

func (r reading) any() bool { return r.direct != nil || r.whole != nil || r.root || r.dynamic }

func (all refs) read(key []string) reading {
	var out reading
	for i := range all {
		r := &all[i]
		switch {
		case len(r.path) >= len(key):
			if slices.Equal(r.path[:len(key)], key) && out.direct == nil {
				out.direct = r
			}
		case !slices.Equal(r.path, key[:len(r.path)]) || r.kind == exact:
		case r.kind == dynamic:
			out.dynamic = true
		case len(r.path) == 0:
			out.root = true
		case out.whole == nil:
			out.whole = r
		}
	}
	return out
}

// dotKind says what "." or "$" stands for.
type dotKind int

const (
	dotOther dotKind = iota
	// dotRoot is the chart's own root context.
	dotRoot
	// dotValues is a place under the values.
	dotValues
)

type context struct {
	kind dotKind
	path []string
}

type variable struct {
	at context
	// built marks text put together at run time.
	built bool
}

type scanner struct {
	p      *pkg
	file   string
	text   string
	dollar context
	vars   map[string]variable
	out    *refs
	depth  int
}

// readTemplate returns what one template text reads.
func (p *pkg) readTemplate(file, text string) (refs, error) {
	var out refs
	err := p.scan(file, text, 0, &out)
	return out, err
}

// readString reads a string value that may be evaluated as a template. One
// that does not parse matters only when the chart evaluates strings.
func (p *pkg) readString(text string, out *refs) {
	if p.scan("values", text, 0, out) != nil {
		p.badString = true
	}
}

func (p *pkg) scan(file, text string, depth int, out *refs) error {
	tree := parse.New(file)
	tree.Mode = parse.SkipFuncCheck
	trees := map[string]*parse.Tree{}
	if _, err := tree.Parse(text, "{{", "}}", trees); err != nil {
		return err
	}
	names := make([]string, 0, len(trees))
	for name := range trees {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		// The data of a named template is whatever its caller passes.
		dot := context{kind: dotOther}
		if name == file {
			dot = context{kind: dotRoot}
		}
		s := &scanner{p: p, file: file, text: text, dollar: dot, vars: map[string]variable{}, out: out, depth: depth}
		s.list(trees[name].Root, dot)
	}
	return nil
}

func (s *scanner) add(path []string, kind refKind, pos parse.Pos) {
	line := 0
	if int(pos) >= 0 && int(pos) <= len(s.text) {
		line = 1 + strings.Count(s.text[:pos], "\n")
	}
	*s.out = append(*s.out, ref{path: slices.Clone(path), kind: kind, file: s.file, line: line})
}

func (s *scanner) list(list *parse.ListNode, dot context) {
	if list == nil {
		return
	}
	for _, node := range list.Nodes {
		switch n := node.(type) {
		case *parse.ActionNode:
			s.pipe(n.Pipe, dot, false, false)
		case *parse.TemplateNode:
			s.pipe(n.Pipe, dot, false, true)
		case *parse.IfNode:
			saved := maps.Clone(s.vars)
			s.pipe(n.Pipe, dot, true, false)
			s.list(n.List, dot)
			s.list(n.ElseList, dot)
			s.vars = saved
		case *parse.RangeNode:
			saved := maps.Clone(s.vars)
			s.pipe(n.Pipe, dot, false, false)
			s.list(n.List, context{kind: dotOther})
			s.list(n.ElseList, dot)
			s.vars = saved
		case *parse.WithNode:
			saved := maps.Clone(s.vars)
			inner := context{kind: dotOther}
			if at, ok := s.single(n.Pipe, dot); ok && len(n.Pipe.Decl) == 0 {
				if at.kind == dotValues {
					s.add(at.path, exact, n.Pipe.Position())
				}
				inner = at
			} else {
				s.pipe(n.Pipe, dot, false, false)
			}
			s.list(n.List, inner)
			s.list(n.ElseList, dot)
			s.vars = saved
		}
	}
}

// single resolves a pipeline that is one reference and nothing else.
func (s *scanner) single(pipe *parse.PipeNode, dot context) (context, bool) {
	if pipe == nil || len(pipe.Cmds) != 1 || len(pipe.Cmds[0].Args) != 1 {
		return context{}, false
	}
	at := s.resolve(pipe.Cmds[0].Args[0], dot)
	return at, at.kind != dotOther
}

// resolve says what a field, variable or dot stands for.
func (s *scanner) resolve(node parse.Node, dot context) context {
	below := func(base context, idents []string) context {
		if at := slices.Index(idents, "Values"); at >= 0 {
			return context{kind: dotValues, path: idents[at+1:]}
		}
		switch {
		case base.kind == dotValues:
			return context{kind: dotValues, path: append(slices.Clone(base.path), idents...)}
		case len(idents) == 0:
			return base
		}
		return context{kind: dotOther}
	}
	switch n := node.(type) {
	case *parse.DotNode:
		return dot
	case *parse.FieldNode:
		return below(dot, n.Ident)
	case *parse.VariableNode:
		base := s.vars[n.Ident[0]].at
		if n.Ident[0] == "$" {
			base = s.dollar
		}
		return below(base, n.Ident[1:])
	}
	return context{kind: dotOther}
}

// Functions that receive the root context without reading the values in it.
var passesRoot = map[string]bool{"include": true, "template": true, "tpl": true, "dict": true, "list": true}

// Functions whose result is text the chart's own words do not show.
var builders = map[string]bool{
	"printf": true, "print": true, "println": true, "cat": true, "replace": true, "b64dec": true,
	"join": true, "nospace": true, "repeat": true, "substr": true, "include": true,
	"regexReplaceAll": true, "regexReplaceAllLiteral": true,
}

func (s *scanner) built(node parse.Node) bool {
	switch n := node.(type) {
	case *parse.IdentifierNode:
		return builders[n.Ident]
	case *parse.FieldNode:
		return slices.Contains(n.Ident, "Files")
	case *parse.VariableNode:
		return s.vars[n.Ident[0]].built || slices.Contains(n.Ident, "Files")
	case *parse.ChainNode:
		return slices.Contains(n.Field, "Files") || s.built(n.Node)
	case *parse.PipeNode:
		for _, cmd := range n.Cmds {
			if slices.ContainsFunc(cmd.Args, s.built) {
				return true
			}
		}
	}
	return false
}

func function(cmd *parse.CommandNode) string {
	if len(cmd.Args) > 0 {
		if ident, ok := cmd.Args[0].(*parse.IdentifierNode); ok {
			return ident.Ident
		}
	}
	return ""
}

// pipe records what a pipeline reads. condition: it is the test of an "if".
// root: its value may be the root context without that reading the values.
func (s *scanner) pipe(pipe *parse.PipeNode, dot context, condition, root bool) {
	if pipe == nil {
		return
	}
	declares := len(pipe.Decl) > 0
	if at, ok := s.single(pipe, dot); ok && declares && !pipe.IsAssign && len(pipe.Decl) == 1 {
		// Another name for the root or for a place under the values.
		if at.kind == dotValues && len(at.path) > 0 {
			s.add(at.path, exact, pipe.Position())
		}
		s.vars[pipe.Decl[0].Ident[0]] = variable{at: at}
		return
	}
	for i, cmd := range pipe.Cmds {
		next := ""
		if i+1 < len(pipe.Cmds) {
			next = function(pipe.Cmds[i+1])
		}
		s.command(cmd, dot, condition && len(pipe.Cmds) == 1, root, i, next)
	}
	if !declares {
		return
	}
	built := s.built(pipe)
	for _, v := range pipe.Decl {
		name := v.Ident[0]
		if pipe.IsAssign {
			// The name no longer stands for one place: what it stood for
			// may still be read through it.
			if old := s.vars[name].at; old.kind == dotValues {
				s.add(old.path, whole, pipe.Position())
			}
			built = built || s.vars[name].built
		}
		s.vars[name] = variable{built: built}
	}
}

func (s *scanner) command(cmd *parse.CommandNode, dot context, condition, root bool, index int, next string) {
	fn := function(cmd)
	args := cmd.Args
	if fn != "" {
		args = args[1:]
	}
	switch fn {
	case "tpl":
		s.p.usesTpl = true
		if len(args) != 2 || index > 0 || s.built(args[0]) {
			s.p.builtAtRunTime = true
		}
	case "index", "get", "hasKey":
		if len(args) > 1 {
			if at := s.resolve(args[0], dot); at.kind == dotValues {
				s.member(fn, at.path, args[1:], cmd.Position())
				for _, arg := range args[1:] {
					s.argument(arg, dot, fn, false, false)
				}
				return
			}
		}
	}
	boolean := fn == "and" || fn == "or" || fn == "not"
	// A lone root that is piped on goes to the next function.
	passes := root || passesRoot[fn] || fn == "" && (next == "" || passesRoot[next])
	for i, arg := range args {
		// A context rebuilt with the same values reads none of them.
		if fn == "dict" && i > 0 {
			if name, ok := args[i-1].(*parse.StringNode); ok && name.Text == "Values" {
				if at := s.resolve(arg, dot); at.kind == dotValues && len(at.path) == 0 {
					continue
				}
			}
		}
		s.argument(arg, dot, fn, condition && (fn == "" || boolean), passes)
	}
}

// member records index, get and hasKey on a place under the values.
func (s *scanner) member(fn string, base []string, names []parse.Node, pos parse.Pos) {
	path := slices.Clone(base)
	kind := whole
	if fn == "hasKey" {
		kind = exact
	}
	for _, name := range names {
		if text, ok := name.(*parse.StringNode); ok {
			path = append(path, text.Text)
			if fn != "index" {
				break
			}
			continue
		}
		if _, ok := name.(*parse.NumberNode); !ok {
			kind = dynamic
		}
		break
	}
	s.add(path, kind, pos)
}

func (s *scanner) argument(node parse.Node, dot context, fn string, condition, passes bool) {
	switch n := node.(type) {
	case *parse.DotNode, *parse.FieldNode, *parse.VariableNode:
		switch at := s.resolve(n, dot); {
		case at.kind == dotValues:
			kind := whole
			if condition {
				kind = exact
			}
			s.add(at.path, kind, n.Position())
		case at.kind == dotRoot && !passes:
			s.add(nil, whole, n.Position())
		}
	case *parse.ChainNode:
		if at := slices.Index(n.Field, "Values"); at >= 0 {
			s.add(n.Field[at+1:], whole, n.Position())
		}
		s.argument(n.Node, dot, fn, false, false)
	case *parse.PipeNode:
		s.pipe(n, dot, condition, false)
	case *parse.StringNode:
		switch {
		case n.Text == "Values" && fn != "dict" && fn != "set" && fn != "merge":
			s.add(nil, whole, n.Position())
		case strings.Contains(n.Text, "{{"):
			if s.depth >= 3 || s.p.scan(s.file, n.Text, s.depth+1, s.out) != nil {
				s.p.badString = true
			}
		}
	}
}
