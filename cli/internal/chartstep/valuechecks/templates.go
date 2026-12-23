// SPDX-License-Identifier: AGPL-3.0-only

package valuechecks

import (
	"slices"
	"strings"
	"text/template/parse"
)

// The templates are parsed with the parser Helm's engine is built on and are
// never executed.

// Bounds of what is kept of a chart's reads. Over them the chart is not read in
// full, and a key that is not seen is not reported as dropped.
const (
	maxReads     = 50000
	maxSegments  = maxDepth + 2
	maxPathBytes = 4096
)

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

// keep adds a read within the bounds.
func (p *pkg) keep(out *refs, r ref) {
	size := 0
	for _, part := range r.path {
		size += len(part) + 1
	}
	if p.reads >= maxReads || len(r.path) > maxSegments || size > maxPathBytes {
		p.tooMany = true
		return
	}
	p.reads++
	r.path = slices.Clone(r.path)
	*out = append(*out, r)
}

// above is what reads an object itself, as opposed to something under it.
type above struct {
	whole   *ref
	dynamic bool
}

// index answers for a key without going through all reads.
type index struct {
	// below holds a read of each path that some read starts with.
	below map[string]*ref
	at    map[string]above
}

func joined(path []string) string { return strings.Join(path, "\x00") }

func newIndex(all refs) index {
	out := index{below: map[string]*ref{}, at: map[string]above{}}
	for i := range all {
		r := &all[i]
		full := joined(r.path)
		end := -1
		for _, part := range r.path {
			end += len(part) + 1
			if _, ok := out.below[full[:end]]; !ok {
				out.below[full[:end]] = r
			}
		}
		if r.kind == exact {
			continue
		}
		mark := out.at[full]
		switch {
		case r.kind == dynamic:
			mark.dynamic = true
		case mark.whole == nil:
			mark.whole = r
		}
		out.at[full] = mark
	}
	return out
}

type reading struct {
	// direct is a use that names the key or something under it.
	direct *ref
	// whole is a use of an object above the key, below the values root.
	whole   *ref
	root    bool
	dynamic bool
}

func (r reading) any() bool { return r.direct != nil || r.whole != nil || r.root || r.dynamic }

func (x index) read(key []string) reading {
	out := reading{direct: x.below[joined(key)]}
	for n := range key {
		mark := x.at[joined(key[:n])]
		out.dynamic = out.dynamic || mark.dynamic
		switch {
		case mark.whole == nil:
		case n == 0:
			out.root = true
		case out.whole == nil:
			out.whole = mark.whole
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
	// dotItem is an element of something under the values.
	dotItem
)

type context struct {
	kind dotKind
	path []string
}

type variable struct {
	at context
	// built marks text that may have been put together at run time.
	built bool
}

type previous struct {
	name    string
	value   variable
	existed bool
}

// text is a string that is a template if the chart evaluates it.
type text struct {
	body string
	file string
	// line is where the string stands in file.
	line  int
	depth int
	// Which reads it belongs to.
	top, all, notes bool
}

type scanner struct {
	p    *pkg
	file string
	// line, when set, is the place of every read: the text is a string
	// inside the file.
	line     int
	depth    int
	newlines []int
	dollar   context
	vars     map[string]variable
	journal  []previous
	out      *refs
	strings  []text
}

// scan returns what one template text reads and the strings in it that hold
// template syntax.
func (p *pkg) scan(file, body string, line, depth int, out *refs) ([]text, error) {
	tree := parse.New(file)
	tree.Mode = parse.SkipFuncCheck
	trees := map[string]*parse.Tree{}
	if _, err := tree.Parse(body, "{{", "}}", trees); err != nil {
		return nil, err
	}
	var newlines []int
	for i := 0; i < len(body); i++ {
		if body[i] == '\n' {
			newlines = append(newlines, i)
		}
	}
	names := make([]string, 0, len(trees))
	for name := range trees {
		names = append(names, name)
	}
	slices.Sort(names)
	var found []text
	for _, name := range names {
		// The data of a named template is whatever its caller passes.
		dot := context{kind: dotOther}
		if name == file {
			dot = context{kind: dotRoot}
		}
		s := &scanner{p: p, file: file, line: line, depth: depth, newlines: newlines,
			dollar: dot, vars: map[string]variable{}, out: out}
		s.list(trees[name].Root, dot)
		found = append(found, s.strings...)
	}
	return found, nil
}

func (s *scanner) lineAt(pos parse.Pos) int {
	if s.line > 0 {
		return s.line
	}
	before, _ := slices.BinarySearch(s.newlines, int(pos))
	return before + 1
}

func (s *scanner) add(path []string, kind refKind, pos parse.Pos) {
	s.p.keep(s.out, ref{path: path, kind: kind, file: s.file, line: s.lineAt(pos)})
}

func (s *scanner) set(name string, value variable) {
	old, existed := s.vars[name]
	s.journal = append(s.journal, previous{name: name, value: old, existed: existed})
	s.vars[name] = value
}

// leave ends a block opened when the journal had mark entries. A name from
// outside keeps its place, and stays built if the block may have changed it.
func (s *scanner) leave(mark int) {
	for i := len(s.journal) - 1; i >= mark; i-- {
		was := s.journal[i]
		if !was.existed {
			delete(s.vars, was.name)
			continue
		}
		now := s.vars[was.name]
		was.value.built = was.value.built || now.built || now.at.kind != was.value.at.kind ||
			!slices.Equal(now.at.path, was.value.at.path)
		s.vars[was.name] = was.value
	}
	s.journal = s.journal[:mark]
}

func (s *scanner) list(list *parse.ListNode, dot context) {
	if list == nil {
		return
	}
	for _, node := range list.Nodes {
		switch n := node.(type) {
		case *parse.ActionNode:
			s.pipe(n.Pipe, dot, use{})
		case *parse.TemplateNode:
			s.pipe(n.Pipe, dot, use{root: true})
		case *parse.IfNode:
			mark := len(s.journal)
			s.pipe(n.Pipe, dot, use{condition: true})
			s.list(n.List, dot)
			s.list(n.ElseList, dot)
			s.leave(mark)
		case *parse.RangeNode:
			mark := len(s.journal)
			inner := context{kind: dotOther}
			if at, ok := s.single(n.Pipe, dot); ok && (at.kind == dotValues || at.kind == dotItem) {
				inner = context{kind: dotItem}
			}
			s.pipe(n.Pipe, dot, use{element: true})
			if inner.kind == dotItem {
				for _, v := range n.Pipe.Decl {
					s.set(v.Ident[0], variable{at: inner})
				}
			}
			s.list(n.List, inner)
			s.list(n.ElseList, dot)
			s.leave(mark)
		case *parse.WithNode:
			mark := len(s.journal)
			inner := context{kind: dotOther}
			switch at, ok := s.single(n.Pipe, dot); {
			case !ok:
				s.pipe(n.Pipe, dot, use{})
			case len(n.Pipe.Decl) > 0:
				s.pipe(n.Pipe, dot, use{})
				inner = at
			default:
				if at.kind == dotValues {
					s.add(at.path, exact, n.Pipe.Position())
				}
				inner = at
			}
			s.list(n.List, inner)
			s.list(n.ElseList, dot)
			s.leave(mark)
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

// under is a place under the values, cut to the bound.
func (s *scanner) under(path []string) context {
	if len(path) > maxSegments {
		s.p.tooMany = true
		path = path[:maxSegments]
	}
	return context{kind: dotValues, path: path}
}

// resolve says what a field, variable or dot stands for.
func (s *scanner) resolve(node parse.Node, dot context) context {
	below := func(base context, idents []string) context {
		if at := slices.Index(idents, "Values"); at >= 0 {
			return s.under(idents[at+1:])
		}
		switch {
		case len(idents) == 0:
			return base
		case base.kind == dotValues:
			return s.under(append(slices.Clone(base.path), idents[:min(len(idents), maxSegments)]...))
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

// Functions that write a value out without putting new words into it.
var keepsText = map[string]bool{
	"toYaml": true, "toJson": true, "toPrettyJson": true, "toString": true, "default": true,
	"quote": true, "trim": true,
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

// written reports whether what "tpl" is given is a literal or comes from the
// values, so that every string it can evaluate is one that is read here.
func (s *scanner) written(node parse.Node, dot context) bool {
	switch n := node.(type) {
	case *parse.StringNode:
		return true
	case *parse.IdentifierNode:
		return keepsText[n.Ident]
	case *parse.VariableNode:
		if n.Ident[0] != "$" && s.vars[n.Ident[0]].built {
			return false
		}
	case *parse.PipeNode:
		for _, cmd := range n.Cmds {
			for _, arg := range cmd.Args {
				if !s.written(arg, dot) {
					return false
				}
			}
		}
		return true
	}
	at := s.resolve(node, dot)
	return at.kind == dotValues || at.kind == dotItem
}

func function(cmd *parse.CommandNode) string {
	if len(cmd.Args) > 0 {
		if ident, ok := cmd.Args[0].(*parse.IdentifierNode); ok {
			return ident.Ident
		}
	}
	return ""
}

// use says how the value of a pipeline is used.
type use struct {
	// condition: it is the test of an "if".
	condition bool
	// root: it may be the root context without that reading the values.
	root bool
	// element: it is ranged over, so a variable stands for an element of it.
	element bool
}

// pipe records what a pipeline reads.
func (s *scanner) pipe(pipe *parse.PipeNode, dot context, as use) {
	if pipe == nil {
		return
	}
	declares := len(pipe.Decl) > 0
	if at, ok := s.single(pipe, dot); ok && declares && !as.element && !pipe.IsAssign && len(pipe.Decl) == 1 {
		// Another name for the root or for a place under the values.
		if at.kind == dotValues && len(at.path) > 0 {
			s.add(at.path, exact, pipe.Position())
		}
		s.set(pipe.Decl[0].Ident[0], variable{at: at})
		return
	}
	for i, cmd := range pipe.Cmds {
		next := ""
		if i+1 < len(pipe.Cmds) {
			next = function(pipe.Cmds[i+1])
		}
		s.command(cmd, dot, use{condition: as.condition && len(pipe.Cmds) == 1, root: as.root}, i, next)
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
		s.set(name, variable{built: built})
	}
}

func (s *scanner) command(cmd *parse.CommandNode, dot context, as use, position int, next string) {
	fn := function(cmd)
	args := cmd.Args
	if fn != "" {
		args = args[1:]
	}
	switch fn {
	case "tpl":
		s.p.usesTpl = true
		if len(args) != 2 || position > 0 || !s.written(args[0], dot) {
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
	passes := as.root || passesRoot[fn] || fn == "" && (next == "" || passesRoot[next])
	for i, arg := range args {
		// A context rebuilt with the same values reads none of them.
		if fn == "dict" && i > 0 {
			if name, ok := args[i-1].(*parse.StringNode); ok && name.Text == "Values" {
				if at := s.resolve(arg, dot); at.kind == dotValues && len(at.path) == 0 {
					continue
				}
			}
		}
		s.argument(arg, dot, fn, as.condition && (fn == "" || boolean), passes)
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
		s.pipe(n, dot, use{condition: condition})
	case *parse.StringNode:
		switch {
		case n.Text == "Values" && fn != "dict" && fn != "set" && fn != "merge":
			s.add(nil, whole, n.Position())
		case strings.Contains(n.Text, "{{"):
			s.strings = append(s.strings, text{body: n.Text, file: s.file, line: s.lineAt(n.Position()), depth: s.depth + 1})
		}
	}
}
