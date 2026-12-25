// SPDX-License-Identifier: AGPL-3.0-only

// Package updaterender names the one chart or image step of a change of a
// repository and writes the arguments with which the caller's helm renders its
// two sides, or, for a manifest no tool renders, the two sides themselves. It
// renders nothing, runs no program and uses no network.
//
// The diff is untrusted and only says which line moved to which version. Every
// other word of a plan (chart, repository address, release, namespace, values,
// templates, manifest) is read from the base tree. Whatever cannot be read
// exactly gives no plan.
package updaterender

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/prufyx/prufyx/cli/internal/chartidentity"
	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanconfig"
	"github.com/prufyx/prufyx/cli/internal/updatepr"
)

const (
	maxFileBytes = 1 << 20
	maxTreeFiles = 5000
	maxTreeBytes = 64 << 20
)

// Options say what a plan is made from.
type Options struct {
	// Root holds the base revision's files and Out receives the values files.
	Root, Out string
	// Config is a prufyx.yaml relative to Root; To, From and Distribution are
	// the caller's values of those names, which win over the file.
	Config, To, From, Distribution string
	// BaseBranch is the branch the change targets and RepositoryURL the web
	// address of this repository; they say which Argo CD source is this tree.
	BaseBranch        string
	RepositoryURL     string
	ClusterMatchesOld bool
	Redact            bool
	// Kustomize says that the caller can build a kustomization folder.
	Kustomize bool
	// TargetOptional makes a plan also when no target Kubernetes version is
	// stated at all. One that is stated and not readable is still refused.
	TargetOptional bool
}

// Plan is the two helm argument lists (without the program), the declarations
// for compare (without the file names), the lines that say what was used, and
// the text the new side must hold. A raw manifest has no helm arguments: its
// two sides are PlainOld and PlainNew. A kustomize step has no helm arguments
// either: Build holds the folder to build for the old and for the new side.
type Plan struct {
	Old, New, Compare, Note []string
	Expect                  string
	PlainOld, PlainNew      []byte
	Build                   [2]string
	// Post is applied by the caller to each render, in order, with kustomize.
	Post PostRender
	// Skipped is the line of Note about files that could not be read.
	Skipped string
	// File holds the one changed line, from Was to Now; the step speaks for no
	// other changed file. Dependency is set when the line is that of a chart
	// dependency.
	File, Was, Now, Dependency string
	// Unread are the other sources of an application, each with its file and
	// place. The plan renders none of them.
	Unread []string
	// UnreadReach is what those sources can read of the repository.
	UnreadReach Reach
}

// Unknown is a pull request that gets no plan. Reason is one line of fixed text.
// Skipped, when set, says which files were left out before the plan failed;
// Detail names what of the repository stopped it.
type Unknown struct{ Reason, Skipped, Detail string }

func (u *Unknown) Error() string { return u.Reason }

func unknown(reason string) error { return &Unknown{Reason: reason} }

// configMapReason says which ConfigMap the values come from and where it was
// looked for. Both come from files of the pull request and go into a log, so
// they are named only when they are a plain object name and a plain folder;
// anything else keeps the old words.
func configMapReason(name, dir string) string {
	if len(name) > 253 || !configMapNameRE.MatchString(name) {
		return reasonCluster
	}
	place := "the folder " + dir
	if dir == "" || dir == "." {
		place = "the top folder"
	} else if !pathRE.MatchString(dir) || !filepath.IsLocal(dir) {
		return reasonCluster
	}
	return reasonConfigMap + name + "; no manifest of it that prufyx can read is in " + place + " of the release (other folders and the cluster are not read)"
}

const (
	ReasonNoVersion  = "no version update the renderer knows is in the diff"
	reasonSteps      = "the pull request updates more than one component or step"
	reasonMore       = "the pull request changes more than the version in files the render reads"
	reasonNotAStep   = "the changed version is not a chart or image step the renderer knows"
	reasonBase       = "a changed file of the diff cannot be read at the base commit"
	reasonYAML       = "a file the step needs is not plain YAML the renderer accepts"
	reasonVersion    = "a changed version is not a plain version"
	reasonChartName  = "the chart name is not one the renderer accepts"
	reasonRelease    = "the release name is not one the renderer accepts"
	reasonNamespace  = "the namespace is not one the renderer accepts"
	reasonHTTPS      = "the chart repository address is not a plain https address"
	reasonPrivate    = "the chart repository is private"
	reasonRepository = "the chart repository is not named exactly once in the base commit"
	reasonCluster    = "values come from a cluster object"
	// reasonConfigMap starts a reason that names the ConfigMap; the caller adds
	// its name and the place it was expected.
	reasonConfigMap = "values come from the ConfigMap "

	reasonSubstitute = "values or names use substitution"
	reasonPost       = "the release changes the objects after rendering (postRenderers, not applied here)"
	reasonChartFiles = "the release takes values files from inside the chart"
	reasonValuesFile = "a values file is not a file of this repository at the base commit"
	reasonParameters = "the application sets chart parameters, which the renderer does not pass on"
	reasonSourceKind = "the application source is not a plain chart source"
	reasonOff        = "the dependency is switched off or chosen by a condition or tag the renderer cannot read"
	reasonImport     = "the dependency uses import-values"
	reasonGlobal     = "global values are set twice for the dependency"
	reasonDigest     = "a digest pins the image"
	reasonList       = "the image tag sits in a list, which a values override cannot change alone"
	reasonTag        = "the new image tag is not one the renderer accepts"
	reasonImage      = "the image reference is not one the renderer accepts"
	reasonTarget     = "no target Kubernetes version X.Y.Z is declared (input to, or target in the configuration file)"
	reasonCurrent    = "the declared current Kubernetes version is not one before the target"
	reasonDistro     = "the declared distribution is not one the renderer accepts"
	reasonConfig     = "the configuration file cannot be read from the base commit"
	reasonBuilt      = "the manifest sits in a chart or a kustomization, so the file alone is not what is applied"
)

var (
	versionRE = regexp.MustCompile(`^v?(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(-[0-9A-Za-z][0-9A-Za-z.-]{0,63})?(\+[0-9A-Za-z][0-9A-Za-z.-]{0,63})?$`)
	chartRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)

	// configMapNameRE is a plain object name: lower-case letters, digits, '-'
	// and '.'; the length of at most 253 is held apart.
	configMapNameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)

	releaseRE   = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,51}[a-z0-9])?$`)
	namespaceRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	tagRE       = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}(@sha256:[0-9a-f]{64})?$`)
	imageRE     = regexp.MustCompile(`^[a-z0-9][A-Za-z0-9._-]*(:[0-9]{1,5})?(/[a-z0-9._-]+)*$`)
	pathRE      = regexp.MustCompile(`^[A-Za-z0-9._@+-]+(/[A-Za-z0-9._@+-]+)*$`)
	kubeRE      = regexp.MustCompile(`^(1\.(?:0|[1-9][0-9]?))\.(?:0|[1-9][0-9]{0,2})$`)
)

var versionKeys = []string{"version", "chartVersion", "targetRevision", "tag", "image"}

// bump is the one changed version line. flow is set when the line is a ref
// written inside braces; only the ref of an OCI source is read so.
type bump struct {
	file, key, old, new, oldText string
	line                         int
	flow                         bool
}

// flowTagRE is a mapping written inside braces whose one entry is a tag, plain
// or in matching quotes. Anything else inside braces is not read.
var flowTagRE = regexp.MustCompile(`^\{[ \t]*tag:[ \t]+(?:([0-9A-Za-z_.+-]+)|"([0-9A-Za-z_.+-]+)"|'([0-9A-Za-z_.+-]+)')[ \t]*\}$`)

// flowTag is the tag of such a mapping, or "".
func flowTag(value string) string {
	m := flowTagRE.FindStringSubmatch(value)
	if m == nil {
		return ""
	}
	return m[1] + m[2] + m[3]
}

// changes splits the diff into the version lines and the files that change
// anything else.
func changes(diff []byte, kustomize bool) ([]bump, map[string]bool, error) {
	blocks, err := updatepr.Blocks(diff)
	if err != nil {
		return nil, nil, unknown(err.Error())
	}
	var bumps []bump
	other := map[string]bool{}
	for _, block := range blocks {
		file := block.NewPath
		if block.OldPath == "" || block.NewPath == "" {
			other[block.OldPath+block.NewPath] = true
			continue
		}
		base := path.Base(file)
		used := make([]bool, len(block.Added))
		for _, a := range block.Removed {
			paired := false
			for n, b := range block.Added {
				if used[n] || a.Key == "" || b.Key != a.Key || b.Indent != a.Indent || b.Item != a.Item {
					continue
				}
				used[n], paired = true, true
				switch {
				case a.Value == b.Value:
					other[file] = true
				// A chart's own version and its lock file are no step.
				case base == "Chart.lock" || base == "Chart.yaml" && a.Indent == 0 && !a.Item && (a.Key == "version" || a.Key == "appVersion"):
				case slices.Contains(versionKeys, a.Key) || kustomize && a.Key == "newTag" && slices.Contains(kustomizationNames, base):
					bumps = append(bumps, bump{file: file, key: a.Key, old: a.Value, new: b.Value, oldText: a.Text, line: a.Num})
				case a.Key == "ref" && flowTag(a.Value) != "" && flowTag(b.Value) != "" && flowTag(a.Value) != flowTag(b.Value):
					bumps = append(bumps, bump{file: file, key: "tag", old: flowTag(a.Value), new: flowTag(b.Value), oldText: a.Text, line: a.Num, flow: true})
				default:
					other[file] = true
				}
				break
			}
			if !paired && !a.Blank && base != "Chart.lock" {
				other[file] = true
			}
		}
		for n, b := range block.Added {
			if !used[n] && !b.Blank && base != "Chart.lock" {
				other[file] = true
			}
		}
	}
	return bumps, other, nil
}

// planner reads the base tree and remembers which of its files the render
// depends on.
type planner struct {
	o       Options
	reads   []string
	notes   []string
	skipped []string
	files   int
	// What is left of the bounds of written-out aliases.
	aliasNodes, aliasBytes int
	// variables is what the repository holds for Flux substitutions.
	variables *substitution
	// post are the post renderers of the release, when the caller applies them.
	post PostRender
	// step is the changed line; dependency the name of the chart dependency.
	step       bump
	dependency string
	// unread are the sources of an application that are not rendered.
	unread []string
	reach  Reach
	// What is used of the bounds of the plan, see budget.go.
	spent int
	over  bool
	until time.Time
	// covered are the Kustomizations of a file already asked about.
	covered map[string][]fluxFolder
}

// open returns the bytes of a regular file of the base tree. name is a slash
// path relative to the tree; nothing outside it and no link is followed.
func (p *planner) open(name string) ([]byte, error) {
	if !pathRE.MatchString(name) || !filepath.IsLocal(name) {
		return nil, unknown(reasonBase)
	}
	current := p.o.Root
	for _, part := range strings.Split(name, "/") {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return nil, unknown(reasonBase)
		}
	}
	file, err := os.Open(current)
	if err != nil {
		return nil, unknown(reasonBase)
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, unknown(reasonBase)
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxFileBytes+1))
	if err != nil || len(raw) > maxFileBytes {
		return nil, unknown(reasonBase)
	}
	if err := p.spend(len(raw)); err != nil {
		return nil, err
	}
	return raw, nil
}

// exists says that the base tree holds something at name. A link on the way
// counts, whatever it leads to: open then refuses it, so that a linked file is
// never taken for an absent one.
func (p *planner) exists(name string) bool {
	current := p.o.Root
	for _, part := range strings.Split(name, "/") {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return false
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return true
		}
	}
	return true
}

// document is one YAML document of a base file, checked by the strict decoder.
// node has every alias written out; written is the document as the file has it.
type document struct {
	node, written *yaml.Node
	value         map[string]any
}

// Bounds of the aliases one plan writes out, over all files it reads.
const (
	maxAliasNodes = 4 * intake.MaxNodes
	maxAliasBytes = 16 << 20
)

func (p *planner) documents(raw []byte) ([]document, error) {
	if err := p.spend(len(raw)); err != nil {
		return nil, err
	}
	decoded, err := intake.DecodeAliased(raw, &p.aliasNodes, &p.aliasBytes)
	if err != nil {
		return nil, unknown(reasonYAML)
	}
	var out []document
	for _, one := range decoded {
		if one.Root.Kind != yaml.MappingNode {
			continue
		}
		var value map[string]any
		if err := one.Root.Decode(&value); err != nil {
			return nil, unknown(reasonYAML)
		}
		out = append(out, document{one.Root, one.Written, value})
	}
	return out, nil
}

// bounded refuses a values file that helm reads as it is when its aliases
// expand past the bounds or reach themselves. What helm makes of a file that
// is no strict YAML otherwise is helm's.
func (p *planner) bounded(raw []byte) error {
	_, err := intake.DecodeAliased(raw, &p.aliasNodes, &p.aliasBytes)
	if refused := intake.RenderedRefusal(err); err != nil && (errors.Is(refused, intake.ErrAliasExpansion) || errors.Is(refused, intake.ErrRecursiveAlias)) {
		return unknown(reasonYAML)
	}
	return nil
}

// child is the value of key in a mapping node, or nil.
func child(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

func at(node *yaml.Node, keys ...string) *yaml.Node {
	for _, key := range keys {
		node = child(node, key)
	}
	return node
}

// text is the scalar at keys, or "".
func text(node *yaml.Node, keys ...string) string {
	found := at(node, keys...)
	if found == nil || found.Kind != yaml.ScalarNode || found.Tag == "!!null" {
		return ""
	}
	return found.Value
}

// hit is the mapping entry of the changed line: the path to it (list indices as
// "[n]") and the mapping that holds it. shared says that an alias uses the
// changed value, or something that holds it, a second time.
type hit struct {
	doc    *yaml.Node
	keys   []string
	holder *yaml.Node
	value  *yaml.Node
	shared bool
}

// aliased are the nodes some alias of the documents names.
func aliased(docs []document) map[*yaml.Node]bool {
	out := map[*yaml.Node]bool{}
	var walk func(node *yaml.Node)
	walk = func(node *yaml.Node) {
		if node.Kind == yaml.AliasNode {
			out[node.Alias] = true
		}
		for _, child := range node.Content {
			walk(child)
		}
	}
	for _, d := range docs {
		walk(d.written)
	}
	return out
}

// find looks for the line in the documents as they are written, where each line
// stands once, and returns the place with its aliases written out.
func find(docs []document, key string, line int) (hit, bool) {
	var found []hit
	named := aliased(docs)
	var walk func(doc, written, node *yaml.Node, keys []string, shared bool)
	walk = func(doc, written, node *yaml.Node, keys []string, shared bool) {
		shared = shared || named[written]
		switch written.Kind {
		case yaml.MappingNode:
			for i := 0; i+1 < len(written.Content); i += 2 {
				k, v := written.Content[i], written.Content[i+1]
				name, value := node.Content[i].Value, node.Content[i+1]
				next := append(slices.Clone(keys), name)
				if k.Line == line && v.Line == line && name == key && v.Kind == yaml.ScalarNode {
					found = append(found, hit{doc, next, node, value, shared || named[k] || named[v]})
				}
				walk(doc, v, value, next, shared)
			}
		case yaml.SequenceNode:
			for i, v := range written.Content {
				walk(doc, v, node.Content[i], append(slices.Clone(keys), "["+strconv.Itoa(i)+"]"), shared)
			}
		}
	}
	for _, d := range docs {
		walk(d.node, d.written, d.node, nil, false)
	}
	if len(found) != 1 {
		return hit{}, false
	}
	return found[0], true
}

func isIndex(key string) bool { return strings.HasPrefix(key, "[") }

// values writes one values file and returns the helm arguments that name it.
func (p *planner) values(raw []byte) ([]string, error) {
	if err := p.spend(len(raw)); err != nil {
		return nil, err
	}
	file, err := os.CreateTemp(p.o.Out, "values-*.yaml")
	if err != nil {
		return nil, err
	}
	_, err = file.Write(raw)
	if closed := file.Close(); err == nil {
		err = closed
	}
	return []string{"-f", file.Name()}, err
}

// node writes a subtree as it was written, so helm reads each scalar as the
// user's tool does.
func (p *planner) node(node *yaml.Node) ([]string, error) {
	raw, err := yaml.Marshal(node)
	if err != nil || len(raw) > 4*maxFileBytes {
		return nil, unknown(reasonYAML)
	}
	return p.values(raw)
}

func https(address string) (string, error) {
	normal, err := chartidentity.NormalizeRepoURL(address)
	if err != nil || !strings.HasPrefix(normal, "https://") {
		return "", unknown(reasonHTTPS)
	}
	// As for an OCI registry: a public host name, not this machine or a
	// network of its own.
	if host, _, _ := strings.Cut(strings.TrimPrefix(normal, "https://"), "/"); !publicHost(host) {
		return "", unknown(reasonHTTPS)
	}
	return normal, nil
}

// target is what the two renders share.
type target struct {
	release, chart, repo, namespace, kube string
	values                                []string
	crds                                  bool
	// oci says that chart is an oci:// address, which takes no --repo.
	oci bool
}

func (t target) args(chart, version string, extra []string) []string {
	args := []string{"template", t.release, chart}
	if t.repo != "" {
		args = append(args, "--repo", t.repo)
	}
	if t.repo != "" || t.oci {
		args = append(args, "--version", version)
	}
	args = append(args, "--namespace", t.namespace)
	args = append(append(args, t.values...), extra...)
	args = append(args, "--is-upgrade")
	if t.crds {
		args = append(args, "--include-crds")
	}
	if t.kube != "" {
		args = append(args, "--kube-version", t.kube)
	}
	return args
}

// versionArgs are what compare is told about the Kubernetes version. minor is ""
// for files no tool rendered.
func versionArgs(to, minor string) []string {
	if to == "" {
		return []string{"--kubernetes-not-stated"}
	}
	out := []string{"--to", "kubernetes=" + to}
	if minor != "" {
		out = append(out, "--rendered-for", minor)
	}
	return out
}

// targetNote opens a line of the report with the target, when one is stated.
func targetNote(to, rest string) string {
	if to == "" {
		return rest
	}
	return "target Kubernetes " + to + "; " + rest
}

func (p *planner) namespace(value string) (string, error) {
	if value == "" {
		p.notes = append(p.notes, "namespace not stated in the base commit: default is used on both sides")
		return "default", nil
	}
	if !namespaceRE.MatchString(value) {
		return "", unknown(reasonNamespace)
	}
	return value, nil
}

// names says that the bytes give name as the value of a name key, in block or
// flow style, quoted or not, or as the value of an anchor, which a name may
// repeat.
func names(raw []byte, name string) bool {
	return regexp.MustCompile(`(name["']?[ \t]*:[ \t\r\n]*([&!][^ \t\r\n]*[ \t\r\n]+)?|&[^ \t\r\n,\[\]{}]+[ \t]+)["']?` +
		regexp.QuoteMeta(name) + `["']?([ \t\r\n,}\]#]|$)`).Match(raw)
}

func (p *planner) skip(file string) {
	if !slices.Contains(p.skipped, file) {
		p.skipped = append(p.skipped, file)
	}
}

// skippedLine says which files the lookup of a chart source left out, or "".
func (p *planner) skippedLine() string {
	const what = "skipped while looking for the chart source, not readable as plain YAML: "
	const shown = 5
	n := len(p.skipped)
	switch {
	case n == 0:
		return ""
	case p.o.Redact:
		return what + strconv.Itoa(n) + " file(s)"
	case n > shown:
		return what + strings.Join(p.skipped[:shown], ", ") + " and " + strconv.Itoa(n-shown) + " more"
	}
	return what + strings.Join(p.skipped, ", ")
}

// declared hands every document of the base tree's YAML files that hold one of
// the kinds to visit, to find the object of that name.
func (p *planner) declared(kinds []string, name string, visit func(file string, n *yaml.Node) error) error {
	return p.yamlFiles(kinds, func(file string, raw []byte, docs []document, err error) error {
		if err != nil {
			// One that names the object may declare it: there is then no
			// answer. Any other unreadable file is left out and said.
			if names(raw, name) {
				return unknown(reasonRepository)
			}
			p.skip(file)
			return nil
		}
		for _, doc := range docs {
			if err := visit(file, doc.node); err != nil {
				return err
			}
		}
		return nil
	})
}

// yamlFiles hands each YAML file of the base tree that holds one of the words to
// visit, with its documents or with why they cannot be read.
func (p *planner) yamlFiles(words []string, visit func(file string, raw []byte, docs []document, err error) error) error {
	total := 0
	p.files = 0
	return filepath.WalkDir(p.o.Root, func(full string, d os.DirEntry, err error) error {
		if err != nil {
			return unknown(reasonBase)
		}
		lower := strings.ToLower(d.Name())
		if !d.Type().IsRegular() || !strings.HasSuffix(lower, ".yaml") && !strings.HasSuffix(lower, ".yml") {
			return nil
		}
		relative, err := filepath.Rel(p.o.Root, full)
		if err != nil {
			return unknown(reasonBase)
		}
		info, err := d.Info()
		if err != nil {
			return unknown(reasonBase)
		}
		if p.files++; p.files > maxTreeFiles {
			return unknown(reasonRepository)
		}
		if info.Size() > maxFileBytes {
			p.skip(filepath.ToSlash(relative))
			return nil
		}
		if total += int(info.Size()); total > maxTreeBytes {
			return unknown(reasonRepository)
		}
		raw, err := os.ReadFile(full)
		if err != nil {
			return unknown(reasonBase)
		}
		if err := p.spend(len(raw)); err != nil {
			return err
		}
		if !slices.ContainsFunc(words, func(word string) bool { return bytes.Contains(raw, []byte(word)) }) {
			return nil
		}
		docs, err := p.documents(raw)
		return visit(filepath.ToSlash(relative), raw, docs, err)
	})
}

// repositoryOf finds the one HelmRepository of that name in the base tree and
// returns its address, https or, for a public registry, oci.
func (p *planner) repositoryOf(name, namespace string) (string, error) {
	var urls []string
	var oci bool
	err := p.declared([]string{"HelmRepository"}, name, func(file string, n *yaml.Node) error {
		if text(n, "kind") != "HelmRepository" || !strings.HasPrefix(text(n, "apiVersion"), "source.toolkit.fluxcd.io/") || text(n, "metadata", "name") != name {
			return nil
		}
		if own := text(n, "metadata", "namespace"); own != "" && namespace != "" && own != namespace {
			return nil
		}
		spec := child(n, "spec")
		if child(spec, "secretRef") != nil || child(spec, "certSecretRef") != nil || child(spec, "provider") != nil && text(spec, "provider") != "generic" {
			return unknown(reasonPrivate)
		}
		switch text(spec, "type") {
		case "", "default":
		case "oci":
			if !anonymous(spec) || !strings.HasPrefix(text(spec, "url"), "oci://") {
				return unknown(reasonOCI)
			}
			oci = true
		default:
			return unknown(reasonHTTPS)
		}
		urls = append(urls, text(spec, "url"))
		p.reads = append(p.reads, file)
		return nil
	})
	if err != nil {
		return "", err
	}
	slices.Sort(urls)
	if urls = slices.Compact(urls); len(urls) != 1 {
		return "", unknown(reasonRepository)
	}
	if oci {
		// The chart's name is added by the caller, which checks the whole.
		return strings.TrimSuffix(urls[0], "/"), nil
	}
	return https(urls[0])
}

// fromConfigMap reads the values of the named ConfigMap: a values file that a
// kustomization beside the release turns into it, or else the one manifest of it
// in the release's folder. namespace is the one the release states.
func (p *planner) fromConfigMap(dir, namespace, name, key string) ([]byte, error) {
	for _, file := range []string{"kustomization.yaml", "kustomization.yml"} {
		source := path.Join(dir, file)
		if !p.exists(source) {
			continue
		}
		raw, err := p.open(source)
		if err != nil {
			return nil, err
		}
		docs, err := p.documents(raw)
		if err != nil || len(docs) != 1 {
			return nil, unknown(reasonCluster)
		}
		generators := child(docs[0].node, "configMapGenerator")
		if generators == nil {
			return p.fromManifest(dir, namespace, name, key, docs[0].node, source)
		}
		var found []string
		for _, generator := range generators.Content {
			if text(generator, "name") != name {
				continue
			}
			files := child(generator, "files")
			if files == nil {
				continue
			}
			for _, entry := range files.Content {
				as, from, renamed := strings.Cut(entry.Value, "=")
				if !renamed {
					as, from = path.Base(entry.Value), entry.Value
				}
				if as == key {
					found = append(found, from)
				}
			}
		}
		if len(found) != 1 || !filepath.IsLocal(found[0]) {
			break
		}
		values := path.Join(dir, found[0])
		out, err := p.open(values)
		if err != nil {
			return nil, unknown(reasonValuesFile)
		}
		if err := p.bounded(out); err != nil {
			return nil, err
		}
		p.reads = append(p.reads, source, values)
		return out, nil
	}
	if p.exists(path.Join(dir, "kustomization.yaml")) || p.exists(path.Join(dir, "kustomization.yml")) || p.exists(path.Join(dir, "Kustomization")) {
		return nil, unknown(reasonCluster)
	}
	return p.fromManifest(dir, namespace, name, key, nil, "")
}

// fromManifest reads one key of the one ConfigMap manifest of that name in the
// folder of the release. A kustomization of the folder may do nothing but list
// files and set a namespace, and it has to list the manifest: anything else of
// it could change what the cluster holds.
func (p *planner) fromManifest(dir, namespace, name, key string, kustomization *yaml.Node, source string) ([]byte, error) {
	refused := unknown(reasonCluster)
	if name == "" || kustomization != nil && !only(kustomization, "apiVersion", "kind", "resources", "namespace") {
		return nil, refused
	}
	entries, err := os.ReadDir(filepath.Join(p.o.Root, filepath.FromSlash(dir)))
	if err != nil {
		return nil, refused
	}
	var found []*yaml.Node
	var file string
	for _, entry := range entries {
		lower := strings.ToLower(entry.Name())
		if entry.IsDir() || !strings.HasSuffix(lower, ".yaml") && !strings.HasSuffix(lower, ".yml") {
			continue
		}
		relative := path.Join(dir, entry.Name())
		raw, err := p.open(relative)
		if err != nil {
			return nil, refused
		}
		if !bytes.Contains(raw, []byte("ConfigMap")) {
			continue
		}
		docs, err := p.documents(raw)
		if err != nil {
			// One that names the object may declare it.
			if names(raw, name) {
				return nil, refused
			}
			continue
		}
		for _, doc := range docs {
			n := doc.node
			own := text(n, "metadata", "namespace")
			if text(n, "kind") == "ConfigMap" && text(n, "apiVersion") == "v1" && text(n, "metadata", "name") == name &&
				(own == "" || namespace == "" || own == namespace) {
				found, file = append(found, n), relative
			}
		}
	}
	// The named reason holds a name and a folder of the repository, which
	// --redact withholds.
	if len(found) == 0 && name != "" && kustomization == nil && !p.o.Redact {
		return nil, unknown(configMapReason(name, dir))
	}
	if len(found) != 1 || child(at(found[0], "metadata", "annotations"), "kustomize.toolkit.fluxcd.io/substitute") != nil {
		return nil, refused
	}
	if kustomization != nil {
		list := child(kustomization, "resources")
		if list == nil || !slices.ContainsFunc(list.Content, func(n *yaml.Node) bool { return path.Join(dir, n.Value) == file }) {
			return nil, refused
		}
		p.reads = append(p.reads, source)
	}
	value := at(found[0], "data", key)
	if value == nil || value.Kind != yaml.ScalarNode || value.Tag != "!!str" {
		return nil, refused
	}
	out := []byte(value.Value)
	if err := p.bounded(out); err != nil {
		return nil, err
	}
	p.reads = append(p.reads, file)
	return out, nil
}

// flux reads a HelmRelease whose chart comes from a HelmRepository.
func (p *planner) flux(h hit, file string) (target, error) {
	var t target
	var err error
	spec := child(h.doc, "spec")
	chart := at(spec, "chart", "spec")
	if child(chart, "valuesFiles") != nil || child(chart, "valuesFile") != nil {
		return t, unknown(reasonChartFiles)
	}
	t.chart, t.crds = text(chart, "chart"), true
	if !chartRE.MatchString(t.chart) {
		return t, unknown(reasonChartName)
	}
	if text(chart, "sourceRef", "kind") != "HelmRepository" {
		return t, unknown(reasonRepository)
	}
	own := text(h.doc, "metadata", "namespace")
	sourceNamespace := text(chart, "sourceRef", "namespace")
	if sourceNamespace == "" {
		sourceNamespace = own
	}
	if t.repo, err = p.repositoryOf(text(chart, "sourceRef", "name"), sourceNamespace); err != nil {
		return t, err
	}
	if strings.HasPrefix(t.repo, "oci://") {
		if t.chart, err = ociChart(t.repo + "/" + t.chart); err != nil {
			return t, err
		}
		t.repo, t.oci = "", true
	}
	return t, p.release(&t, h.doc, file)
}

// release reads what a HelmRelease in file says about its render, wherever its
// chart comes from: the release name, the namespace and the values.
func (p *planner) release(t *target, doc *yaml.Node, file string) error {
	doc, err := p.substituteDocument(doc, file)
	if err != nil {
		return err
	}
	spec := child(doc, "spec")
	if renderers := child(spec, "postRenderers"); renderers != nil {
		if err := p.postRendered(renderers); err != nil {
			return err
		}
	}
	own := text(doc, "metadata", "namespace")
	onto := text(spec, "targetNamespace")
	t.release = text(spec, "releaseName")
	if t.release == "" {
		t.release = text(doc, "metadata", "name")
		if onto != "" {
			t.release = onto + "-" + t.release
		}
	}
	if onto == "" {
		onto = own
	}
	if t.namespace, err = p.namespace(onto); err != nil {
		return err
	}
	if refs := child(spec, "valuesFrom"); refs != nil {
		if refs.Kind != yaml.SequenceNode {
			return unknown(reasonYAML)
		}
		var wanted [][2]string
		last := map[[2]string]int{}
		for _, ref := range refs.Content {
			if text(ref, "kind") != "ConfigMap" || child(ref, "targetPath") != nil || child(ref, "optional") != nil {
				return unknown(reasonCluster)
			}
			key := text(ref, "valuesKey")
			if key == "" {
				key = "values.yaml"
			}
			one := [2]string{text(ref, "name"), key}
			last[one] = len(wanted)
			wanted = append(wanted, one)
		}
		for i, one := range wanted {
			// Named again later, the same values win there.
			if last[one] != i {
				continue
			}
			values, err := p.fromConfigMap(path.Dir(file), own, one[0], one[1])
			if err != nil {
				return err
			}
			if values, err = p.substituteText(values, file); err != nil {
				return err
			}
			args, err := p.values(values)
			if err != nil {
				return err
			}
			t.values = append(t.values, args...)
		}
	}
	if inline := child(spec, "values"); inline != nil {
		args, err := p.node(inline)
		if err != nil {
			return err
		}
		t.values = append(t.values, args...)
	}
	return nil
}

// thisRepository says that an Argo CD source is the tree that was checked out.
func (p *planner) thisRepository(source *yaml.Node) bool {
	address := strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(text(source, "repoURL"), "/"), ".git"))
	revision := text(source, "targetRevision")
	return slices.Contains(p.addresses(), address) && (revision == "" || revision == "HEAD" || revision == p.o.BaseBranch)
}

// addresses are the forms, in lower case, in which a source names this
// repository.
func (p *planner) addresses() []string {
	var out []string
	if web, ok := ParseRepositoryURL(p.o.RepositoryURL); ok {
		host, name := strings.ToLower(web.Host), strings.ToLower(web.Path)
		out = append(out, web.Scheme+"://"+host+"/"+name)
		// A web port says nothing about the port of git over ssh.
		if web.Port() == "" {
			out = append(out, "git@"+host+":"+name, "ssh://git@"+host+"/"+name)
		}
	}
	return out
}

// ParseRepositoryURL reads the web address of a repository: http or https, a
// host and a path, and nothing else. Path is returned without slashes around it
// and without ".git".
func ParseRepositoryURL(address string) (*url.URL, bool) {
	web, err := url.Parse(address)
	if err != nil || web.Scheme != "https" && web.Scheme != "http" || web.Host == "" || web.User != nil ||
		web.RawQuery != "" || web.Fragment != "" || web.Opaque != "" {
		return nil, false
	}
	web.Path = strings.TrimSuffix(strings.Trim(web.Path, "/"), ".git")
	return web, web.Path != ""
}

// others names every source but chosen that deploys something, as "FILE
// PREFIX.sources[n] (what)". A source that only lends its files to valueFiles
// deploys nothing. The text of a source is repeated only when it is a plain path
// or chart name.
func (p *planner) others(sources, chosen *yaml.Node, file, prefix string) {
	if sources == nil {
		return
	}
	for i, source := range sources.Content {
		has := func(key string) bool { return child(source, key) != nil }
		if source == chosen || text(source, "ref") != "" && !has("path") && !has("chart") && !has("plugin") && !has("kustomize") && !has("directory") {
			continue
		}
		what := "not a plain chart source"
		switch {
		case has("path"):
			what = "path not shown"
			if value := text(source, "path"); pathRE.MatchString(value) {
				what = "path " + value
			}
		case has("chart"):
			what = "chart not shown"
			if value := text(source, "chart"); chartRE.MatchString(value) {
				what = "chart " + value
			}
		}
		p.unread = append(p.unread, file+" "+prefix+".sources["+strconv.Itoa(i)+"] ("+what+")")
		p.reach.add(source)
	}
}

// argo reads the changed chart source of an Application, which file holds under
// prefix.
func (p *planner) argo(h hit, file, prefix string) (target, error) {
	var t target
	source := h.holder
	spec := child(h.doc, "spec")
	// With sources set, Argo CD does not read source.
	if child(spec, "source") != nil && child(spec, "sources") != nil {
		return t, unknown(reasonSourceKind)
	}
	for _, other := range []string{"path", "plugin", "kustomize", "directory"} {
		if child(source, other) != nil {
			return t, unknown(reasonSourceKind)
		}
	}
	helm := child(source, "helm")
	for _, key := range []string{"parameters", "fileParameters"} {
		if list := child(helm, key); list != nil && len(list.Content) > 0 {
			return t, unknown(reasonParameters)
		}
	}
	p.others(child(spec, "sources"), source, file, prefix)
	var err error
	t.chart, t.crds = text(source, "chart"), text(helm, "skipCrds") != "true"
	if !chartRE.MatchString(t.chart) {
		return t, unknown(reasonChartName)
	}
	// Argo CD names an OCI registry by an address without a scheme.
	if address := text(source, "repoURL"); strings.HasPrefix(address, "oci://") || !strings.Contains(address, "://") {
		if t.chart, err = ociChart(strings.TrimSuffix(address, "/") + "/" + t.chart); err != nil {
			return t, err
		}
		t.oci = true
	} else if t.repo, err = https(address); err != nil {
		return t, err
	}
	if t.release = text(helm, "releaseName"); t.release == "" {
		t.release = text(h.doc, "metadata", "name")
	}
	namespace := text(helm, "namespace")
	if namespace == "" {
		namespace = text(spec, "destination", "namespace")
	}
	if t.namespace, err = p.namespace(namespace); err != nil {
		return t, err
	}
	if files := child(helm, "valueFiles"); files != nil {
		for _, entry := range files.Content {
			ref, rest, _ := strings.Cut(entry.Value, "/")
			var named []*yaml.Node
			if sources := child(spec, "sources"); sources != nil && strings.HasPrefix(ref, "$") {
				for _, s := range sources.Content {
					if text(s, "ref") == ref[1:] {
						named = append(named, s)
					}
				}
			}
			if len(named) != 1 || !p.thisRepository(named[0]) || !filepath.IsLocal(rest) {
				return t, unknown(reasonValuesFile)
			}
			if !p.exists(rest) && text(helm, "ignoreMissingValueFiles") == "true" {
				p.reads = append(p.reads, rest)
				continue
			}
			raw, err := p.open(rest)
			if err != nil {
				return t, unknown(reasonValuesFile)
			}
			if err := p.bounded(raw); err != nil {
				return t, err
			}
			p.reads = append(p.reads, rest)
			args, err := p.values(raw)
			if err != nil {
				return t, err
			}
			t.values = append(t.values, args...)
		}
	}
	// valuesObject wins over values.
	var inline []string
	if object := child(helm, "valuesObject"); object != nil {
		inline, err = p.node(object)
	} else if written := text(helm, "values"); written != "" {
		if err := p.bounded([]byte(written)); err != nil {
			return t, err
		}
		inline, err = p.values([]byte(written))
	}
	t.values = append(t.values, inline...)
	return t, err
}

// switchedOn reads a dependency's condition in the parent's values.
func switchedOn(values *yaml.Node, condition string) bool {
	for _, path := range strings.Split(condition, ",") {
		found := at(values, strings.Split(strings.TrimSpace(path), ".")...)
		if found != nil {
			return found.Kind == yaml.ScalarNode && found.Value == "true"
		}
	}
	// No path found: helm renders the dependency.
	return true
}

// umbrella reads a dependency of a chart of the repository's own.
func (p *planner) umbrella(h hit, file string) (target, error) {
	var t target
	dependency := h.holder
	if child(dependency, "tags") != nil {
		return t, unknown(reasonOff)
	}
	if child(dependency, "import-values") != nil {
		return t, unknown(reasonImport)
	}
	var err error
	t.chart, t.crds = text(dependency, "name"), true
	if !chartRE.MatchString(t.chart) {
		return t, unknown(reasonChartName)
	}
	// An OCI registry is asked as for any other chart: a public one, with no
	// credential.
	if address := text(dependency, "repository"); strings.HasPrefix(address, "oci://") {
		if t.chart, err = ociChart(strings.TrimSuffix(address, "/") + "/" + t.chart); err != nil {
			return t, err
		}
		t.oci = true
	} else if t.repo, err = https(address); err != nil {
		return t, err
	}
	t.release = text(h.doc, "name")
	if t.namespace, err = p.namespace(""); err != nil {
		return t, err
	}
	p.notes = append(p.notes, "release name: the parent chart's; only the chart's values.yaml is read")
	beside := path.Join(path.Dir(file), "values.yaml")
	p.reads = append(p.reads, beside)
	var parent *yaml.Node
	if p.exists(beside) {
		raw, err := p.open(beside)
		if err != nil {
			return t, err
		}
		docs, err := p.documents(raw)
		if err != nil || len(docs) > 1 {
			return t, unknown(reasonYAML)
		}
		if len(docs) == 1 {
			parent = docs[0].node
		}
	}
	if condition := text(dependency, "condition"); condition != "" && !switchedOn(parent, condition) {
		return t, unknown(reasonOff)
	}
	name := text(dependency, "alias")
	if name == "" {
		name = text(dependency, "name")
	}
	section := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	if own := child(parent, name); own != nil {
		if own.Kind != yaml.MappingNode {
			return t, unknown(reasonYAML)
		}
		section.Content = slices.Clone(own.Content)
	}
	if global := child(parent, "global"); global != nil {
		if child(section, "global") != nil {
			return t, unknown(reasonGlobal)
		}
		section.Content = append(section.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "global"}, global)
	}
	if len(section.Content) > 0 {
		t.values, err = p.node(section)
	}
	return t, err
}

// splitImage is the repository and the tag (with a digest, when one pins it) of
// a reference, or two empty strings when it names no tag.
func splitImage(ref string) (string, string) {
	name, digest, pinned := strings.Cut(ref, "@")
	colon := strings.LastIndexByte(name, ':')
	if colon < 0 || colon < strings.LastIndexByte(name, '/') {
		return "", ""
	}
	tag := name[colon+1:]
	if pinned {
		tag += "@" + digest
	}
	return name[:colon], tag
}

// containerImage says that keys lead to the image of a container of a pod
// template.
func containerImage(keys []string) bool {
	return len(keys) == 6 && keys[0] == "spec" && keys[1] == "template" && keys[2] == "spec" &&
		(keys[3] == "containers" || keys[3] == "initContainers") && isIndex(keys[4]) && keys[5] == "image"
}

// built says that a chart or a kustomization at or above dir reads the manifests
// of dir, in the base commit or after the pull request.
func (p *planner) built(dir string, other map[string]bool) bool {
	for {
		for _, name := range []string{"kustomization.yaml", "kustomization.yml", "Kustomization", "Chart.yaml"} {
			if file := path.Join(dir, name); p.exists(file) || other[file] {
				return true
			}
		}
		if dir == "." {
			return false
		}
		dir = path.Dir(dir)
	}
}

func manifestName(file string) bool {
	switch strings.ToLower(path.Ext(file)) {
	case ".yaml", ".yml", ".json":
		return true
	}
	return false
}

// raw plans the image step of a manifest no tool renders: the old side is the
// base file, the new side the same bytes with only the new tag.
func (p *planner) raw(b bump, raw []byte, other map[string]bool) (Plan, error) {
	dir := path.Dir(b.file)
	if p.built(dir, other) {
		return Plan{}, unknown(reasonBuilt)
	}
	if bytes.Contains(raw, []byte("${")) {
		return Plan{}, unknown(reasonSubstitute)
	}
	// The new side holds one change. A pull request that changes this file or
	// another manifest beside it says more than that.
	for file := range other {
		if file == b.file || path.Dir(file) == dir && manifestName(file) {
			return Plan{}, unknown(reasonMore)
		}
	}
	if strings.Contains(b.old, "@") || strings.Contains(b.new, "@") {
		return Plan{}, unknown(reasonDigest)
	}
	oldRepo, oldTag := splitImage(b.old)
	newRepo, newTag := splitImage(b.new)
	if oldRepo != newRepo || !imageRE.MatchString(newRepo) || !tagRE.MatchString(oldTag) || !tagRE.MatchString(newTag) || oldTag == newTag {
		return Plan{}, unknown(reasonImage)
	}
	lines := strings.Split(string(raw), "\n")
	if strings.Count(lines[b.line-1], b.old) != 1 {
		return Plan{}, unknown(reasonBase)
	}
	lines[b.line-1] = strings.Replace(lines[b.line-1], b.old, newRepo+":"+newTag, 1)
	changed := []byte(strings.Join(lines, "\n"))
	docs, err := p.documents(changed)
	if err != nil {
		return Plan{}, err
	}
	if h, ok := find(docs, b.key, b.line); !ok || h.value.Value != b.new {
		return Plan{}, unknown(reasonBase)
	}
	to, _, declared, err := p.declarations()
	if err != nil {
		return Plan{}, err
	}
	compare := append(append(versionArgs(to, ""), "--plain-files"), declared...)
	name := " in " + b.file + ", " + b.old + " -> " + b.new
	if p.o.Redact {
		name = ""
	}
	note := []string{
		"step: image of a raw manifest" + name,
		targetNote(to, "no tool rendered these files: the base file and the same bytes with only the new tag, so there is no second render"),
		"only this file is compared; other manifests of the repository are not read",
	}
	return p.finish(Plan{PlainOld: raw, PlainNew: changed, Expect: ":" + newTag, Compare: compare}, note), nil
}

// finish adds what every plan declares and says.
func (p *planner) finish(plan Plan, note []string) Plan {
	if p.o.ClusterMatchesOld {
		plan.Compare = append(plan.Compare, "--cluster-matches-old")
	}
	if p.o.Redact {
		plan.Compare = append(plan.Compare, "--redact")
	}
	if !p.o.Redact {
		note = append(note, p.notes...)
	}
	if !p.o.ClusterMatchesOld {
		note = append(note, "not declared that the cluster holds the old render: a changed fixed field is not BLOCKED")
	}
	if plan.Skipped = p.skippedLine(); plan.Skipped != "" {
		note = append(note, plan.Skipped)
	}
	plan.Note = note
	return plan
}

// image reads an image tag of the values of a chart of the repository's own and
// returns the override that changes that one value.
func (p *planner) image(h hit, b bump) (target, []string, string, error) {
	var t target
	dir := path.Dir(b.file)
	for _, key := range h.keys {
		if isIndex(key) {
			return t, nil, "", unknown(reasonList)
		}
	}
	raw, err := p.open(path.Join(dir, "Chart.yaml"))
	if err != nil {
		return t, nil, "", err
	}
	docs, err := p.documents(raw)
	if err != nil || len(docs) != 1 {
		return t, nil, "", unknown(reasonYAML)
	}
	t.release, t.crds = text(docs[0].node, "name"), true
	if t.namespace, err = p.namespace(""); err != nil {
		return t, nil, "", err
	}
	full := filepath.Join(p.o.Root, filepath.FromSlash(dir))
	t.chart, err = filepath.Abs(full)
	if err != nil {
		return t, nil, "", err
	}
	var expect string
	switch b.key {
	case "tag":
		if digest := child(h.holder, "digest"); digest != nil && text(h.holder, "digest") != "" {
			return t, nil, "", unknown(reasonDigest)
		}
		if !imageRE.MatchString(text(h.holder, "repository")) {
			return t, nil, "", unknown(reasonImage)
		}
		if !tagRE.MatchString(b.new) {
			return t, nil, "", unknown(reasonTag)
		}
		expect = ":" + b.new
	case "image":
		oldRepo, oldTag := splitImage(b.old)
		newRepo, newTag := splitImage(b.new)
		if oldRepo != newRepo || !imageRE.MatchString(newRepo) || !tagRE.MatchString(oldTag) || !tagRE.MatchString(newTag) {
			return t, nil, "", unknown(reasonImage)
		}
		expect = ":" + newTag
	default:
		return t, nil, "", unknown(reasonNotAStep)
	}
	var value any = b.new
	for i := len(h.keys) - 1; i >= 0; i-- {
		value = map[string]any{h.keys[i]: value}
	}
	override, err := json.Marshal(value)
	if err != nil {
		return t, nil, "", err
	}
	args, err := p.values(override)
	return t, args, expect, err
}

// declarations are the target Kubernetes, its minor release, and what compare
// is told about the cluster.
func (p *planner) declarations() (string, string, []string, error) {
	var config scanconfig.Config
	if p.o.Config != "" {
		raw, err := p.open(path.Clean(p.o.Config))
		if err != nil {
			return "", "", nil, unknown(reasonConfig)
		}
		if config, err = scanconfig.Parse(raw); err != nil {
			return "", "", nil, unknown(reasonConfig)
		}
	}
	pick := func(input, fromFile, reason string) (string, error) {
		var found []string
		for _, line := range strings.Split(input, "\n") {
			if value, ok := strings.CutPrefix(strings.TrimSpace(line), "kubernetes="); ok {
				found = append(found, value)
			}
		}
		switch {
		case len(found) > 1:
			return "", unknown(reason)
		case len(found) == 1:
			return found[0], nil
		}
		return fromFile, nil
	}
	to, err := pick(p.o.To, config.Target["kubernetes"], reasonTarget)
	if err != nil {
		return "", "", nil, err
	}
	// Not stated means that nothing is written; anything written has to read.
	_, inFile := config.Target["kubernetes"]
	absent := p.o.TargetOptional && !inFile && strings.TrimSpace(p.o.To) == ""
	step := kubeRE.FindStringSubmatch(to)
	if step == nil && !absent {
		return "", "", nil, unknown(reasonTarget)
	}
	current, err := pick(p.o.From, config.Current["kubernetes"], reasonCurrent)
	if err != nil {
		return "", "", nil, err
	}
	distribution := p.o.Distribution
	if declared := config.Declarations.Kubernetes; distribution == "" && declared != nil && declared.Distribution != nil {
		distribution = *declared.Distribution
	}
	var extra []string
	if current != "" {
		running := kubeRE.FindStringSubmatch(current)
		minor := func(v string) int { n, _ := strconv.Atoi(strings.TrimPrefix(v, "1.")); return n }
		if running == nil || !absent && minor(running[1]) > minor(step[1]) {
			return "", "", nil, unknown(reasonCurrent)
		}
		extra = append(extra, "--from", "kubernetes="+current)
	}
	if distribution != "" {
		if !scanconfig.ValidDistribution(distribution) {
			return "", "", nil, unknown(reasonDistro)
		}
		extra = append(extra, "--distribution", distribution)
	}
	if absent {
		if len(extra) > 0 {
			p.notes = append(p.notes, "the current version and the distribution are not used without a target version")
		}
		return "", "", nil, nil
	}
	return to, step[1], extra, nil
}

// Make makes the plan of one diff. A pull request it cannot plan is an
// *Unknown and the plan is then empty; other errors are failures to write Out.
func Make(diff []byte, o Options) (Plan, error) {
	p := &planner{o: o, aliasNodes: maxAliasNodes, aliasBytes: maxAliasBytes, until: time.Now().Add(planTime), covered: map[string][]fluxFolder{}}
	plan, err := p.plan(diff)
	// Whatever a reader past the bounds made of it, that is the reason.
	if p.over {
		err = unknown(reasonBudget)
	}
	if err != nil {
		var refused *Unknown
		if errors.As(err, &refused) {
			refused.Skipped = p.skippedLine()
		}
		return Plan{}, err
	}
	plan.File, plan.Was, plan.Now, plan.Dependency = p.step.file, p.step.old, p.step.new, p.dependency
	plan.Unread, plan.UnreadReach = p.unread, p.reach
	return plan, nil
}

func (p *planner) plan(diff []byte) (Plan, error) {
	bumps, other, err := changes(diff, p.o.Kustomize)
	if err != nil {
		return Plan{}, err
	}
	switch {
	case len(bumps) == 0:
		return Plan{}, unknown(ReasonNoVersion)
	case len(bumps) > 1:
		return Plan{}, unknown(reasonSteps)
	}
	b := bumps[0]
	p.step = b
	raw, err := p.open(b.file)
	if err != nil {
		return Plan{}, err
	}
	lines := strings.Split(string(raw), "\n")
	if b.line < 1 || b.line > len(lines) || strings.TrimSuffix(lines[b.line-1], "\r") != b.oldText {
		return Plan{}, unknown(reasonBase)
	}
	if helmfileName(b.file) && bytes.Contains(raw, []byte("{{")) {
		return Plan{}, unknown(reasonHelmfile)
	}
	read := raw
	templated := bytes.Contains(raw, []byte("{{")) && applicationRE.Match(raw) && p.chartTemplate(b.file)
	if templated {
		var safe bool
		if read, safe = unrun(raw); !safe {
			return Plan{}, unknown(reasonTemplate)
		}
	}
	docs, err := p.documents(read)
	if err != nil {
		if templated {
			return Plan{}, unknown(reasonTemplate)
		}
		return Plan{}, err
	}
	h, ok := find(docs, b.key, b.line)
	if !ok || h.value.Value != b.old {
		return Plan{}, unknown(reasonNotAStep)
	}
	// A step changes one value; an alias would change a second one with it.
	if h.shared {
		return Plan{}, unknown(reasonMore)
	}
	api, kind := text(h.doc, "apiVersion"), text(h.doc, "kind")
	if p.o.Kustomize {
		if b.key == "newTag" {
			return p.kustomize(h, b, raw, path.Dir(b.file), other)
		}
		if entry, ok := p.kustomized(path.Dir(b.file)); ok && b.key == "image" && podImage(h.keys) && !slices.Contains(kustomizationNames, path.Base(b.file)) {
			return p.kustomize(h, b, raw, entry, other)
		}
	}
	if (kind == "Deployment" || kind == "StatefulSet") && api == "apps/v1" && b.key == "image" && containerImage(h.keys) {
		return p.raw(b, raw, other)
	}
	kube, minor, declared, err := p.declarations()
	if err != nil {
		return Plan{}, err
	}
	compare := append(versionArgs(kube, minor), declared...)
	keys := strings.Join(h.keys, ".")
	base, dir := path.Base(b.file), path.Dir(b.file)
	var t target
	var override []string
	var expect, shape string
	ociRelease := kind == "HelmRelease" && strings.HasPrefix(api, "helm.toolkit.fluxcd.io/") && keys == "spec.chart.spec.ref.tag" && text(h.doc, "spec", "chart", "kind") == "OCIRepository"
	ociSource := kind == "OCIRepository" && strings.HasPrefix(api, "source.toolkit.fluxcd.io/") && keys == "spec.ref.tag"
	if b.flow && !ociRelease && !ociSource {
		return Plan{}, unknown(reasonNotAStep)
	}
	switch {
	case kind == "HelmRelease" && strings.HasPrefix(api, "helm.toolkit.fluxcd.io/") && keys == "spec.chart.spec.version":
		shape = "Flux HelmRelease"
		t, err = p.flux(h, b.file)
	case ociRelease:
		shape = "Flux HelmRelease with its OCI source"
		t, err = p.ociInline(h, b.file)
	case ociSource:
		shape = "Flux OCIRepository"
		t, err = p.ociObject(h, b.file)
	case kind == "Application" && strings.HasPrefix(api, "argoproj.io/") && b.key == "targetRevision" &&
		(keys == "spec.source.targetRevision" || len(h.keys) == 4 && h.keys[0] == "spec" && h.keys[1] == "sources" && isIndex(h.keys[2])):
		shape = "Argo CD Application"
		if templated {
			if err := literalApplication(h.doc); err != nil {
				return Plan{}, err
			}
			p.notes = append(p.notes, "the application is written by a chart template, which is not run; the chart's values, which may switch it off, are not read")
		}
		t, err = p.argo(h, b.file, "spec")
	case helmfileName(b.file) && api == "" && kind == "" && b.key == "version" && len(h.keys) == 3 && h.keys[0] == "releases" && isIndex(h.keys[1]):
		shape = "helmfile release"
		t, err = p.helmfile(h, docs, b.file)
	case base == "Chart.yaml" && len(h.keys) == 3 && h.keys[0] == "dependencies" && isIndex(h.keys[1]) && b.key == "version":
		shape = "chart dependency"
		p.dependency = text(h.holder, "name")
		t, err = p.umbrella(h, b.file)
	case base == "values.yaml" && (b.key == "tag" || b.key == "image") && p.exists(path.Join(dir, "Chart.yaml")) && p.exists(path.Join(dir, "templates")):
		shape = "image of the repository's own chart"
		t, override, expect, err = p.image(h, b)
	default:
		shape = "Argo CD ApplicationSet"
		t, err = p.generated(h, b)
	}
	if err != nil {
		return Plan{}, err
	}
	image := override != nil
	if !image && (!versionRE.MatchString(b.old) || !versionRE.MatchString(b.new)) {
		return Plan{}, unknown(reasonVersion)
	}
	if !releaseRE.MatchString(t.release) {
		return Plan{}, unknown(reasonRelease)
	}
	// What the render reads must be changed by nothing but that line. A chart
	// of the repository is read whole, except its lock file and Markdown.
	ownChart := image || shape == "chart dependency"
	prefix := dir + "/"
	if dir == "." {
		prefix = ""
	}
	for file := range other {
		inChart := ownChart && strings.HasPrefix(file, prefix) && path.Base(file) != "Chart.lock" && !strings.HasSuffix(file, ".md")
		if file == b.file || inChart || slices.Contains(p.reads, file) {
			return Plan{}, unknown(reasonMore)
		}
	}
	t.kube = kube
	chart := t.chart
	plan := Plan{Old: t.args(chart, b.old, nil), New: t.args(chart, b.new, override), Expect: expect, Compare: compare}
	if t.crds {
		at := len(plan.Compare)
		if i := slices.Index(plan.Compare, "--rendered-for"); i >= 0 {
			at = i + 2
		}
		plan.Compare = slices.Insert(plan.Compare, at, "--renders-include-crds")
	}
	name := " " + t.release + " in " + t.namespace + ", " + b.old + " -> " + b.new
	switch {
	case t.oci:
		name = ", chart " + t.chart + name
	case !image:
		name = ", chart " + t.chart + " from " + t.repo + name
	}
	if p.o.Redact {
		name = ""
	}
	rendered := "rendered without a cluster, so lookups in the chart are empty"
	if kube == "" {
		rendered += "; the renderer was given no Kubernetes version and used its own default"
	}
	note := []string{"step: " + shape + name, targetNote(kube, rendered)}
	if len(p.post.Kustomizations) > 0 {
		plan.Post = p.post
		note = append(note, "postRenderers applied to both sides: "+strconv.Itoa(p.post.Patches)+" patch(es), "+strconv.Itoa(p.post.Images)+" image override(s)")
	}
	return p.finish(plan, note), nil
}
