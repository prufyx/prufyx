// SPDX-License-Identifier: AGPL-3.0-only

package updaterender

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// A kustomize step is built from a copy that holds the kustomization files,
// written again from what was read here, and the files they name, and nothing
// else. Every name is a plain relative path of the base tree: it can hold no
// colon, so it is no address kustomize could fetch over HTTP, and a caller runs
// kustomize with no program on its PATH, so it cannot clone either. No field
// that runs a plugin or a chart is accepted, and no field this code does not
// know.

const (
	reasonKustomize = "the kustomization names a remote address, a plugin, a chart or a field the renderer does not run, or a file that is not there"
	reasonNotBuilt  = "the changed file is not one the kustomization folder builds"
)

const (
	maxBuildFiles = 500
	maxBuildDepth = 16
)

var kustomizationNames = []string{"kustomization.yaml", "kustomization.yml", "Kustomization"}

var localRE = regexp.MustCompile(`^[A-Za-z0-9._+-]+(/[A-Za-z0-9._+-]+)*/?$`)

// kustomized says that the nearest folder at or above dir that reads manifests
// is a kustomization and no chart, and names it.
func (p *planner) kustomized(dir string) (string, bool) {
	for {
		if p.exists(path.Join(dir, "Chart.yaml")) {
			return "", false
		}
		for _, name := range kustomizationNames {
			if p.exists(path.Join(dir, name)) {
				return dir, true
			}
		}
		if dir == "." {
			return "", false
		}
		dir = path.Dir(dir)
	}
}

// podImage says that keys lead to the image of a container.
func podImage(keys []string) bool {
	n := len(keys)
	return n >= 3 && keys[n-1] == "image" && isIndex(keys[n-2]) && (keys[n-3] == "containers" || keys[n-3] == "initContainers")
}

// build is what one kustomization folder reads. reads holds names of the base
// tree; output holds what the copy gets.
type build struct {
	p       *planner
	changed string
	bytes   []byte
	reads   map[string]bool
	dirs    map[string]bool
	output  map[string][]byte
}

func (k *build) open(name string) ([]byte, error) {
	if len(k.reads) >= maxBuildFiles {
		return nil, unknown(reasonKustomize)
	}
	raw, err := k.p.open(name)
	if err != nil {
		return nil, err
	}
	k.reads[name] = true
	if name == k.changed {
		raw = k.bytes
	}
	return raw, nil
}

func (k *build) folder(dir string, depth int) error {
	if k.dirs[dir] {
		return nil
	}
	if depth > maxBuildDepth {
		return unknown(reasonKustomize)
	}
	k.dirs[dir] = true
	var names []string
	for _, name := range kustomizationNames {
		if file := path.Join(dir, name); k.p.exists(file) {
			names = append(names, file)
		}
	}
	if len(names) != 1 {
		return unknown(reasonKustomize)
	}
	raw, err := k.open(names[0])
	if err != nil {
		return err
	}
	if strings.Contains(string(raw), "${") {
		return unknown(reasonSubstitute)
	}
	docs, err := k.p.documents(raw)
	if err != nil {
		return err
	}
	if len(docs) != 1 {
		return unknown(reasonKustomize)
	}
	// A kustomization stays without anchors and aliases.
	if docs[0].node != docs[0].written {
		return unknown(reasonYAML)
	}
	if err := k.fields(dir, docs[0].value, depth); err != nil {
		return err
	}
	// Written again: kustomize reads exactly what was checked.
	written, err := json.Marshal(docs[0].value)
	if err != nil {
		return unknown(reasonYAML)
	}
	k.output[path.Join(dir, "kustomization.yaml")] = written
	return nil
}

// ref reads one name of a kustomization. A folder is read as a kustomization of
// its own where folders is set.
func (k *build) ref(dir string, value any, folders bool, depth int) error {
	name, ok := value.(string)
	if !ok || !localRE.MatchString(name) {
		return unknown(reasonKustomize)
	}
	first, _, _ := strings.Cut(name, "/")
	if strings.EqualFold(first, "github.com") {
		return unknown(reasonKustomize)
	}
	target := path.Join(dir, name)
	if !filepath.IsLocal(target) || !k.p.exists(target) {
		return unknown(reasonKustomize)
	}
	info, err := os.Lstat(filepath.Join(k.p.o.Root, filepath.FromSlash(target)))
	if err == nil && info.IsDir() {
		if !folders {
			return unknown(reasonKustomize)
		}
		return k.folder(target, depth+1)
	}
	// A file of that name would take the place of what was checked and written
	// again.
	if slices.Contains(kustomizationNames, path.Base(target)) {
		return unknown(reasonKustomize)
	}
	if err := k.p.spend(workUnit); err != nil {
		return err
	}
	// Named again, it is read and held once.
	if _, done := k.output[target]; done {
		return nil
	}
	raw, err := k.open(target)
	if err != nil {
		return err
	}
	k.output[target] = raw
	return nil
}

func list(value any) ([]any, error) {
	out, ok := value.([]any)
	if !ok && value != nil {
		return nil, unknown(reasonKustomize)
	}
	return out, nil
}

// members is a mapping that holds no other key than the ones named.
func members(value any, known ...string) (map[string]any, error) {
	out, ok := value.(map[string]any)
	if !ok {
		return nil, unknown(reasonKustomize)
	}
	for key := range out {
		if !slices.Contains(known, key) {
			return nil, unknown(reasonKustomize)
		}
	}
	return out, nil
}

func (k *build) fields(dir string, value map[string]any, depth int) error {
	if kind, ok := value["kind"]; ok && kind != "Kustomization" && kind != "Component" {
		return unknown(reasonKustomize)
	}
	if api, ok := value["apiVersion"]; ok {
		if text, ok := api.(string); !ok || !strings.HasPrefix(text, "kustomize.config.k8s.io/") {
			return unknown(reasonKustomize)
		}
	}
	keys := make([]string, 0, len(value))
	for key := range value {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		var err error
		switch key {
		case "apiVersion", "kind", "metadata", "namespace", "namePrefix", "nameSuffix", "commonLabels", "commonAnnotations",
			"labels", "replicas", "generatorOptions", "vars", "sortOptions", "buildMetadata":
		case "resources", "bases", "components":
			err = k.each(value[key], func(entry any) error { return k.ref(dir, entry, true, depth) })
		case "images":
			err = k.each(value[key], func(entry any) error {
				_, err := members(entry, "name", "newName", "newTag", "digest", "tagSuffix")
				return err
			})
		case "patchesStrategicMerge":
			err = k.each(value[key], func(entry any) error {
				if inline, ok := entry.(string); ok && strings.Contains(inline, "\n") {
					return nil
				}
				return k.ref(dir, entry, false, depth)
			})
		case "patches", "patchesJson6902", "replacements":
			known := map[string][]string{
				"patches": {"path", "patch", "target", "options"}, "patchesJson6902": {"path", "patch", "target"},
				"replacements": {"path", "source", "targets"},
			}[key]
			err = k.each(value[key], func(entry any) error {
				found, err := members(entry, known...)
				if err != nil || found["path"] == nil {
					return err
				}
				return k.ref(dir, found["path"], false, depth)
			})
		case "configMapGenerator", "secretGenerator":
			err = k.each(value[key], func(entry any) error { return k.generator(dir, entry, depth) })
		default:
			err = unknown(reasonKustomize)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (k *build) each(value any, one func(any) error) error {
	entries, err := list(value)
	for _, entry := range entries {
		if err == nil {
			err = one(entry)
		}
	}
	return err
}

func (k *build) generator(dir string, entry any, depth int) error {
	found, err := members(entry, "name", "namespace", "files", "literals", "envs", "env", "behavior", "options", "type")
	if err != nil {
		return err
	}
	if one, ok := found["env"]; ok {
		if err := k.ref(dir, one, false, depth); err != nil {
			return err
		}
	}
	if err := k.each(found["envs"], func(e any) error { return k.ref(dir, e, false, depth) }); err != nil {
		return err
	}
	return k.each(found["files"], func(e any) error {
		text, ok := e.(string)
		if !ok {
			return unknown(reasonKustomize)
		}
		if _, after, renamed := strings.Cut(text, "="); renamed {
			text = after
		}
		return k.ref(dir, text, false, depth)
	})
}

// collect is the build of the folder entry with one file replaced.
func (p *planner) collect(entry, changed string, replaced []byte) (*build, error) {
	k := &build{p: p, changed: changed, bytes: replaced, reads: map[string]bool{}, dirs: map[string]bool{}, output: map[string][]byte{}}
	return k, k.folder(entry, 0)
}

func (k *build) write(dir string) error {
	for name, raw := range k.output {
		target := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(target, raw, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// kustomize plans the step of a folder kustomize builds: both sides from the
// base tree, the new one with only the version line changed.
func (p *planner) kustomize(h hit, b bump, raw []byte, entry string, other map[string]bool) (Plan, error) {
	var oldText, newText, expect, shape, what string
	switch b.key {
	case "newTag":
		if len(h.keys) != 3 || h.keys[0] != "images" || !isIndex(h.keys[1]) {
			return Plan{}, unknown(reasonNotAStep)
		}
		if text(h.holder, "digest") != "" || child(h.holder, "tagSuffix") != nil {
			return Plan{}, unknown(reasonDigest)
		}
		if strings.Contains(b.old+b.new, "@") || !tagRE.MatchString(b.old) || !tagRE.MatchString(b.new) || b.old == b.new {
			return Plan{}, unknown(reasonTag)
		}
		oldText, newText, expect = b.old, b.new, ":"+b.new
		shape, what = "image tag in a kustomization", text(h.holder, "name")+" "+b.old+" -> "+b.new
	default:
		if strings.Contains(b.old+b.new, "@") {
			return Plan{}, unknown(reasonDigest)
		}
		oldRepo, oldTag := splitImage(b.old)
		newRepo, newTag := splitImage(b.new)
		if oldRepo != newRepo || !imageRE.MatchString(newRepo) || !tagRE.MatchString(oldTag) || !tagRE.MatchString(newTag) || oldTag == newTag {
			return Plan{}, unknown(reasonImage)
		}
		oldText, newText, expect = b.old, newRepo+":"+newTag, ":"+newTag
		shape, what = "image of a manifest a kustomization builds", b.old+" -> "+b.new
	}
	if strings.Contains(string(raw), "${") {
		return Plan{}, unknown(reasonSubstitute)
	}
	lines := strings.Split(string(raw), "\n")
	if strings.Count(lines[b.line-1], oldText) != 1 {
		return Plan{}, unknown(reasonBase)
	}
	lines[b.line-1] = strings.Replace(lines[b.line-1], oldText, newText, 1)
	changed := []byte(strings.Join(lines, "\n"))
	docs, err := p.documents(changed)
	if err != nil {
		return Plan{}, err
	}
	if found, ok := find(docs, b.key, b.line); !ok || found.value.Value != b.new {
		return Plan{}, unknown(reasonBase)
	}

	var sides [2]*build
	for i, content := range [][]byte{raw, changed} {
		if sides[i], err = p.collect(entry, b.file, content); err != nil {
			return Plan{}, err
		}
	}
	reads := sides[0].reads
	if !reads[b.file] {
		return Plan{}, unknown(reasonNotBuilt)
	}
	for file := range other {
		if file == b.file || reads[file] || slices.Contains(kustomizationNames, path.Base(file)) && sides[0].dirs[path.Dir(file)] {
			return Plan{}, unknown(reasonMore)
		}
	}
	kube, minor, declared, err := p.declarations()
	if err != nil {
		return Plan{}, err
	}
	plan := Plan{Expect: expect, Compare: append(versionArgs(kube, minor), declared...)}
	for i, name := range []string{"kustomize-old", "kustomize-new"} {
		dir := filepath.Join(p.o.Out, name)
		if err := sides[i].write(dir); err != nil {
			return Plan{}, err
		}
		plan.Build[i] = filepath.Join(dir, filepath.FromSlash(entry))
	}
	name := " in " + b.file + ", " + what
	if p.o.Redact {
		name = ""
	}
	note := []string{
		"step: " + shape + name,
		targetNote(kube, "only one kustomization folder and what it names was built, from the files before the change"),
		"other folders that use it, and settings a deploy tool adds, are not read",
	}
	return p.finish(plan, note), nil
}
