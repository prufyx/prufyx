// SPDX-License-Identifier: AGPL-3.0-only

package checkchange

import (
	"bytes"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Which changed files that are no YAML can be left aside: documentation that
// nothing names, and source files that no deployment tool reads. Whatever
// cannot be told is not left aside.

// deployExtensions are files a deployment tool reads wherever they are.
var deployExtensions = []string{".tpl", ".gotmpl", ".tmpl", ".tf", ".tofu", ".tfvars", ".hcl", ".jsonnet", ".libsonnet", ".cue", ".kcl", ".tgz"}

// writers are words with which a source file writes manifests or installs a
// chart. kubectl counts only in a file that also names a version.
var (
	helmRuns    = regexp.MustCompile(`(?i)\bhelm\b[^\n]*\b(upgrade|install|template)\b`)
	kubectlRuns = regexp.MustCompile(`(?i)\bkubectl\b[^\n]*(\bapply\b|\bset\s+image\b)`)
	aVersion    = regexp.MustCompile(`(?i)[0-9]\.[0-9]|version|sha256:`)
	generators  = regexp.MustCompile(`(?i)pulumi|cdk8s`)
	continued   = regexp.MustCompile(`\\\r?\n`)

	filesUse     = regexp.MustCompile(`\.Files\b|"Files"`)
	filesLiteral = regexp.MustCompile(`^\.Files\.(Get|GetBytes|Lines|Glob)\s+"([^"\\]*)"`)
)

// chartFiles is what the templates of one chart can read of its files.
type chartFiles struct {
	any             bool
	literals, globs []string
}

// reader looks for who names a file. It reads the two folders once.
type reader struct {
	sides [2]folder
	read  bool
	// named are the last parts of the values of the deployment files, texts
	// those of them that cannot be taken apart.
	named  map[string]bool
	texts  [][]byte
	charts map[string]*chartFiles
}

func (r *reader) documentation(name string) (bool, error) {
	base, ext := path.Base(name), strings.ToLower(path.Ext(name))
	plain := slices.Contains(documentation, ext) || slices.Contains(documentationNames, base)
	if inChartOrKustomization(name, r.sides) {
		// Inside a chart or a kustomization only the usual names are
		// documentation, and helm renders whatever is in templates.
		stem := strings.TrimSuffix(base, path.Ext(base))
		usual := stem == "README" || stem == "CHANGELOG" || stem == "LICENSE"
		plain = (ext == ".md" || ext == ".markdown" || usual && (ext == "" || plain)) &&
			!strings.Contains("/"+name, "/templates/")
	}
	if !plain {
		return false, nil
	}
	named, err := r.isNamed(name)
	return !named, err
}

// deploys says that a deployment tool can read a changed file that is no YAML.
func (r *reader) deploys(name string) (bool, error) {
	lower, base := strings.ToLower(name), strings.ToLower(path.Base(name))
	if inChartOrKustomization(name, r.sides) || slices.Contains(deployExtensions, path.Ext(lower)) ||
		strings.HasSuffix(lower, ".tf.json") || strings.HasSuffix(lower, ".tofu.json") || strings.HasSuffix(lower, ".tfvars.json") ||
		strings.Contains(base, "helmfile") || strings.Contains("/"+lower, "/helmfile.d/") {
		return true, nil
	}
	for dir := path.Dir(name); ; dir = path.Dir(dir) {
		for _, side := range r.sides {
			for _, marker := range []string{"Pulumi.yaml", "Pulumi.yml", "cdk8s.yaml"} {
				if _, ok := side.entries[path.Join(dir, marker)]; ok {
					return true, nil
				}
			}
		}
		if dir == "." {
			break
		}
	}
	isJSON := path.Ext(lower) == ".json"
	if isJSON && (strings.Contains(base, "values") || strings.Contains("/"+lower, "/values/")) {
		return true, nil
	}
	for _, side := range r.sides {
		if _, ok := side.entries[name]; !ok {
			continue
		}
		raw, err := side.read(name)
		if err != nil {
			return false, err
		}
		if isJSON && bytes.Contains(raw, []byte(`"apiVersion"`)) && bytes.Contains(raw, []byte(`"kind"`)) {
			return true, nil
		}
		raw = continued.ReplaceAll(raw, []byte(" "))
		if generators.Match(raw) || helmRuns.Match(raw) || kubectlRuns.Match(raw) && aVersion.Match(raw) {
			return true, nil
		}
	}
	return r.isNamed(name)
}

// referrer says that a file can name another one for a deployment tool.
func (r *reader) referrer(name string, raw []byte) bool {
	base := path.Base(name)
	switch ext := strings.ToLower(path.Ext(name)); {
	case ext == ".gotmpl" || ext == ".tf" || ext == ".tofu":
		return true
	case !yamlName(name) || strings.Contains("/"+name, "/templates/"):
		// A template reads files of its chart through .Files only.
		return false
	}
	return kustomizationName(base) || strings.Contains(base, "helmfile") || strings.Contains("/"+name, "/helmfile.d/") ||
		strings.Contains(base, "values") || manifestAPI.Match(raw) && manifestKind.Match(raw) || inChartOrKustomization(name, r.sides)
}

func (r *reader) gather() error {
	if r.read {
		return nil
	}
	r.read, r.named = true, map[string]bool{}
	for _, side := range r.sides {
		for _, name := range slices.Sorted(maps.Keys(side.entries)) {
			ext := strings.ToLower(path.Ext(name))
			if side.entries[name].kind != regular || !yamlName(name) && ext != ".gotmpl" && ext != ".tf" && ext != ".tofu" {
				continue
			}
			raw, err := side.read(name)
			if err != nil {
				return err
			}
			if !r.referrer(name, raw) {
				continue
			}
			read, ok := values(raw)
			if !ok || !yamlName(name) {
				r.texts = append(r.texts, raw)
				continue
			}
			for _, one := range read {
				// An address names no file of the folders.
				if !strings.Contains(one.value, "://") {
					r.named[one.value[strings.LastIndexAny(one.value, "/=")+1:]] = true
				}
			}
		}
	}
	return nil
}

func (r *reader) isNamed(name string) (bool, error) {
	if err := r.gather(); err != nil {
		return false, err
	}
	base := path.Base(name)
	if r.named[base] || slices.ContainsFunc(r.texts, func(raw []byte) bool { return bytes.Contains(raw, []byte(base)) }) {
		return true, nil
	}
	for dir := path.Dir(name); ; dir = path.Dir(dir) {
		for _, side := range r.sides {
			if _, ok := side.entries[path.Join(dir, "Chart.yaml")]; !ok {
				continue
			}
			files, err := r.chart(dir)
			if err != nil {
				return false, err
			}
			rel := name
			if dir != "." {
				rel = strings.TrimPrefix(name, dir+"/")
			}
			if files.any || slices.Contains(files.literals, rel) ||
				slices.ContainsFunc(files.globs, func(glob string) bool { return couldMatch(glob, rel) }) {
				return true, nil
			}
		}
		if dir == "." {
			return false, nil
		}
	}
}

// chart reads every use of .Files of the files of the chart in dir, in both
// folders. A use that is not a fixed name can read any file.
func (r *reader) chart(dir string) (*chartFiles, error) {
	if found, ok := r.charts[dir]; ok {
		return found, nil
	}
	out := &chartFiles{}
	prefix := dir + "/"
	if dir == "." {
		prefix = ""
	}
	var templates, archive bool
	for _, side := range r.sides {
		for _, name := range slices.Sorted(maps.Keys(side.entries)) {
			rel, below := strings.CutPrefix(name, prefix)
			if !below {
				continue
			}
			template := strings.Contains("/"+rel, "/templates/")
			templates = templates || template
			archive = archive || strings.HasSuffix(rel, ".tgz")
			documented := slices.Contains(documentation, strings.ToLower(path.Ext(rel)))
			if side.entries[name].kind != regular || path.Base(rel) == "NOTES.txt" || documented && !template {
				continue
			}
			raw, err := side.read(name)
			if err != nil {
				return nil, err
			}
			for _, at := range filesUse.FindAllIndex(raw, -1) {
				switch use := filesLiteral.FindSubmatch(raw[at[0]:]); {
				case use == nil:
					out.any = true
				case string(use[1]) == "Glob":
					out.globs = append(out.globs, string(use[2]))
				default:
					out.literals = append(out.literals, string(use[2]))
				}
			}
		}
	}
	// The templates of an archived library chart cannot be read.
	out.any = out.any || templates && archive
	if r.charts == nil {
		r.charts = map[string]*chartFiles{}
	}
	r.charts[dir] = out
	return out, nil
}

// couldMatch is false only when the pattern cannot match the name: its fixed
// start or its fixed end differs.
func couldMatch(glob, name string) bool {
	first := strings.IndexAny(glob, "*?[{")
	if first < 0 {
		return glob == name
	}
	last := strings.LastIndexAny(glob, "*?]}")
	return strings.HasPrefix(name, glob[:first]) && strings.HasSuffix(name, glob[last+1:])
}
