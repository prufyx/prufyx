// SPDX-License-Identifier: AGPL-3.0-only

package checkchange

import (
	"bytes"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Which changed files that are no YAML can be left aside. Only what is on a
// short list of harmless things is: documentation that nothing reads, and
// application source, build files, a Dockerfile, images and editor settings
// that no deployment reads. Everything else fails.

// deployExtensions are files a deployment tool reads wherever they are.
var deployExtensions = []string{".tpl", ".gotmpl", ".tmpl", ".tf", ".tofu", ".tfvars", ".hcl", ".jsonnet", ".libsonnet", ".cue", ".kcl", ".tgz"}

// templateExtensions are files from which a deployment file is often made.
var templateExtensions = []string{".j2", ".jinja", ".jinja2", ".in", ".erb", ".template", ".star"}

var shellExtensions = []string{".sh", ".bash", ".zsh", ".ksh", ".fish", ".ps1", ".bat", ".cmd"}

// slashComments are source files whose comments start with a slash.
var slashComments = []string{".go", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".java", ".kt", ".kts", ".scala", ".rs", ".c", ".h", ".cc", ".cpp",
	".cxx", ".hpp", ".cs", ".swift", ".m", ".css", ".scss", ".less", ".proto"}

var sourceExtensions = append([]string{".py", ".rb", ".php", ".html", ".htm", ".vue", ".svelte"}, slashComments...)

var buildNames = []string{"go.mod", "go.sum", "package.json", "package-lock.json", "yarn.lock", "Cargo.toml", "Cargo.lock", "pyproject.toml",
	"poetry.lock", "requirements.txt", "Gemfile", "Gemfile.lock", "composer.json", "composer.lock", "pom.xml", "build.gradle", "settings.gradle",
	"tsconfig.json", "Makefile", "makefile", "GNUmakefile", "Rakefile"}

// runsCommands are the build files whose lines are commands.
var runsCommands = []string{"package.json", "Makefile", "makefile", "GNUmakefile", "Rakefile"}

var imageExtensions = []string{".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp"}

var editorNames = []string{".editorconfig", "renovate.json", "renovate.json5", ".renovaterc", ".renovaterc.json", ".prettierrc", ".prettierrc.json",
	".prettierignore", ".eslintrc", ".eslintrc.json", ".eslintignore", ".golangci.toml", ".markdownlint.json", ".yamllint", ".flake8", ".pylintrc",
	".shellcheckrc", ".hadolint.toml", ".dockerignore"}

var (
	// commands name a deployment tool in a line that is run.
	commands = regexp.MustCompile(`(?im)(^|[^\w.-])(helm|helmfile|kustomize|istioctl|cilium|kubeadm|flux|argocd|pulumi|cdk8s|terraform|tofu|` +
		`eksctl|talosctl|clusterctl|linkerd|velero|INSTALL_K3S_VERSION|INSTALL_RKE2_VERSION|` +
		// A cloud command with options before the service.
		`gcloud\s[^\n]*\bcontainer|az\s[^\n]*\baks|aws\s[^\n]*\beks)($|[^\w.-])`)
	// versionSet is an assignment of a variable whose name says it holds a
	// version or an image: by =, a default of ${}, or the set of fish.
	versionSet     = regexp.MustCompile(`(?i)(^|[^\w])` + versionVariable + `(\[[^\]]*\])?\s*[:+?]?=|\$\{` + versionVariable + `:?[-=]|(^|[;&|])\s*set\s+(-\S+\s+)*` + versionVariable + `\s`)
	kubectlChanges = regexp.MustCompile(`(?i)\bkubectl\b[^\n]*\b(apply|create|replace|set|patch)\b`)
	// In application source a tool is named in many ways that run nothing: there
	// only a whole command counts.
	helmRuns    = regexp.MustCompile(`(?i)\bhelm\b[^\n]*\b(upgrade|install|template)\b`)
	kubectlRuns = regexp.MustCompile(`(?i)\bkubectl\b[^\n]*(\bapply\b|\bset\s+image\b)`)
	// generators is a program that writes manifests, by what it imports.
	generators = regexp.MustCompile(`(?im)^\s*((import|from|using)\b[^\n]*|(\w+\s+)?["'][^"'\n]*|[^\n]*\brequire\s*\([^\n]*)(pulumi|cdk8s)`)
	continued  = regexp.MustCompile(`\\\r?\n`)
	// An address names no file of the folders.
	addresses = regexp.MustCompile("(?i)\\bhttps?://[^\\s\"'`)\\]>}]*")

	filesUse     = regexp.MustCompile(`\.Files\b|"Files"`)
	filesLiteral = regexp.MustCompile(`^\.Files\.(Get|GetBytes|Lines|Glob)\s+"([^"\\]*)"`)
)

const versionVariable = `(\w*(VERSION|IMAGE)|(\w*_)?TAG)`

// versionLines are the lines of a script that set such a variable, in order.
func versionLines(name string, raw []byte) []string {
	var out []string
	for _, line := range strings.Split(string(code(name, raw)), "\n") {
		if line = strings.TrimSpace(line); versionSet.MatchString(line) {
			out = append(out, line)
		}
	}
	return out
}

// What a changed file is, as far as it is on the list of harmless things.
const (
	unlisted = iota
	inert    // images and editor settings
	dockerfile
	build
	source
	script
)

func classOf(name string, raws [][]byte) int {
	base := path.Base(name)
	ext := strings.ToLower(path.Ext(name))
	switch {
	case slices.Contains(editorNames, base) || slices.Contains(imageExtensions, ext):
		return inert
	case base == "Dockerfile" || base == "Containerfile" || ext == ".dockerfile" ||
		slices.Contains([]string{"Dockerfile.dev", "Dockerfile.prod", "Dockerfile.test", "Dockerfile.build"}, base):
		return dockerfile
	case slices.Contains(buildNames, base):
		return build
	case slices.Contains(shellExtensions, ext):
		return script
	case slices.Contains(sourceExtensions, ext):
		if slices.ContainsFunc(raws, shebang) {
			return script
		}
		return source
	}
	return unlisted
}

func shebang(raw []byte) bool { return bytes.HasPrefix(raw, []byte("#!")) }

// code is the text without its comment lines, with continued lines joined. The
// comments go first: one that ends in a backslash takes no line with it.
func code(name string, raw []byte) []byte {
	marks := []string{"#"}
	switch ext := strings.ToLower(path.Ext(name)); {
	case ext == ".bat" || ext == ".cmd":
		marks = []string{"::", "rem ", "REM "}
	case slices.Contains(slashComments, ext):
		marks = []string{"//", "/*", "* ", "*/"}
	}
	var out bytes.Buffer
	for _, line := range bytes.SplitAfter(raw, []byte("\n")) {
		trimmed := string(bytes.TrimSpace(line))
		if !slices.ContainsFunc(marks, func(mark string) bool { return strings.HasPrefix(trimmed, mark) }) {
			out.Write(line)
		}
	}
	return continued.ReplaceAll(out.Bytes(), []byte(" "))
}

// runsDeployment says that a changed file holds a deploy command.
func runsDeployment(name string, class int, raw []byte) bool {
	if class == inert {
		return false
	}
	text := code(name, raw)
	if generators.Match(text) {
		return true
	}
	if class == script || class == dockerfile || slices.Contains(runsCommands, path.Base(name)) {
		return commands.Match(text) || kubectlChanges.Match(text)
	}
	return helmRuns.Match(text) || kubectlRuns.Match(text)
}

// mentions are the file names that the texts of one kind of file hold.
type mentions struct {
	// holder is the one file that holds a word, or "" for more than one.
	holder map[string]string
	texts  map[string][][]byte
}

func delimiter(r rune) bool {
	return unicode.IsSpace(r) || strings.ContainsRune("\"'`=/\\:,;()<>[]{}|&*?$#!@%^", r)
}

func (m *mentions) add(name string, raw []byte) {
	if m.holder == nil {
		m.holder, m.texts = map[string]string{}, map[string][][]byte{}
	}
	m.texts[name] = append(m.texts[name], raw)
	for _, word := range bytes.FieldsFunc(raw, delimiter) {
		for _, one := range []string{string(word), strings.TrimRight(string(word), ".")} {
			if holder, held := m.holder[one]; !held {
				m.holder[one] = name
			} else if holder != name {
				m.holder[one] = ""
			}
		}
	}
}

// names says that a file other than name itself holds the last part of name.
func (m *mentions) names(name string) bool {
	base := path.Base(name)
	if strings.ContainsFunc(base, delimiter) || strings.HasSuffix(base, ".") {
		for holder, texts := range m.texts {
			if holder != name && slices.ContainsFunc(texts, func(raw []byte) bool { return bytes.Contains(raw, []byte(base)) }) {
				return true
			}
		}
		return false
	}
	holder, held := m.holder[base]
	return held && holder != name
}

// chartFiles is what the templates of one chart can read of its files.
type chartFiles struct {
	any             bool
	literals, globs []string
}

// reader looks for who names a file. It reads the two folders once.
type reader struct {
	sides [2]folder
	read  bool
	// Who names a file: any text, a deployment file, a script, a CI file.
	all, deploy, scripts, ci mentions
	charts                   map[string]*chartFiles
}

func isTemplate(name string) bool { return strings.Contains("/"+name, "/templates/") }

func isDocumentationName(name string) bool {
	return slices.Contains(documentation, strings.ToLower(path.Ext(name))) || slices.Contains(documentationNames, path.Base(name))
}

// ofChart says that the file is one helm-docs or helm unittest keeps in a chart:
// no template reads it unless .Files does.
func (r *reader) ofChart(name string) bool {
	return !isTemplate(name) && inChart(name, r.sides) &&
		(path.Base(name) == "README.md.gotmpl" || strings.HasSuffix(name, ".snap") && strings.Contains("/"+name, "/tests/__snapshot__/"))
}

func (r *reader) documentation(name string) (bool, error) {
	if r.ofChart(name) {
		read, err := r.chartReads(name)
		return !read, err
	}
	base, ext := path.Base(name), strings.ToLower(path.Ext(name))
	plain := isDocumentationName(name)
	if inChartOrKustomization(name, r.sides) {
		// Inside a chart or a kustomization only the usual names are
		// documentation, and helm renders whatever is in templates.
		stem := strings.TrimSuffix(base, path.Ext(base))
		usual := stem == "README" || stem == "CHANGELOG" || stem == "LICENSE"
		plain = (ext == ".md" || ext == ".markdown" || usual && (ext == "" || plain)) && !isTemplate(name)
	}
	if !plain {
		return false, nil
	}
	if err := r.gather(); err != nil {
		return false, err
	}
	// A README, a CHANGELOG and a LICENSE are named by much that only packages
	// or filters them: there only a deployment file or a script counts.
	named := r.all.names(name)
	if stem := strings.TrimSuffix(base, path.Ext(base)); stem == "README" || stem == "CHANGELOG" || stem == "LICENSE" {
		named = r.deploy.names(name) || r.scripts.names(name)
	}
	if named {
		return false, nil
	}
	read, err := r.chartReads(name)
	return !read, err
}

// harmless says that a changed file that is no YAML and no documentation is on
// the list of harmless things, holds no deploy command and is read by no
// deployment.
func (r *reader) harmless(name string) (bool, error) {
	lower, base := strings.ToLower(name), strings.ToLower(path.Base(name))
	if inChartOrKustomization(name, r.sides) || strings.Contains(base, "helmfile") || strings.Contains("/"+lower, "/helmfile.d/") {
		return false, nil
	}
	for dir := path.Dir(name); ; dir = path.Dir(dir) {
		for _, side := range r.sides {
			for _, marker := range []string{"Pulumi.yaml", "Pulumi.yml", "cdk8s.yaml"} {
				if _, ok := side.entries[path.Join(dir, marker)]; ok {
					return false, nil
				}
			}
		}
		if dir == "." {
			break
		}
	}
	var raws [][]byte
	var set [2][]string
	for i, side := range r.sides {
		if _, ok := side.entries[name]; !ok {
			continue
		}
		raw, err := side.read(name)
		if err != nil {
			return false, err
		}
		raws = append(raws, raw)
		set[i] = versionLines(name, raw)
	}
	class := classOf(name, raws)
	if class == unlisted || slices.ContainsFunc(raws, func(raw []byte) bool { return runsDeployment(name, class, raw) }) ||
		class == script && !slices.Equal(set[0], set[1]) {
		return false, nil
	}
	if err := r.gather(); err != nil {
		return false, err
	}
	named := r.deploy.names(name)
	switch class {
	case build:
		named = named || r.scripts.names(name)
	case source, script:
		named = named || r.scripts.names(name) || r.ci.names(name)
	}
	if named {
		return false, nil
	}
	read, err := r.chartReads(name)
	return !read, err
}

// referrer says that a file can name another one for a deployment tool.
func (r *reader) referrer(name string, raw []byte) bool {
	base := path.Base(name)
	ext := strings.ToLower(path.Ext(name))
	switch {
	case slices.Contains(deployExtensions, ext) || slices.Contains(templateExtensions, ext):
		return true
	case ext == ".json":
		return bytes.Contains(raw, []byte(`"apiVersion"`))
	case !yamlName(name):
		return false
	}
	return kustomizationName(base) || strings.Contains(base, "helmfile") || strings.Contains("/"+name, "/helmfile.d/") ||
		strings.Contains(base, "values") || manifestAPI.Match(raw) && manifestKind.Match(raw) || inChartOrKustomization(name, r.sides)
}

// ciFile says that a file tells a CI service what to run.
func ciFile(name string) bool {
	if path.Base(name) == "Jenkinsfile" {
		return true
	}
	if !yamlName(name) {
		return false
	}
	at := "/" + name
	return slices.ContainsFunc([]string{"/.github/", "/.circleci/", "/.tekton/", "/.buildkite/"}, func(dir string) bool { return strings.Contains(at, dir) }) ||
		slices.Contains([]string{".gitlab-ci.yml", "azure-pipelines.yml", ".drone.yml", "bitbucket-pipelines.yml", "cloudbuild.yaml", "Taskfile.yml", "Taskfile.yaml",
			"skaffold.yaml", ".travis.yml"}, path.Base(name))
}

func (r *reader) gather() error {
	if r.read {
		return nil
	}
	r.read = true
	for _, side := range r.sides {
		for _, name := range slices.Sorted(maps.Keys(side.entries)) {
			// A template reads files of its chart through .Files only, and
			// documentation reads nothing.
			template := isTemplate(name) && inChart(name, r.sides)
			if side.entries[name].kind != regular || template || isDocumentationName(name) || path.Base(name) == ".helmignore" ||
				path.Base(name) == ".dockerignore" || r.ofChart(name) {
				continue
			}
			raw, err := side.read(name)
			if err != nil {
				return err
			}
			if binary(raw) {
				continue
			}
			text := addresses.ReplaceAll(raw, []byte(" "))
			r.all.add(name, text)
			if r.referrer(name, raw) {
				r.deploy.add(name, text)
			}
			if ext := strings.ToLower(path.Ext(name)); slices.Contains(shellExtensions, ext) || shebang(raw) ||
				slices.Contains(runsCommands, path.Base(name)) && path.Base(name) != "package.json" {
				r.scripts.add(name, code(name, text))
			}
			if ciFile(name) {
				r.ci.add(name, text)
				// A CI file that deploys reads what it names, as a script does.
				if run := code(name, raw); commands.Match(run) || kubectlChanges.Match(run) {
					r.scripts.add(name, code(name, text))
				}
			}
		}
	}
	return nil
}

// chartReads says that the templates of a chart above the file can read it.
func (r *reader) chartReads(name string) (bool, error) {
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
