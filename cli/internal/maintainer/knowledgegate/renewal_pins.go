// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/maintainer/sourcecorpus"
)

// Renewal pins. A renewal procedure approval (renewal_approval.go) binds the
// exact bytes of the code and the files a renewal is derived, applied and
// judged with. The pins file lists them with their digests. Which files
// belong is decided here, in the verifier, never by the file: the verifier
// computes the whole set from the base tree and requires the base pins file to
// be exactly its rendering.
const (
	// RenewalPinsSchema is the schema of the pins file.
	RenewalPinsSchema = "prufyx.io/renewal-pins/v1"
	// RenewalPinsPath is where the pins file lives.
	RenewalPinsPath = "cli/knowledge/renewal-pins.json"

	// The module every pinned package belongs to, and the one command that
	// derives, applies and gates: its compile closure is pinned.
	renewalModule = "github.com/prufyx/prufyx/cli"
	renewalRoot   = cliDir + "/cmd/prufyx-maintainer"

	maxPinnedFiles    = 20000
	maxPinnedPackages = 2000
)

// Pin classes.
const (
	PinClassClosure   = "go-closure"
	PinClassModule    = "go-module"
	PinClassScripts   = "scripts"
	PinClassVendor    = "vendor"
	PinClassWorkflows = "workflows"
)

// renewalOutputs are the embedded files a renewal itself writes. They are the
// subject of the gate's own checks and cannot be pinned: every renewal would
// invalidate the approval it was made under.
var renewalOutputs = map[string]bool{cncfRulesPath: true, cncfAttestPath: true, commRulesPath: true, commAttestPath: true}

// RenewalPins is the pins file.
type RenewalPins struct {
	Schema  string     `json:"schema"`
	Classes []PinClass `json:"classes"`
}

// PinClass is one class of pinned files.
type PinClass struct {
	Name  string       `json:"name"`
	Files []PinnedFile `json:"files"`
}

// PinnedFile is one pinned file: its bytes and its executable bit.
type PinnedFile struct {
	Path       string `json:"path"`
	Digest     string `json:"digest"`
	Executable bool   `json:"executable"`
}

// ComputeRenewalPins reads every pinned file of a tree. Every class must hold
// at least one file; anything that is not a regular file in a pinned place
// fails the computation.
func ComputeRenewalPins(t Tree) (RenewalPins, error) {
	closure, err := goClosure(t)
	if err != nil {
		return RenewalPins{}, fmt.Errorf("%s: %w", PinClassClosure, err)
	}
	var module []string
	for _, p := range []string{cliDir + "/go.mod", cliDir + "/go.sum"} {
		if !t.Exists(p) {
			return RenewalPins{}, fmt.Errorf("%s: %s is missing", PinClassModule, p)
		}
		module = append(module, p)
	}
	for _, p := range []string{"go.mod", "go.sum", "go.work", "go.work.sum", cliDir + "/go.work", cliDir + "/go.work.sum"} {
		if t.Exists(p) {
			module = append(module, p)
		}
	}
	var scripts []string
	for _, dir := range []string{"scripts", cliDir + "/scripts"} {
		files, err := t.filesBelow(dir)
		if err != nil {
			return RenewalPins{}, fmt.Errorf("%s: %w", PinClassScripts, err)
		}
		scripts = append(scripts, files...)
	}
	vendor, err := t.filesBelow(cliDir + "/vendor")
	if err != nil {
		return RenewalPins{}, fmt.Errorf("%s: %w", PinClassVendor, err)
	}
	// The workflows, and with them the actions and the code owners file.
	workflows, err := t.filesBelow(".github")
	if err != nil {
		return RenewalPins{}, fmt.Errorf("%s: %w", PinClassWorkflows, err)
	}
	out := RenewalPins{Schema: RenewalPinsSchema}
	total := 0
	for _, class := range []struct {
		name  string
		files []string
	}{
		{PinClassClosure, closure}, {PinClassModule, module}, {PinClassScripts, scripts}, {PinClassVendor, vendor}, {PinClassWorkflows, workflows},
	} {
		if len(class.files) == 0 {
			return RenewalPins{}, fmt.Errorf("%s: no file to pin", class.name)
		}
		if total += len(class.files); total > maxPinnedFiles {
			return RenewalPins{}, errors.New("too many files to pin")
		}
		sort.Strings(class.files)
		c := PinClass{Name: class.name, Files: make([]PinnedFile, 0, len(class.files))}
		for _, p := range class.files {
			raw, err := t.Read(p, MaxFileBytes)
			if err != nil {
				return RenewalPins{}, fmt.Errorf("%s: %w", class.name, err)
			}
			c.Files = append(c.Files, PinnedFile{Path: p, Digest: sourcecorpus.SHA(raw), Executable: t.executable(p)})
		}
		out.Classes = append(out.Classes, c)
	}
	return out, nil
}

// RenderRenewalPins is the one byte form of the pins file of a tree.
func RenderRenewalPins(t Tree) ([]byte, error) {
	pins, err := ComputeRenewalPins(t)
	if err != nil {
		return nil, err
	}
	return extract.Canonical(pins)
}

// RenewalPinsDigest is the digest an approval binds: sha256 of the pins
// file's exact bytes.
func RenewalPinsDigest(raw []byte) string { return sourcecorpus.SHA(raw) }

// checkRenewalPins requires the tree's pins file to be exactly the pins of the
// tree and returns its digest.
func checkRenewalPins(t Tree) (string, error) {
	have, err := t.Read(RenewalPinsPath, MaxFileBytes)
	if err != nil {
		return "", fmt.Errorf("the pins file cannot be read: %w", err)
	}
	want, err := RenderRenewalPins(t)
	if err != nil {
		return "", fmt.Errorf("the pins cannot be computed: %w", err)
	}
	if string(have) != string(want) {
		return "", errors.New("the pins file does not list exactly the pinned files of the base with their digests (a pinned file, the file list or a class differs)")
	}
	return RenewalPinsDigest(have), nil
}

// filesBelow lists every regular file below a directory of the tree. A
// missing directory is empty; a link or special file fails.
func (t Tree) filesBelow(dir string) ([]string, error) {
	root := filepath.Join(t.Root, filepath.FromSlash(dir))
	info, err := os.Lstat(root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a plain directory", dir)
	}
	var out []string
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(t.Root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", rel)
		}
		if len(out) >= maxPinnedFiles {
			return errors.New("too many files to pin")
		}
		out = append(out, rel)
		return nil
	})
	return out, err
}

// goClosure is every file of every package directory of this module the root
// command imports, directly or not, and every file those packages embed. Test
// files take no part in a build and are left out; every other file of a package
// directory counts, whatever its kind. Build constraints are not evaluated: a
// file of any platform or tag counts and its imports are followed. Third-party
// code is the vendor class.
func goClosure(t Tree) ([]string, error) {
	files := map[string]bool{}
	seen := map[string]bool{renewalRoot: true}
	queue := []string{renewalRoot}
	for len(queue) > 0 {
		dir := queue[0]
		queue = queue[1:]
		entries, err := os.ReadDir(filepath.Join(t.Root, filepath.FromSlash(dir)))
		if err != nil {
			return nil, fmt.Errorf("package %s: %w", dir, err)
		}
		sources := 0
		for _, e := range entries {
			rel := dir + "/" + e.Name()
			if e.IsDir() || strings.HasSuffix(e.Name(), "_test.go") || renewalOutputs[rel] {
				continue
			}
			raw, err := t.Read(rel, MaxFileBytes)
			if err != nil {
				return nil, err
			}
			files[rel] = true
			if path.Ext(e.Name()) != ".go" {
				continue
			}
			sources++
			parsed, err := parser.ParseFile(token.NewFileSet(), rel, raw, parser.ImportsOnly)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", rel, err)
			}
			for _, spec := range parsed.Imports {
				imported, err := strconv.Unquote(spec.Path.Value)
				if err != nil {
					return nil, fmt.Errorf("%s: import %s", rel, spec.Path.Value)
				}
				if imported != renewalModule && !strings.HasPrefix(imported, renewalModule+"/") {
					continue
				}
				next := cliDir + strings.TrimPrefix(imported, renewalModule)
				if _, err := cleanRel(next); err != nil {
					return nil, err
				}
				if !seen[next] {
					if len(seen) >= maxPinnedPackages {
						return nil, errors.New("too many packages")
					}
					seen[next] = true
					queue = append(queue, next)
				}
			}
			patterns, err := embedPatterns(raw)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", rel, err)
			}
			for _, pattern := range patterns {
				matched, err := t.embedMatches(dir, pattern)
				if err != nil {
					return nil, fmt.Errorf("%s: embed %q: %w", rel, pattern, err)
				}
				for _, m := range matched {
					if !renewalOutputs[m] {
						files[m] = true
					}
				}
			}
		}
		if sources == 0 {
			return nil, fmt.Errorf("package %s has no Go source", dir)
		}
	}
	out := make([]string, 0, len(files))
	for f := range files {
		out = append(out, f)
	}
	return out, nil
}

// embedPatterns reads the patterns of every go:embed line.
func embedPatterns(src []byte) ([]string, error) {
	var out []string
	for _, line := range strings.Split(string(src), "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "//go:embed")
		if !ok || (rest != "" && rest[0] != ' ' && rest[0] != '\t') {
			continue
		}
		for rest = strings.TrimSpace(rest); rest != ""; rest = strings.TrimSpace(rest) {
			var p string
			if rest[0] == '"' || rest[0] == '`' {
				quoted, err := strconv.QuotedPrefix(rest)
				if err != nil {
					return nil, errors.New("unreadable embed pattern")
				}
				if p, err = strconv.Unquote(quoted); err != nil {
					return nil, errors.New("unreadable embed pattern")
				}
				rest = rest[len(quoted):]
			} else if i := strings.IndexAny(rest, " \t"); i >= 0 {
				p, rest = rest[:i], rest[i:]
			} else {
				p, rest = rest, ""
			}
			out = append(out, p)
		}
	}
	return out, nil
}

// embedMatches resolves one embed pattern of a package directory. A matched
// directory counts with every file below it (a superset of what is embedded).
// A pattern that matches nothing fails.
func (t Tree) embedMatches(dir, pattern string) ([]string, error) {
	pattern = strings.TrimPrefix(pattern, "all:")
	if _, err := cleanRel(pattern); err != nil || pattern == "." {
		return nil, errors.New("invalid pattern")
	}
	matches := []string{dir}
	for _, segment := range strings.Split(pattern, "/") {
		var next []string
		for _, base := range matches {
			full := filepath.Join(t.Root, filepath.FromSlash(base))
			info, err := os.Lstat(full)
			if err != nil {
				return nil, err
			}
			if !info.IsDir() {
				continue // the segment cannot match below it
			}
			entries, err := os.ReadDir(full)
			if err != nil {
				return nil, err
			}
			for _, e := range entries {
				ok, err := path.Match(segment, e.Name())
				if err != nil {
					return nil, err
				}
				if ok {
					next = append(next, base+"/"+e.Name())
				}
			}
		}
		matches = next
	}
	var out []string
	for _, m := range matches {
		info, err := os.Lstat(filepath.Join(t.Root, filepath.FromSlash(m)))
		if err != nil {
			return nil, err
		}
		switch {
		case info.IsDir():
			below, err := t.filesBelow(m)
			if err != nil {
				return nil, err
			}
			out = append(out, below...)
		case info.Mode().IsRegular():
			out = append(out, m)
		default:
			return nil, fmt.Errorf("%s is not a regular file", m)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("matches no file")
	}
	return out, nil
}
