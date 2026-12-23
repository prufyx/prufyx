// SPDX-License-Identifier: AGPL-3.0-only

package projectfile

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/validation"
)

// The check reads a working tree and nothing else: no program is started and
// nothing is sent. Every entry is reached one path element at a time from the
// folder's descriptor, and no symbolic link is followed, so a named path
// cannot leave the folder.

const (
	// MaxTagsBytes bounds the output of git tag.
	MaxTagsBytes = 1 << 20

	maxListed  = 100000
	maxWalked  = 20000
	maxLevels  = 16
	maxTagEcho = 120
)

// Result is what an accepted file points at in one folder.
type Result struct {
	File     File
	Products []Places
	// Tags is nil when no tag list was given.
	Tags *Tags
}

// Places is what was found for one product.
type Places struct {
	Product     Product
	Definitions []Definitions
}

// Definitions is one named definitions path.
type Definitions struct {
	Path string
	// Files counts the YAML and JSON files at the path.
	Files int
}

// Tags says where every tag of a list belongs.
type Tags struct {
	Products []ProductTags
	// Other counts the tags that otherTags calls no release.
	Other     int
	Placed    int
	NotPlaced []string
}

// ProductTags counts the tags of one product.
type ProductTags struct {
	Name string
	// Releases are final releases; Suffixed tags carry something after the
	// version and are not read as final releases; Chart tags are those of a
	// chart in this repository that no product claims.
	Releases, Suffixed, Chart int
}

// Check reads FileName in dir and looks up the places it names. tagsPath, when
// not "", is a file with the output of git tag.
func Check(dir, tagsPath string) (Result, error) {
	folder, err := openFolder(dir)
	if err != nil {
		return Result{}, err
	}
	raw, err := folder.projectFile()
	if err != nil {
		return Result{}, err
	}
	file, err := Parse(raw)
	if err != nil {
		return Result{}, err
	}
	result := Result{File: file}
	for i, product := range file.Products {
		places := Places{Product: product}
		path := fmt.Sprintf("products[%d]", i)
		for j, named := range product.Definitions {
			files, err := folder.definitions(named)
			if err != nil {
				return Result{}, at(err, product.definitionLines[j], fmt.Sprintf("%s.definitions[%d].path", path, j))
			}
			places.Definitions = append(places.Definitions, Definitions{Path: named, Files: files})
		}
		if chart := product.Chart; chart != nil && chart.Repository == "" {
			if err := folder.regular(chart.Path + "/Chart.yaml"); err != nil {
				return Result{}, at(err, chart.pathLine, path+".chart.path")
			}
		}
		if product.Changelog != "" {
			if err := folder.regular(product.Changelog); err != nil {
				return Result{}, at(err, product.changelogLine, path+".changelog")
			}
		}
		result.Products = append(result.Products, places)
	}
	if tagsPath != "" {
		tags, err := readTags(tagsPath)
		if err != nil {
			return Result{}, err
		}
		placed := place(file, tags)
		if len(placed.NotPlaced) > 0 {
			refused := refuse(TagNotPlaced, 0, "", fmt.Sprintf("%d of %d tags belong to no product and are not covered by otherTags", len(placed.NotPlaced), len(tags)))
			refused.Tags = placed.NotPlaced
			return Result{}, refused
		}
		result.Tags = &placed
	}
	return result, nil
}

// The reasons a path is not usable.
var (
	errAbsent  = errors.New("not found (names are compared exactly, letter case included)")
	errKind    = errors.New("not the kind of entry that is needed")
	errNested  = errors.New("inside a submodule or another repository, whose files this one does not hold")
	errLink    = errors.New("a symbolic link is not followed")
	errTooMany = errors.New("too many entries or too deep")
	errNoFiles = errors.New("holds no YAML or JSON file")
)

// at turns a path reason into the refusal of a field.
func at(err error, line int, field string) error {
	switch {
	case errors.Is(err, errLink), errors.Is(err, errTooMany):
		return refuse(ValueNotAllowed, line, field, err.Error())
	case errors.Is(err, errAbsent), errors.Is(err, errKind), errors.Is(err, errNested), errors.Is(err, errNoFiles):
		return refuse(PathNotFound, line, field, err.Error())
	}
	return refuse(PathNotFound, line, field, "cannot be read")
}

type folder struct{ path string }

func openFolder(dir string) (folder, error) {
	failed := refuse(PathNotFound, 0, "", "the folder cannot be opened")
	if dir == "" {
		return folder{}, failed
	}
	// The folder itself is the caller's choice, so links on the way to it are
	// resolved; nothing below it is.
	abs, err := filepath.Abs(dir)
	if err != nil {
		return folder{}, failed
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return folder{}, failed
	}
	f := folder{resolved}
	root, err := f.root()
	if err != nil {
		if errors.Is(err, validation.ErrUnsupportedPlatform) {
			return folder{}, refuse(PathNotFound, 0, "", "this check is not supported on this platform")
		}
		return folder{}, failed
	}
	_ = root.Close()
	return f, nil
}

func (f folder) root() (*os.File, error) { return validation.OpenInputDirectory(f.path) }

// listNames returns the names in dir.
func listNames(dir *os.File) (map[string]bool, error) {
	names := map[string]bool{}
	for {
		batch, err := dir.Readdirnames(1024)
		for _, name := range batch {
			names[name] = true
		}
		if len(names) > maxListed {
			return nil, errTooMany
		}
		if errors.Is(err, io.EOF) {
			return names, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// open walks the elements of relative and returns the open parent of the last
// one, its name and its kind.
func (f folder) open(relative string) (*os.File, string, validation.EntryKind, error) {
	current, err := f.root()
	if err != nil {
		return nil, "", validation.EntryOther, err
	}
	fail := func(err error) (*os.File, string, validation.EntryKind, error) {
		_ = current.Close()
		return nil, "", validation.EntryOther, err
	}
	segments := strings.Split(relative, "/")
	for i, segment := range segments {
		names, err := listNames(current)
		if err != nil {
			return fail(err)
		}
		if i > 0 && names[".git"] {
			return fail(errNested)
		}
		if !names[segment] {
			return fail(errAbsent)
		}
		kind, err := validation.StatEntry(current, segment)
		if err != nil {
			return fail(err)
		}
		if kind == validation.EntrySymlink {
			return fail(errLink)
		}
		if i == len(segments)-1 {
			return current, segment, kind, nil
		}
		if kind != validation.EntryDirectory {
			return fail(errKind)
		}
		next, err := validation.OpenEntryDirectory(current, segment)
		if err != nil {
			return fail(err)
		}
		_ = current.Close()
		current = next
	}
	return fail(errAbsent)
}

// regular requires a regular file at relative.
func (f folder) regular(relative string) error {
	parent, _, kind, err := f.open(relative)
	if err != nil {
		return err
	}
	_ = parent.Close()
	if kind != validation.EntryRegular {
		return errKind
	}
	return nil
}

func definitionName(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".yaml", ".yml", ".json":
		return true
	}
	return false
}

// definitions counts the YAML and JSON files at relative.
func (f folder) definitions(relative string) (int, error) {
	parent, name, kind, err := f.open(relative)
	if err != nil {
		return 0, err
	}
	defer parent.Close()
	switch kind {
	case validation.EntryRegular:
		if !definitionName(name) {
			return 0, errNoFiles
		}
		return 1, nil
	case validation.EntryDirectory:
		dir, err := validation.OpenEntryDirectory(parent, name)
		if err != nil {
			return 0, err
		}
		defer dir.Close()
		budget := maxWalked
		files, err := walk(dir, 0, &budget)
		if err == nil && files == 0 {
			err = errNoFiles
		}
		return files, err
	}
	return 0, errKind
}

func walk(dir *os.File, level int, budget *int) (int, error) {
	if level > maxLevels {
		return 0, errTooMany
	}
	names, err := listNames(dir)
	if err != nil {
		return 0, err
	}
	if names[".git"] {
		return 0, errNested
	}
	if *budget -= len(names); *budget < 0 {
		return 0, errTooMany
	}
	files := 0
	// In name order, so that one folder always gives one refusal.
	for _, name := range slices.Sorted(maps.Keys(names)) {
		kind, err := validation.StatEntry(dir, name)
		if err != nil {
			return 0, err
		}
		switch kind {
		case validation.EntrySymlink:
			// Reported for the whole path: what it stands for is not known.
			return 0, errLink
		case validation.EntryRegular:
			if definitionName(name) {
				files++
			}
		case validation.EntryDirectory:
			sub, err := validation.OpenEntryDirectory(dir, name)
			if err != nil {
				return 0, err
			}
			below, err := walk(sub, level+1, budget)
			_ = sub.Close()
			if err != nil {
				return 0, err
			}
			files += below
		}
	}
	return files, nil
}

// projectFile returns at most MaxBytes+1 bytes of FileName.
func (f folder) projectFile() ([]byte, error) {
	parent, name, kind, err := f.open(FileName)
	switch {
	case errors.Is(err, errAbsent):
		return nil, f.noFile()
	case errors.Is(err, errLink):
		return nil, refuse(ValueNotAllowed, 0, "", FileName+" is a symbolic link, which is not followed")
	case err != nil:
		return nil, refuse(PathNotFound, 0, "", FileName+" cannot be read")
	}
	defer parent.Close()
	if kind != validation.EntryRegular {
		return nil, refuse(ValueNotAllowed, 0, "", FileName+" is not a regular file")
	}
	file, err := validation.OpenEntryFile(parent, name)
	if err != nil {
		return nil, refuse(PathNotFound, 0, "", FileName+" cannot be read")
	}
	defer file.Close()
	return readRegular(file, MaxBytes)
}

// noFile names the right file when a wrongly named one is there. That one is
// not opened: it may be a user's scan configuration.
func (f folder) noFile() error {
	detail := "no project file found"
	if root, err := f.root(); err == nil {
		names, err := listNames(root)
		_ = root.Close()
		if err == nil && (names[scanConfigName] || names[".prufyx.yaml"]) {
			detail += "; its name is " + FileName
		}
	}
	return refuse(PathNotFound, 0, "", detail+" ("+FileName+" in the root of the repository)")
}

// readRegular reads at most max+1 bytes of an open regular file.
func readRegular(file *os.File, max int) ([]byte, error) {
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, refuse(ValueNotAllowed, 0, "", "not a regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(file, int64(max)+1))
	if err != nil {
		return nil, refuse(PathNotFound, 0, "", "the file cannot be read")
	}
	return raw, nil
}

func readTags(path string) ([]string, error) {
	file, err := validation.OpenInputRegularFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, refuse(PathNotFound, 0, "--tags", "not found")
	}
	if err != nil {
		return nil, refuse(ValueNotAllowed, 0, "--tags", "must be a regular file, reached without symbolic links")
	}
	defer file.Close()
	raw, err := readRegular(file, MaxTagsBytes)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxTagsBytes {
		return nil, refuse(FileTooLarge, 0, "--tags", fmt.Sprintf("more than %d bytes", MaxTagsBytes))
	}
	var tags []string
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if tag := strings.TrimSuffix(string(line), "\r"); tag != "" {
			tags = append(tags, tag)
		}
	}
	if len(tags) == 0 {
		return nil, refuse(ValueNotAllowed, 0, "--tags", "the file lists no tag")
	}
	return tags, nil
}

var (
	printableTag = regexp.MustCompile(`^[!-~]+$`)
	finalVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	suffixed     = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)[-+][A-Za-z0-9.+-]+$`)
	// endsInVersion marks a tag that otherTags may never take, whatever the
	// file declares.
	endsInVersion = regexp.MustCompile(`[0-9]+\.[0-9]+\.[0-9]+(\+[A-Za-z0-9.-]*)?$`)
)

// matching returns the indexes of the prefixes after which tag has form.
func matching(tag string, prefixes []*string, form *regexp.Regexp) []int {
	var found []int
	for i, prefix := range prefixes {
		if prefix == nil {
			continue
		}
		if rest, ok := strings.CutPrefix(tag, *prefix); ok && form.MatchString(rest) {
			found = append(found, i)
		}
	}
	return found
}

func place(file File, tags []string) Tags {
	out := Tags{}
	products := make([]*string, len(file.Products))
	charts := make([]*string, len(file.Products))
	for i := range file.Products {
		product := &file.Products[i]
		out.Products = append(out.Products, ProductTags{Name: product.Name})
		products[i] = &product.TagPrefix
		if product.Chart != nil && product.Chart.Repository == "" {
			charts[i] = product.Chart.TagPrefix
		}
	}
	for n, tag := range tags {
		if len(tag) > maxTagEcho || !printableTag.MatchString(tag) {
			out.NotPlaced = append(out.NotPlaced, fmt.Sprintf("(unprintable-tag-on-line-%d-of-the-list)", n+1))
			continue
		}
		if found := matching(tag, products, finalVersion); len(found) > 0 {
			if len(found) > 1 {
				out.NotPlaced = append(out.NotPlaced, tag)
				continue
			}
			out.Products[found[0]].Releases++
		} else if found := matching(tag, products, suffixed); len(found) == 1 {
			out.Products[found[0]].Suffixed++
		} else if found := append(matching(tag, charts, finalVersion), matching(tag, charts, suffixed)...); len(found) > 0 {
			out.Products[found[0]].Chart++
		} else if isOther(tag, file.OtherTags) {
			out.Other++
		} else {
			out.NotPlaced = append(out.NotPlaced, tag)
			continue
		}
		out.Placed++
	}
	return out
}

func isOther(tag string, others []string) bool {
	if endsInVersion.MatchString(tag) {
		return false
	}
	for _, other := range others {
		if strings.HasPrefix(tag, other) {
			return true
		}
	}
	return false
}
