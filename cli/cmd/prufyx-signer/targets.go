// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/tufrole"
)

// Bounds of the targets directory.
const (
	indexPath      = tufrole.IndexPath
	maxProjects    = tufrole.MaxProjects
	maxTargetBytes = 1 << 20
	maxTotalBytes  = 7 << 20
)

// The index document, field for field and in the order of the engine's own, so
// that the canonical form below is the one every client demands. A field the
// engine gains and this list lacks is refused, and a test compares the two
// lists.
type index struct {
	Schema                 string       `json:"schema"`
	Revision               string       `json:"revision"`
	Purpose                string       `json:"purpose"`
	EngineCapabilityDigest string       `json:"engineCapabilityDigest"`
	BaseCapabilityDigest   string       `json:"baseCapabilityDigest,omitempty"`
	Projects               []indexEntry `json:"projects"`
	MinClientVersion       string       `json:"minClientVersion,omitempty"`
}

type indexEntry struct {
	Project           string `json:"project"`
	TargetPath        string `json:"targetPath"`
	Revision          string `json:"revision"`
	Length            int64  `json:"length"`
	Digest            string `json:"digest"`
	RuleDigest        string `json:"ruleDigest"`
	EvidenceExpiresAt string `json:"evidenceExpiresAt"`
	Records           bool   `json:"records,omitempty"`
	Catalog           string `json:"catalog,omitempty"`
}

var indexSchemas = map[string]bool{
	"prufyx.io/cncf-knowledge-index/v1": true,
	"prufyx.io/cncf-knowledge-index/v2": true,
	"prufyx.io/cncf-knowledge-index/v3": true,
}

// targetSet is the admitted content of the targets directory.
type targetSet struct {
	files []tufrole.File // the index first
	// evidence is the earliest evidence expiry the index names.
	evidence time.Time
}

// readTargets reads the targets directory and holds it to the index: the
// directory holds the index and exactly the files the index lists, each with the
// listed length and digest, the index revision is number and no project
// revision is above it.
func readTargets(dir string, number int64) (targetSet, error) {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return targetSet{}, errors.New("the targets directory is not a directory")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return targetSet{}, errors.New("the targets directory cannot be opened")
	}
	defer root.Close()
	paths, sizes, err := listTargets(root)
	if err != nil {
		return targetSet{}, err
	}
	// Every size is known and bounded before the first byte is read.
	total := int64(0)
	for _, name := range paths {
		if sizes[name] < 1 || sizes[name] > maxTargetBytes {
			return targetSet{}, fmt.Errorf("target %q is empty or larger than 1 MiB", name)
		}
		total += sizes[name]
	}
	if total > maxTotalBytes {
		return targetSet{}, errors.New("the targets are larger than 7 MiB in all")
	}
	if _, ok := sizes[indexPath]; !ok {
		return targetSet{}, errors.New("the index is missing")
	}
	raws := make(map[string][]byte, len(paths))
	for _, name := range paths {
		raw, err := readExact(root, name, sizes[name])
		if err != nil {
			return targetSet{}, fmt.Errorf("target %q cannot be read", name)
		}
		raws[name] = raw
	}
	return admit(raws, number)
}

// listTargets walks the fixed layout. Anything that is not one of its
// directories, or a regular file at one of its places, is refused.
func listTargets(root *os.Root) ([]string, map[string]int64, error) {
	var paths []string
	sizes := map[string]int64{}
	add := func(name string, mode fs.FileMode, size int64) error {
		if !mode.IsRegular() {
			return fmt.Errorf("%q is not a regular file", name)
		}
		paths = append(paths, name)
		sizes[name] = size
		return nil
	}
	top, err := readDir(root, ".", 1)
	if err != nil {
		return nil, nil, err
	}
	if len(top) != 1 || top[0].Name() != "knowledge" || !top[0].IsDir() {
		return nil, nil, errors.New("the targets directory must hold exactly the directory knowledge")
	}
	catalogs, err := readDir(root, "knowledge", 2)
	if err != nil {
		return nil, nil, err
	}
	for _, catalog := range catalogs {
		name := "knowledge/" + catalog.Name()
		if (catalog.Name() != "cncf" && catalog.Name() != "community") || !catalog.IsDir() {
			return nil, nil, fmt.Errorf("unexpected entry %q", name)
		}
		members, err := readDir(root, name, 2)
		if err != nil {
			return nil, nil, err
		}
		for _, member := range members {
			memberName := name + "/" + member.Name()
			if memberName == indexPath {
				info, err := root.Lstat(memberName)
				if err != nil {
					return nil, nil, fmt.Errorf("%q cannot be read", memberName)
				}
				if err := add(memberName, info.Mode(), info.Size()); err != nil {
					return nil, nil, err
				}
				continue
			}
			if member.Name() != "projects" || !member.IsDir() {
				return nil, nil, fmt.Errorf("unexpected entry %q", memberName)
			}
			projects, err := readDir(root, memberName, maxProjects)
			if err != nil {
				return nil, nil, err
			}
			for _, project := range projects {
				file := memberName + "/" + project.Name()
				if _, _, ok := tufrole.ProjectPath(file); !ok {
					return nil, nil, fmt.Errorf("%q is not a project target path", file)
				}
				info, err := root.Lstat(file)
				if err != nil {
					return nil, nil, fmt.Errorf("%q cannot be read", file)
				}
				if err := add(file, info.Mode(), info.Size()); err != nil {
					return nil, nil, err
				}
				if len(paths) > maxProjects+1 {
					return nil, nil, errors.New("more than 1024 project targets")
				}
			}
		}
	}
	return paths, sizes, nil
}

// readDir lists a directory of at most limit entries.
func readDir(root *os.Root, name string, limit int) ([]fs.DirEntry, error) {
	info, err := root.Lstat(name)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("%q is not a directory", name)
	}
	dir, err := root.Open(name)
	if err != nil {
		return nil, fmt.Errorf("%q cannot be opened", name)
	}
	defer dir.Close()
	entries, err := dir.ReadDir(limit + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%q cannot be listed", name)
	}
	if len(entries) > limit {
		return nil, fmt.Errorf("%q holds more than %d entries", name, limit)
	}
	return entries, nil
}

func readExact(root *os.Root, name string, size int64) ([]byte, error) {
	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, size+1))
	if err != nil || int64(len(raw)) != size {
		return nil, errors.New("size changed")
	}
	return raw, nil
}

// admit holds the files to the index, both ways.
func admit(raws map[string][]byte, number int64) (targetSet, error) {
	raw := raws[indexPath]
	var document index
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&document) != nil {
		return targetSet{}, errors.New("the index does not parse")
	}
	// The canonical form rules out a repeated or differently spelled key, so
	// the revisions read here are the ones a client reads.
	canonical, err := json.Marshal(document)
	if err != nil || !bytes.Equal(canonical, raw) {
		return targetSet{}, errors.New("the index is not in canonical form")
	}
	if !indexSchemas[document.Schema] {
		return targetSet{}, errors.New("unknown index schema")
	}
	if document.Purpose != "operator_provided" {
		return targetSet{}, errors.New("the index is not for publication")
	}
	if document.Revision != strconv.FormatInt(number, 10) {
		return targetSet{}, fmt.Errorf("the index revision is not %d", number)
	}
	if len(document.Projects) < 1 || len(document.Projects) > maxProjects {
		return targetSet{}, errors.New("the index must list 1 to 1024 projects")
	}
	if len(raws) != len(document.Projects)+1 {
		return targetSet{}, errors.New("the project files differ from the index")
	}
	set := targetSet{files: []tufrole.File{{Path: indexPath, Raw: raw}}}
	for i, entry := range document.Projects {
		if i > 0 && document.Projects[i-1].Project >= entry.Project {
			return targetSet{}, errors.New("the index projects are not sorted and unique")
		}
		slug, community, ok := tufrole.ProjectPath(entry.TargetPath)
		catalog := ""
		if community {
			catalog = "community"
		}
		if !ok || slug != entry.Project || entry.Catalog != catalog {
			return targetSet{}, fmt.Errorf("index entry %d: project, catalog and target path disagree", i)
		}
		revision, err := strconv.ParseInt(entry.Revision, 10, 64)
		if err != nil || !tufrole.ValidVersion(revision) || strconv.FormatInt(revision, 10) != entry.Revision {
			return targetSet{}, fmt.Errorf("index entry %d: the revision is not a positive integer", i)
		}
		if revision > number {
			return targetSet{}, fmt.Errorf("index entry %d: the revision is above %d", i, number)
		}
		file, ok := raws[entry.TargetPath]
		if !ok {
			return targetSet{}, fmt.Errorf("index entry %d: no file for it", i)
		}
		if entry.Length != int64(len(file)) || entry.Digest != tufrole.Digest(file) {
			return targetSet{}, fmt.Errorf("index entry %d: length or digest differs from the file", i)
		}
		expires, err := tufrole.ParseUTC(entry.EvidenceExpiresAt)
		if err != nil {
			return targetSet{}, fmt.Errorf("index entry %d: unreadable evidence expiry", i)
		}
		if set.evidence.IsZero() || expires.Before(set.evidence) {
			set.evidence = expires
		}
		set.files = append(set.files, tufrole.File{Path: entry.TargetPath, Raw: file})
	}
	return set, nil
}
