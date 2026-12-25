// SPDX-License-Identifier: AGPL-3.0-only

package chartcrds

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

func refuse(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrRefused, fmt.Sprintf(format, a...))
}

// verify checks the bounds and the pin of one input and returns its digest.
func verify(s Source) (string, error) {
	if len(s.Data) == 0 || len(s.Data) > MaxArchiveBytes {
		return "", refuse("input size %d outside 1..%d", len(s.Data), MaxArchiveBytes)
	}
	sum := sha256.Sum256(s.Data)
	got := "sha256:" + hex.EncodeToString(sum[:])
	if s.SHA256 != got {
		return "", refuse("digest %s does not match the pinned %q", got, s.SHA256)
	}
	return got, nil
}

type budget struct {
	files int
	bytes int64
}

type chartMeta struct {
	Name         string       `yaml:"name"`
	Version      string       `yaml:"version"`
	AppVersion   string       `yaml:"appVersion"`
	Dependencies []dependency `yaml:"dependencies"`
}

type dependency struct {
	Name      string   `yaml:"name"`
	Condition string   `yaml:"condition"`
	Tags      []string `yaml:"tags"`
}

type chart struct {
	meta        chartMeta
	dir         string // "" for the chart itself, "charts/x/" for a subchart
	files       map[string][]byte
	subs        []*chart
	conditional bool
}

// wanted reports whether a file is read into memory; all others only count
// toward the bounds. YAML files anywhere are wanted because a template can
// emit a definition from a file outside crds/.
func wanted(rel string) bool {
	switch {
	case rel == "Chart.yaml", rel == "requirements.yaml":
		return true
	case strings.HasPrefix(rel, "templates/"), strings.HasPrefix(rel, "charts/"):
		return true
	}
	return manifestName(rel)
}

// manifestName is the set of file names helm installs from crds/.
func manifestName(rel string) bool {
	switch path.Ext(rel) {
	case ".yaml", ".yml", ".json":
		return true
	}
	return false
}

func readArchive(raw []byte, dir string, depth int, b *budget) (*chart, error) {
	if depth > MaxSubchartDepth {
		return nil, refuse("charts nested deeper than %d", MaxSubchartDepth)
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, refuse("not a gzip archive")
	}
	tr := tar.NewReader(zr)
	all := map[string][]byte{}
	root := ""
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, refuse("tar: %v", err)
		}
		if b.files++; b.files > MaxFiles {
			return nil, refuse("more than %d entries", MaxFiles)
		}
		switch h.Typeflag {
		case tar.TypeXGlobalHeader, tar.TypeDir:
			continue
		case tar.TypeReg:
		default:
			return nil, refuse("entry %q is not a regular file", h.Name)
		}
		name := h.Name
		if name != path.Clean(name) || path.IsAbs(name) || name == ".." || strings.HasPrefix(name, "../") || strings.ContainsAny(name, "\x00\\") {
			return nil, refuse("unsafe path %q", name)
		}
		if h.Size < 0 || h.Size > MaxUnpackedBytes-b.bytes {
			return nil, refuse("unpacked size beyond %d bytes", MaxUnpackedBytes)
		}
		b.bytes += h.Size
		first, rel, ok := strings.Cut(name, "/")
		if !ok {
			return nil, refuse("file %q outside a chart directory", name)
		}
		if root == "" {
			root = first
		} else if first != root {
			return nil, refuse("more than one top-level directory")
		}
		if _, dup := all[rel]; dup {
			return nil, refuse("duplicate entry %q", name)
		}
		if !wanted(rel) {
			all[rel] = nil
			continue
		}
		// A nested archive is bounded as an archive, not as a parsed file.
		limit := int64(MaxFileBytes)
		if strings.HasPrefix(rel, "charts/") && isArchiveName(rel) {
			limit = MaxArchiveBytes
		}
		if h.Size > limit {
			return nil, refuse("file %q beyond %d bytes", name, limit)
		}
		data, err := io.ReadAll(io.LimitReader(tr, h.Size+1))
		if err != nil || int64(len(data)) != h.Size {
			return nil, refuse("entry %q is truncated", name)
		}
		all[rel] = data
	}
	return buildChart(all, dir, depth, b)
}

func isArchiveName(name string) bool {
	return strings.HasSuffix(name, ".tgz") || strings.HasSuffix(name, ".tar.gz")
}

func parseMeta(files map[string][]byte) (chartMeta, error) {
	raw, ok := files["Chart.yaml"]
	if !ok {
		return chartMeta{}, refuse("Chart.yaml missing")
	}
	var m chartMeta
	if err := yaml.Unmarshal(raw, &m); err != nil {
		return chartMeta{}, refuse("Chart.yaml does not parse")
	}
	if m.Name == "" || m.Version == "" {
		return chartMeta{}, refuse("Chart.yaml has no name or version")
	}
	if len(m.Dependencies) == 0 {
		if req, ok := files["requirements.yaml"]; ok {
			var r struct {
				Dependencies []dependency `yaml:"dependencies"`
			}
			if err := yaml.Unmarshal(req, &r); err != nil {
				return chartMeta{}, refuse("requirements.yaml does not parse")
			}
			m.Dependencies = r.Dependencies
		}
	}
	return m, nil
}

func buildChart(all map[string][]byte, dir string, depth int, b *budget) (*chart, error) {
	meta, err := parseMeta(all)
	if err != nil {
		return nil, err
	}
	c := &chart{meta: meta, dir: dir, files: map[string][]byte{}}
	subDirs := map[string]map[string][]byte{}
	var tgz []string
	for rel, data := range all {
		rest, sub := strings.CutPrefix(rel, "charts/")
		switch {
		case !sub:
			c.files[rel] = data
		case strings.HasPrefix(rest, "_") || strings.HasPrefix(rest, "."):
			// helm does not load these
		default:
			if first, inner, ok := strings.Cut(rest, "/"); ok {
				if subDirs[first] == nil {
					subDirs[first] = map[string][]byte{}
				}
				subDirs[first][inner] = data
			} else if isArchiveName(rest) {
				tgz = append(tgz, rel)
			}
		}
	}
	names := make([]string, 0, len(subDirs))
	for n := range subDirs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		sc, err := buildChart(subDirs[n], dir+"charts/"+n+"/", depth+1, b)
		if err != nil {
			return nil, err
		}
		c.subs = append(c.subs, sc)
	}
	sort.Strings(tgz)
	for _, rel := range tgz {
		sc, err := readArchive(all[rel], dir+rel+"!/", depth+1, b)
		if err != nil {
			return nil, err
		}
		c.subs = append(c.subs, sc)
	}
	for _, sc := range c.subs {
		for _, d := range meta.Dependencies {
			if d.Name == sc.meta.Name && (d.Condition != "" || len(d.Tags) > 0) {
				sc.conditional = true
			}
		}
	}
	return c, nil
}
