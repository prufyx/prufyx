// SPDX-License-Identifier: AGPL-3.0-only

package chartapisurface

import "strings"

// Unpacked is one chart of an archive: the root or a subchart.
type Unpacked struct {
	// Dir is "" for the root and ends in "/" for a subchart.
	Dir string
	// Conditional is true for a subchart that it, or a chart above it, is
	// declared with a condition or tags.
	Conditional bool
	// Missing are the declared dependencies the archive does not hold.
	Missing []string
	// Files maps the chart-relative path to the bytes of Chart.yaml and of
	// the files under crds/ and templates/.
	Files map[string][]byte
}

// Unpack reads one chart archive under the bounds and refusals of Read and
// returns its charts, the root first. Nothing is rendered.
func Unpack(raw []byte) ([]Unpacked, error) {
	if len(raw) == 0 || len(raw) > MaxArchiveBytes {
		return nil, refuse("archive size %d outside 1..%d", len(raw), MaxArchiveBytes)
	}
	root, err := readArchive(raw, "", 0, &budget{})
	if err != nil {
		return nil, err
	}
	var out []Unpacked
	var walk func(c *chart, conditional bool)
	walk = func(c *chart, conditional bool) {
		u := Unpacked{Dir: c.dir, Conditional: conditional || c.conditional, Files: map[string][]byte{}}
		for _, d := range c.meta.Dependencies {
			found := false
			for _, s := range c.subs {
				found = found || s.meta.Name == d.Name
			}
			if !found {
				u.Missing = append(u.Missing, d.Name)
			}
		}
		for rel, data := range c.files {
			if rel == "Chart.yaml" || strings.HasPrefix(rel, "crds/") || strings.HasPrefix(rel, "templates/") {
				u.Files[rel] = data
			}
		}
		out = append(out, u)
		for _, s := range c.subs {
			walk(s, u.Conditional)
		}
	}
	walk(root, false)
	return out, nil
}
