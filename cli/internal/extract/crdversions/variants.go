// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"reflect"
	"slices"
	"sort"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// Other sets of the listed definitions. A repository may keep, beside the
// listed set, a second one that adds versions to it: a directory of
// manifests (classifyVariantDirs) or a jsonnet library that imports the
// definitions (classifyWrappers). The listed set stays the one rules are
// derived from. An accepted second set no longer blocks, and it limits what
// is claimed: a version it still serves at the later line is not forbidden
// (retainedByVariant), and a version it serves at the earlier line and not
// throughout the later one keeps the pair unattested (variantLosses). Every
// condition that fails leaves the finding as it was. Off unless the
// extractor's otherSets is set.

// Classes and reasons of the accepted second sets.
const (
	// ClassVariant: a definition of a default-excluded directory that only
	// adds versions to the listed one (classifyVariantDirs).
	ClassVariant = "additive-variant"
	// ClassImportWrapper: a jsonnet library that only imports definition
	// files (classifyWrappers).
	ClassImportWrapper = "import-wrapper"

	ReasonVariant       = "additive-variant"
	ReasonImportWrapper = "import-wrapper"

	// reasonPlainCopy is the reason of a copy of listed definitions read as
	// plain v1 manifests.
	reasonPlainCopy = ReasonV1 + "-same-serving"
)

// VariantRecord is the evidence of one accepted second set at one release.
type VariantRecord struct {
	// Key names the set across releases: a directory ending in "/", or the
	// wrapper's path.
	Key string `json:"key"`
	// Files are every file read for the set, by path.
	Files []VariantFile `json:"files"`
	// Served are the members the set serves; Extra those of them the listed
	// set does not serve.
	Served []string `json:"served"`
	Extra  []string `json:"extra"`
	// Compared are the listed files the set was compared with.
	Compared []string `json:"compared"`
}

// VariantFile is one file of a second set.
type VariantFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// ReleaseVariants are the second sets of one release of a pair.
type ReleaseVariants struct {
	Tag      string          `json:"tag"`
	Commit   string          `json:"commit"`
	Variants []VariantRecord `json:"variants"`
}

type setBuilder struct {
	r      extract.PinnedReader
	repo   extract.RepoRef
	commit string
	inv    *Inventory
	listed map[string]*CRD

	files    map[string]string
	served   map[string]bool
	compared map[string]bool
}

func (b setBuilder) start() *setBuilder {
	b.files, b.served, b.compared = map[string]string{}, map[string]bool{}, map[string]bool{}
	return &b
}

func (b *setBuilder) read(p string) ([]byte, error) {
	data, err := b.r.Read(b.repo, b.commit, p)
	if err != nil {
		return nil, fmt.Errorf("scan reading %s at %s: %w", p, b.commit, err)
	}
	sum := sha256.Sum256(data)
	b.files[p] = "sha256:" + hex.EncodeToString(sum[:])
	return data, nil
}

func (b *setBuilder) serve(c *CRD, versions []CRDVersion) {
	for _, v := range versions {
		if v.Served {
			b.served[member(c.Group, v.Name, c.Kind)] = true
		}
	}
}

func (b *setBuilder) record(key string) VariantRecord {
	listed := map[string]bool{}
	for _, c := range b.inv.CRDs {
		for _, v := range c.Versions {
			if v.Served {
				listed[member(c.Group, v.Name, c.Kind)] = true
			}
		}
	}
	rec := VariantRecord{Key: key, Files: []VariantFile{}, Served: sortedSet(b.served), Extra: []string{}, Compared: sortedSet(b.compared)}
	for _, m := range rec.Served {
		if !listed[m] {
			rec.Extra = append(rec.Extra, m)
		}
	}
	for _, p := range sortedPaths(b.files) {
		rec.Files = append(rec.Files, VariantFile{Path: p, SHA256: b.files[p]})
	}
	return rec
}

// classifyOtherSets accepts the second sets of one release.
func (x *Extractor) classifyOtherSets(r extract.PinnedReader, repo extract.RepoRef, commit string, blobs []extract.TreeEntry, inv *Inventory, rec *ScanRecord) error {
	if inv == nil || !rec.Complete {
		return nil
	}
	b := setBuilder{r: r, repo: repo, commit: commit, inv: inv, listed: map[string]*CRD{}}
	for i := range inv.CRDs {
		b.listed[inv.CRDs[i].Name] = &inv.CRDs[i]
	}
	if err := classifyVariantDirs(b, blobs, rec); err != nil {
		return err
	}
	if err := classifyWrappers(b, blobs, rec); err != nil {
		return err
	}
	sort.Slice(rec.Variants, func(i, j int) bool { return rec.Variants[i].Key < rec.Variants[j].Key })
	return nil
}

// classifyVariantDirs takes each default-excluded directory that holds a
// conflicting definition. It is a variant only when it has no
// subdirectory, every data file of it is a plain v1 manifest of
// definitions, every one of those is listed, with the same group, names and
// scope, each listed version has the same served and storage flags, and the
// rest are additions.
func classifyVariantDirs(b setBuilder, blobs []extract.TreeEntry, rec *ScanRecord) error {
	dirs := map[string]bool{}
	for _, f := range rec.Findings {
		if f.Class == ClassConflict && strings.HasPrefix(f.Location, "default: ") && path.Dir(f.Path) != "." {
			dirs[path.Dir(f.Path)] = true
		}
	}
	for _, dir := range sortedPaths(dirs) {
		prefix := dir + "/"
		conflicts := map[string]int{}
		refused := false
		for i, f := range rec.Findings {
			if !strings.HasPrefix(f.Path, prefix) {
				continue
			}
			if f.Class != ClassConflict || f.Reason != ReasonV1+"-"+ClassConflict || !strings.HasPrefix(f.Location, "default: ") || f.nested {
				refused = true
			}
			conflicts[f.Path] = i
		}
		copies := map[string]bool{}
		for _, c := range rec.CopyRecords {
			if c.Reason == reasonPlainCopy {
				copies[c.Path] = true
			}
		}
		set := b.start()
		names := map[string]bool{}
		for _, e := range blobs {
			if refused {
				break
			}
			if !strings.HasPrefix(e.Path, prefix) {
				continue
			}
			kind := fileKind(e.Path, place{})
			switch {
			case strings.Contains(strings.TrimPrefix(e.Path, prefix), "/") || e.Mode == "120000":
				refused = true
			case kind == kindNone:
			case kind != kindData:
				refused = true
			default:
				if _, conflict := conflicts[e.Path]; !conflict && !copies[e.Path] {
					refused = true
					break
				}
				ok, err := set.addManifest(e.Path, names)
				if err != nil {
					return err
				}
				refused = !ok
			}
		}
		if refused {
			continue
		}
		record := set.record(prefix)
		for _, i := range conflicts {
			f := &rec.Findings[i]
			f.Class, f.Reason = ClassVariant, ReasonVariant
			f.Detail = "the directory only adds versions to the listed definitions: " + f.Detail
		}
		rec.Variants = append(rec.Variants, record)
	}
	return nil
}

// addManifest checks one manifest of a variant directory and adds what it
// serves; false refuses the directory.
func (b *setBuilder) addManifest(p string, names map[string]bool) (bool, error) {
	data, err := b.read(p)
	if err != nil {
		return false, err
	}
	_, crds, values, err := parseValues(fileWord, data)
	if err != nil || len(crds) == 0 || len(crds) != len(values) || holdsMore(data, len(crds)) {
		return false, nil
	}
	for i := range crds {
		c := &crds[i]
		known := b.listed[c.Name]
		if known == nil || names[c.Name] || known.Repo != "" || known.SourceAPIVersion != "" || c.SourceAPIVersion != "" {
			return false, nil
		}
		names[c.Name] = true
		same, err := b.sameIdentity(values[i], known)
		if err != nil || !same {
			return false, err
		}
		have := map[string]CRDVersion{}
		for _, v := range c.Versions {
			have[v.Name] = v
		}
		for _, v := range known.Versions {
			if w, ok := have[v.Name]; !ok || w.Served != v.Served || w.Storage != v.Storage {
				return false, nil
			}
		}
		b.serve(c, c.Versions)
	}
	return true, nil
}

// sameIdentity compares group, names and scope of a definition document
// with those of the listed file, as written.
func (b *setBuilder) sameIdentity(doc any, known *CRD) (bool, error) {
	data, err := b.r.Read(b.repo, b.commit, known.Path)
	if err != nil {
		return false, fmt.Errorf("scan reading %s at %s: %w", known.Path, b.commit, err)
	}
	_, values, err := decodeStrict(data)
	if err != nil || known.Document < 1 || known.Document > len(values) {
		return false, nil
	}
	a, aok := doc.(map[string]any)
	l, lok := values[known.Document-1].(map[string]any)
	if !aok || !lok {
		return false, nil
	}
	for _, k := range []string{"group", "names", "scope"} {
		if !reflect.DeepEqual(mapping(a, "spec")[k], mapping(l, "spec")[k]) {
			return false, nil
		}
	}
	b.compared[known.Path] = true
	return true, nil
}

// classifyWrappers takes each jsonnet source of the open tree that names the
// kind. It is a wrapper only when importWrapper reads it, every imported
// definition file is a copy of the listed paths at this release, and every
// added fragment is a literal that appends new, unstored versions to the one
// definition of its base.
func classifyWrappers(b setBuilder, blobs []extract.TreeEntry, rec *ScanRecord) error {
	regular := map[string]bool{}
	for _, e := range blobs {
		if e.Mode != "120000" {
			regular[e.Path] = true
		}
	}
	copies := map[string][]string{}
	for _, c := range rec.CopyRecords {
		if c.Location == "" && c.Reason == reasonPlainCopy {
			copies[c.Path] = c.Definitions
		}
	}
	for i := range rec.Findings {
		f := &rec.Findings[i]
		ext := path.Ext(f.Path)
		if f.Class != ClassUnsupported || f.Reason != ReasonSourceTemplate || f.Location != "" || ext != ".libsonnet" && ext != ".jsonnet" || !regular[f.Path] {
			continue
		}
		set := b.start()
		data, err := set.read(f.Path)
		if err != nil {
			return err
		}
		fields, err := importWrapper(data)
		if err != nil {
			f.Detail += "; not an import wrapper: " + err.Error()
			continue
		}
		var names []string
		why := ""
		for _, w := range fields {
			base := path.Join(path.Dir(f.Path), w.base)
			defined := copies[base]
			if len(defined) == 0 {
				why = w.base + " is not a copy of the listed paths"
				break
			}
			bdata, err := set.read(base)
			if err != nil {
				return err
			}
			// The scan reads data files as YAML; an import evaluates them
			// as jsonnet. Only JSON says the same to both.
			if !json.Valid(bdata) {
				why = w.base + " is not JSON"
				break
			}
			for _, n := range defined {
				c := b.listed[n]
				if c == nil {
					why = n + " is not listed"
					break
				}
				set.serve(c, c.Versions)
				set.compared[c.Path] = true
				names = append(names, n)
			}
			if why != "" || w.fragment == "" {
				continue
			}
			g := path.Join(path.Dir(f.Path), w.fragment)
			if len(defined) != 1 || !regular[g] {
				why = w.fragment + " cannot be joined with its base"
				break
			}
			gdata, err := set.read(g)
			if err != nil {
				return err
			}
			added, err := versionsFragment(gdata)
			if err != nil {
				why = w.fragment + ": " + err.Error()
				break
			}
			c := b.listed[defined[0]]
			if slices.ContainsFunc(added, func(v CRDVersion) bool {
				return slices.ContainsFunc(c.Versions, func(l CRDVersion) bool { return l.Name == v.Name })
			}) {
				why = w.fragment + " adds a version the base has"
				break
			}
			set.serve(c, added)
		}
		if why != "" {
			f.Detail += "; not an import wrapper: " + why
			continue
		}
		sort.Strings(names)
		f.Class, f.Reason = ClassImportWrapper, ReasonImportWrapper
		f.CRDs, f.Served = slices.Compact(names), sortedSet(set.served)
		f.Detail = "a jsonnet source that names the kind only in fields that import copies of the listed definitions, with versions some may add; the rest of the source is not evaluated"
		rec.Variants = append(rec.Variants, set.record(f.Path))
	}
	return nil
}

func variantsOf(s *tagState) map[string]VariantRecord {
	out := map[string]VariantRecord{}
	if s.scan != nil {
		for _, v := range s.scan.Variants {
			out[v.Key] = v
		}
	}
	return out
}

// retainedByVariant withholds a pair whose rules would forbid a version a
// second set still serves at a later release.
func retainedByVariant(removals []Removal, to []*tagState) error {
	for _, rm := range removals {
		for _, st := range to {
			if st.scan == nil {
				continue
			}
			for _, v := range st.scan.Variants {
				if slices.Contains(v.Served, rm.Member) {
					return problemf("at %s: %s still serves %s, which the listed paths no longer do", st.tag.Name, v.Key, rm.Member)
				}
			}
		}
	}
	return nil
}

// maxVariantLosses bounds the losses named in the reasons.
const maxVariantLosses = 8

// variantLosses names why the second sets keep a pair unattested: a set that
// is not read at every release of both lines, or a member a set serves at
// the earlier line and not at every release of the later one.
func variantLosses(from, to []*tagState) []string {
	found := map[string]bool{}
	all := append(append([]*tagState{}, from...), to...)
	keys := map[string]bool{}
	for _, st := range all {
		for k := range variantsOf(st) {
			keys[k] = true
		}
	}
	for _, st := range all {
		have := variantsOf(st)
		for k := range keys {
			if _, ok := have[k]; !ok {
				found[fmt.Sprintf("the second set %s is not accepted at %s", k, st.tag.Name)] = true
			}
		}
	}
	for _, earlier := range from {
		for k, v := range variantsOf(earlier) {
			for _, later := range to {
				w := variantsOf(later)[k]
				for _, m := range v.Served {
					if !slices.Contains(w.Served, m) {
						found[fmt.Sprintf("the second set %s serves %s at %s and not at %s", k, m, earlier.tag.Name, later.tag.Name)] = true
					}
				}
			}
		}
	}
	out := sortedSet(found)
	if len(out) > maxVariantLosses {
		out = append(out[:maxVariantLosses:maxVariantLosses], fmt.Sprintf("and %d more about second sets", len(out)-maxVariantLosses))
	}
	return out
}

// releaseVariants records the second sets of every release read.
func releaseVariants(states []*tagState) []ReleaseVariants {
	var out []ReleaseVariants
	for _, st := range states {
		if st.scan != nil && len(st.scan.Variants) > 0 {
			out = append(out, ReleaseVariants{Tag: st.tag.Name, Commit: st.tag.Commit, Variants: st.scan.Variants})
		}
	}
	return out
}
