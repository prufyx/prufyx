// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

// The class table of content-bound approvals (condition 13, 20, 21). The
// class of a path is decided here, from the layout and the batch's slugs, and
// never by the signer: a signed class is compared with this table's and a
// path that has no row refuses.
//
//	envelope file Dir/cb-<change digest>.json   the one path outside the change
//	target-<slug>.json of a batch slug          owned, a file
//	<slug>.tags of a batch slug                 owned, a file
//	the table                                   entries: row:<slug>, reserved:<group>
//	the additions file                          entries: addition:<slug> (batch slugs)
//	pack, attestation, inventory, the two docs  derived: not in the list, equal to
//	tables, README blocks and preview, counts   their regeneration from the head
//	recipe files, everything else               refused
//
// An entry of a shared file is bound per entry, not per file: unrelated rows
// moving on main do not stale it. A row's base digest also binds the sorted
// (slug, kinds) of every other row that lists a group of it on main, so a
// neighbour that moves is stale (the meaning of a row depends on who else
// lists its groups).

// contentDerivedPaths are the paths whose bytes follow from the head's data:
// the base's code regenerates them, and they are never members of the signed
// list.
func (st *onboardingState) contentDerivedPaths() map[string]bool {
	ol := st.layout.Onboarding
	out := map[string]bool{}
	for _, spec := range st.layout.Packs {
		if spec.Name == ol.Pack {
			out[spec.Path], out[spec.AttestationPath] = true, true
		}
	}
	for _, g := range st.layout.Generated {
		out[g.JSONPath], out[g.MarkdownPath] = true, true
	}
	for rel := range st.docs() {
		out[rel] = true
	}
	for rel := range st.layout.admittedBlocks(st.baseTree, st.headTree, true) {
		out[rel] = true
	}
	if ol.CountsPath != "" {
		out[ol.CountsPath] = true
	}
	return out
}

// contentOwnedPath reports whether p is a file the batch owns. A tag file of
// a slug outside the batch is a reason of its own.
func contentOwnedPath(ol OnboardingLayout, slugs map[string]bool, p string) (owned bool, why string) {
	for slug := range slugs {
		if p == targetPath(ol, slug) {
			return true, ""
		}
	}
	if rest, ok := strings.CutPrefix(p, coveragereport.PinnedTagsDir+"/"); ok {
		if slug, isTag := strings.CutSuffix(rest, ".tags"); isTag && coveragereport.ValidSlug(slug) {
			if slugs[slug] {
				return true, ""
			}
			return false, "the tag file of " + logSafe(slug) + " is outside the batch"
		}
	}
	return false, ""
}

// contentFileSide reads one side of an owned file: its mode and the digest of
// its bytes, or ("", ContentAbsent) for a path that does not exist. Anything
// but a plain file is an error.
func contentFileSide(t Tree, rel string) (mode, digest string, err error) {
	info, err := os.Lstat(filepath.Join(t.Root, filepath.FromSlash(rel)))
	if errors.Is(err, fs.ErrNotExist) {
		return "", ContentAbsent, nil
	}
	if err != nil {
		return "", "", err
	}
	if !info.Mode().IsRegular() {
		return "", "", fmt.Errorf("%s is not a regular file", rel)
	}
	raw, err := t.Read(rel, MaxFileBytes)
	if err != nil {
		return "", "", err
	}
	mode = contentRegularMode
	if info.Mode().Perm()&0o111 != 0 {
		mode = "100755"
	}
	return mode, CandidateDigest(raw), nil
}

func (st *onboardingState) contentOwnedEntry(p string) (ContentEntry, error) {
	bm, bd, err := contentFileSide(st.baseTree, p)
	if err != nil {
		return ContentEntry{}, fmt.Errorf("base: %w", err)
	}
	hm, hd, err := contentFileSide(st.headTree, p)
	if err != nil {
		return ContentEntry{}, fmt.Errorf("head: %w", err)
	}
	return ContentEntry{Path: p, Class: ContentClassOwned, Base: bd, BaseMode: bm, Head: hd, HeadMode: hm}, nil
}

func contentDigestOf(kind string, v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte(contentEntryDomain+kind+"\x00"), raw...))
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// contentListing is one row's listing of a group; contentNeighbour the
// listings of a group by the rows other than the one being signed.
type contentListing struct {
	Kinds []string `json:"kinds"`
	Slug  string   `json:"slug"`
}

type contentNeighbour struct {
	Group    string           `json:"group"`
	Listings []contentListing `json:"listings"`
}

// contentNeighbours lists, for each of the groups, every row of rows other
// than slug that lists it, sorted. A group nobody else lists is left out.
func contentNeighbours(rows []customresources.Project, slug string, groups []string) []contentNeighbour {
	names := append([]string(nil), groups...)
	sort.Strings(names)
	out := []contentNeighbour{}
	for i, g := range names {
		if i > 0 && names[i-1] == g {
			continue
		}
		var listings []contentListing
		for _, p := range rows {
			if p.Slug == slug {
				continue
			}
			for _, pg := range p.Groups {
				if pg.Name == g {
					kinds := append([]string{}, pg.Kinds...)
					listings = append(listings, contentListing{Kinds: kinds, Slug: p.Slug})
				}
			}
		}
		if len(listings) == 0 {
			continue
		}
		sort.Slice(listings, func(a, b int) bool { return listings[a].Slug < listings[b].Slug })
		out = append(out, contentNeighbour{Group: g, Listings: listings})
	}
	return out
}

// rowEntryDigest is the digest of a table row as the canonical table spelling
// emits it, with the neighbours the side binds. A side with no row and no
// neighbour is ContentAbsent.
func rowEntryDigest(row *customresources.Project, neighbours []contentNeighbour) (string, error) {
	if neighbours == nil {
		neighbours = []contentNeighbour{}
	}
	if row == nil && len(neighbours) == 0 {
		return ContentAbsent, nil
	}
	var rowBytes []byte
	if row != nil {
		var err error
		if rowBytes, err = customresources.CanonicalTable([]customresources.Project{*row}, nil); err != nil {
			return "", err
		}
	}
	return contentDigestOf("row", struct {
		Neighbours []contentNeighbour `json:"neighbours"`
		Row        []byte             `json:"row"`
	}{neighbours, rowBytes})
}

func reservedEntryDigest(r *customresources.ReservedGroup) (string, error) {
	if r == nil {
		return ContentAbsent, nil
	}
	raw, err := customresources.CanonicalTable(nil, []customresources.ReservedGroup{*r})
	if err != nil {
		return "", err
	}
	return contentDigestOf("reserved", raw)
}

func additionEntryDigest(entry *coveragereport.AdditionEntry) (string, error) {
	if entry == nil {
		return ContentAbsent, nil
	}
	raw, err := json.Marshal(*entry)
	if err != nil {
		return "", err
	}
	return contentDigestOf("addition", raw)
}

func unionKeys[A, B any](a map[string]A, b map[string]B) []string {
	seen := map[string]bool{}
	var out []string
	for k := range a {
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	for k := range b {
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// contentEntries computes the entries of the change from the two trees, as the
// signer signs them and the gate compares them. slugs are the batch's. envPath
// is the one path outside the change set (empty when there is none yet).
// Every path with no class and every entry outside the batch is a problem.
func (st *onboardingState) contentEntries(slugs map[string]bool, envPath string) ([]ContentEntry, []string) {
	ol := st.layout.Onboarding
	derived := st.contentDerivedPaths()
	var entries []ContentEntry
	var problems []string
	bad := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	tableTouched, additionsTouched := false, false
	for _, p := range st.changedPaths {
		if envPath != "" && p == envPath {
			continue
		}
		if p == ol.TablePath {
			tableTouched = true
			continue
		}
		if p == coveragereport.PinnedAdditionsPath {
			additionsTouched = true
			continue
		}
		owned, why := contentOwnedPath(ol, slugs, p)
		switch {
		case owned:
			e, err := st.contentOwnedEntry(p)
			if err != nil {
				bad("%s: %s", logSafe(p), logSafe(err.Error()))
				continue
			}
			entries = append(entries, e)
		case why != "":
			bad("%s: %s", logSafe(p), why)
		case derived[p]:
			// Checked by regeneration, never signed.
		default:
			bad("%s has no content class", logSafe(p))
		}
	}
	if tableTouched {
		es, ps := st.contentTableEntries()
		entries = append(entries, es...)
		problems = append(problems, ps...)
	}
	if additionsTouched {
		es, ps := st.contentAdditionEntries(slugs)
		entries = append(entries, es...)
		problems = append(problems, ps...)
	}
	sortContentEntries(entries)
	return entries, problems
}

// contentTableEntries are the row and reserved-record entries the table's
// change makes.
func (st *onboardingState) contentTableEntries() ([]ContentEntry, []string) {
	ol := st.layout.Onboarding
	var entries []ContentEntry
	var problems []string
	baseRows, headRows := projectsBySlug(st.base.projects), projectsBySlug(st.head.projects)
	for _, slug := range unionKeys(baseRows, headRows) {
		b, bok := baseRows[slug]
		h, hok := headRows[slug]
		if bok && hok && reflect.DeepEqual(b, h) {
			continue
		}
		src := h
		if !hok {
			src = b
		}
		var groups []string
		for _, g := range src.Groups {
			groups = append(groups, g.Name)
		}
		var bp, hp *customresources.Project
		if bok {
			bp = &b
		}
		if hok {
			hp = &h
		}
		baseDigest, err1 := rowEntryDigest(bp, contentNeighbours(st.base.projects, slug, groups))
		headDigest, err2 := rowEntryDigest(hp, nil)
		if err1 != nil || err2 != nil {
			problems = append(problems, "the row of "+logSafe(slug)+" cannot be digested")
			continue
		}
		entries = append(entries, ContentEntry{Path: ol.TablePath, Key: "row:" + slug, Class: ContentClassEntry, Base: baseDigest, Head: headDigest})
	}
	baseRes, headRes := map[string]customresources.ReservedGroup{}, map[string]customresources.ReservedGroup{}
	for _, r := range st.base.reserved {
		baseRes[r.Name] = r
	}
	for _, r := range st.head.reserved {
		headRes[r.Name] = r
	}
	for _, name := range unionKeys(baseRes, headRes) {
		b, bok := baseRes[name]
		h, hok := headRes[name]
		if bok && hok && b == h {
			continue
		}
		var bp, hp *customresources.ReservedGroup
		if bok {
			bp = &b
		}
		if hok {
			hp = &h
		}
		baseDigest, err1 := reservedEntryDigest(bp)
		headDigest, err2 := reservedEntryDigest(hp)
		if err1 != nil || err2 != nil {
			problems = append(problems, "the reserved record of "+logSafe(name)+" cannot be digested")
			continue
		}
		entries = append(entries, ContentEntry{Path: ol.TablePath, Key: "reserved:" + name, Class: ContentClassEntry, Base: baseDigest, Head: headDigest})
	}
	return entries, problems
}

// contentAdditionEntries are the entries of the additions file the change
// adds or edits; an entry of a slug outside the batch is a problem.
func (st *onboardingState) contentAdditionEntries(slugs map[string]bool) ([]ContentEntry, []string) {
	var entries []ContentEntry
	var problems []string
	baseAdds, _, _, err := treeAdditions(st.baseTree)
	if err != nil {
		return nil, []string{"the base additions file is unreadable: " + logSafe(err.Error())}
	}
	headAdds, _, _, err := treeAdditions(st.headTree)
	if err != nil {
		return nil, []string{"the additions file of the change is unreadable: " + logSafe(err.Error())}
	}
	for _, slug := range unionKeys(baseAdds.Additions, headAdds.Additions) {
		be, bok := baseAdds.Additions[slug]
		he, hok := headAdds.Additions[slug]
		if bok && hok {
			bb, _ := json.Marshal(be)
			hb, _ := json.Marshal(he)
			if bytes.Equal(bb, hb) {
				continue
			}
		}
		if !slugs[slug] {
			problems = append(problems, "the addition of "+logSafe(slug)+" is outside the batch")
			continue
		}
		var bp, hp *coveragereport.AdditionEntry
		if bok {
			bp = &be
		}
		if hok {
			hp = &he
		}
		baseDigest, err1 := additionEntryDigest(bp)
		headDigest, err2 := additionEntryDigest(hp)
		if err1 != nil || err2 != nil {
			problems = append(problems, "the addition of "+logSafe(slug)+" cannot be digested")
			continue
		}
		entries = append(entries, ContentEntry{Path: coveragereport.PinnedAdditionsPath, Key: "addition:" + slug, Class: ContentClassEntry, Base: baseDigest, Head: headDigest})
	}
	return entries, problems
}

// contentDependency is the dependency entry of a table row or record of the
// base as it is now: base equal to head, checked for staleness, changing
// nothing (condition 19).
func (st *onboardingState) contentDependency(key string) (ContentEntry, error) {
	kind, name, ok := strings.Cut(key, ":")
	if !ok {
		return ContentEntry{}, errors.New("a dependency key is row:<slug> or reserved:<group>")
	}
	var digest string
	var err error
	switch kind {
	case "row":
		row, has := projectsBySlug(st.base.projects)[name]
		if !has {
			return ContentEntry{}, errors.New("the base table has no row " + logSafe(name))
		}
		digest, err = rowEntryDigest(&row, nil)
	case "reserved":
		for _, r := range st.base.reserved {
			if r.Name == name {
				r := r
				digest, err = reservedEntryDigest(&r)
				break
			}
		}
		if digest == "" && err == nil {
			return ContentEntry{}, errors.New("the base table has no reserved record " + logSafe(name))
		}
	default:
		return ContentEntry{}, errors.New("a dependency key is row:<slug> or reserved:<group>")
	}
	if err != nil {
		return ContentEntry{}, err
	}
	return ContentEntry{Path: st.layout.Onboarding.TablePath, Key: key, Class: ContentClassDependency, Base: digest, Head: digest}, nil
}

// contentDependencyProblems checks the signed dependencies: each equals the
// thing on main now (else it is stale) and is the same in the head.
func (st *onboardingState) contentDependencyProblems(deps []ContentEntry) []string {
	var problems []string
	for _, d := range deps {
		label := logSafe(d.Path + " (" + d.Key + ")")
		if d.Path != st.layout.Onboarding.TablePath {
			problems = append(problems, label+": a dependency names a path the table does not own")
			continue
		}
		now, err := st.contentDependency(d.Key)
		switch {
		case err != nil:
			problems = append(problems, "stale: "+label+" is not on main: "+logSafe(err.Error()))
		case now.Base != d.Base:
			problems = append(problems, "stale: "+label+" moved on main since the approval")
		}
		kind, name, _ := strings.Cut(d.Key, ":")
		var head string
		switch kind {
		case "row":
			if row, ok := projectsBySlug(st.head.projects)[name]; ok {
				head, err = rowEntryDigest(&row, nil)
			} else {
				head = ContentAbsent
			}
		case "reserved":
			head = ContentAbsent
			for _, r := range st.head.reserved {
				if r.Name == name {
					r := r
					head, err = reservedEntryDigest(&r)
				}
			}
		}
		if err != nil || head != d.Head {
			problems = append(problems, label+": the change moves a dependency")
		}
	}
	return problems
}

// contentTableProblem says why the head table is not canonical(main + the
// signed entries), or "": main's rows and records, with each signed entry
// replaced by the head's (or removed), spelled as the loader's canonical
// table, byte for byte equal to the head table. Row order is the slug order
// the loader enforces, so it needs no position of its own.
func (st *onboardingState) contentTableProblem(entries []ContentEntry) string {
	ol := st.layout.Onboarding
	rows := projectsBySlug(st.base.projects)
	headRows := projectsBySlug(st.head.projects)
	reserved := map[string]customresources.ReservedGroup{}
	for _, r := range st.base.reserved {
		reserved[r.Name] = r
	}
	headReserved := map[string]customresources.ReservedGroup{}
	for _, r := range st.head.reserved {
		headReserved[r.Name] = r
	}
	for _, e := range entries {
		if e.Path != ol.TablePath || e.Class != ContentClassEntry {
			continue
		}
		kind, name, _ := strings.Cut(e.Key, ":")
		switch kind {
		case "row":
			if e.Head == ContentAbsent {
				delete(rows, name)
				continue
			}
			h, ok := headRows[name]
			if !ok {
				return "the head table has no row " + logSafe(name) + ", which a signed entry names"
			}
			if d, err := rowEntryDigest(&h, nil); err != nil || d != e.Head {
				return "the row of " + logSafe(name) + " in the head table is not the signed entry"
			}
			rows[name] = h
		case "reserved":
			if e.Head == ContentAbsent {
				delete(reserved, name)
				continue
			}
			h, ok := headReserved[name]
			if !ok {
				return "the head table has no reserved record " + logSafe(name) + ", which a signed entry names"
			}
			if d, err := reservedEntryDigest(&h); err != nil || d != e.Head {
				return "the reserved record of " + logSafe(name) + " in the head table is not the signed entry"
			}
			reserved[name] = h
		default:
			return "a table entry has the key " + logSafe(e.Key)
		}
	}
	var list []customresources.Project
	for _, slug := range unionKeys(rows, map[string]bool{}) {
		list = append(list, rows[slug])
	}
	var records []customresources.ReservedGroup
	for _, name := range unionKeys(reserved, map[string]bool{}) {
		records = append(records, reserved[name])
	}
	want, err := customresources.CanonicalTable(list, records)
	if err != nil || !bytes.Equal(want, st.head.table) {
		return "the head table is not canonical(main + the signed entries)"
	}
	return ""
}

// contentPackProblem says why the head pack file is not the base file with
// only its registryDigest value replaced, or "". The member-wise comparison
// of the classification cannot see a spelling-only edit; this one can.
func (st *onboardingState) contentPackProblem() string {
	ol := st.layout.Onboarding
	spec, ok := st.layout.pack(ol.Pack)
	if !ok {
		return "there is no " + ol.Pack + " pack in the layout"
	}
	baseRaw, err := st.baseTree.Read(spec.Path, MaxFileBytes)
	if err != nil {
		return "the base " + ol.Pack + " pack file cannot be read: " + logSafe(err.Error())
	}
	headRaw, err := st.headTree.Read(spec.Path, MaxFileBytes)
	if err != nil {
		return "the head " + ol.Pack + " pack file cannot be read: " + logSafe(err.Error())
	}
	want := baseRaw
	if st.base.registryDigest != st.head.registryDigest {
		old, now := []byte(`"`+st.base.registryDigest+`"`), []byte(`"`+st.head.registryDigest+`"`)
		if bytes.Count(baseRaw, old) != 1 {
			return "the base " + ol.Pack + " pack file does not hold its registryDigest value exactly once"
		}
		want = bytes.Replace(baseRaw, old, now, 1)
	}
	if !bytes.Equal(want, headRaw) {
		return "the " + ol.Pack + " pack file is not the base file with only its registryDigest value replaced"
	}
	return ""
}

// contentCountsProblem is countsProblem for a content-bound change: the
// counts file is checked whether or not the change touches it.
func (st *onboardingState) contentCountsProblem() string {
	ol := st.layout.Onboarding
	if ol.CountsPath == "" || (!st.baseTree.Exists(ol.CountsPath) && !st.headTree.Exists(ol.CountsPath)) {
		return ""
	}
	return st.countsProblem()
}
