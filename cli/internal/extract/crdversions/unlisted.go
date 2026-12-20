// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"fmt"
	"slices"
	"sort"
)

// A file outside the listed paths may be the one users install. Each release
// is classified on its own, and what such a file holds shows only across
// releases. A line is not attested when, at a release of the later line, no
// file outside the listed paths carries any more a definition that one
// carried at an earlier release read (any release of the earlier line, or an
// earlier one of the later line), or no file serves a version of it that no
// rule of the pair removes. The comparison is by definition, not by path: a
// file that was deleted, renamed, moved or can no longer be read has lost
// what it carried only when no other file carries it at that release. A
// reason names the definition, and the file and release it was carried at:
// the first file in sorted order, and how many files carried it. A definition no
// file carried is not asked of any. A copy (every definition with the
// versions and served flags of the listed paths) is not carried: the listed
// paths serve the same at that release, so a copy is never the only place of
// a served version, and its absence, rename or move is no loss. A file that
// still carries a definition at a later release (not as a copy) is compared by
// path as well: it must not serve less of it than it held at an earlier
// release, as a copy or not, whatever another file serves. A file under a tree that the proof cleared at a release
// (treeproof.go) is left out at that release: nothing installs the tree, so
// what it carried was never an install surface.

// refuseLosses records the losses as reasons and makes the pair not
// attestable. A loss can leave every scan clean, so it is a reason of its own.
// It only ever clears Attestable.
func (c *Completeness) refuseLosses(losses []string) {
	if len(losses) == 0 {
		return
	}
	c.Reasons = append(c.Reasons, losses...)
	c.Attestable = false
}

// maxUnlistedLosses bounds the losses named in the reasons.
const maxUnlistedLosses = 16

// sameHidden reports whether two sealed excluded files are both bounded to an
// exact set of external references (no CustomResourceDefinition and no other
// manifest source) and hide the same class, reason and references.
func sameHidden(a, b sealedFile) bool {
	return a.comparable && b.comparable &&
		a.class != "" && a.class == b.class &&
		a.reason != "" && a.reason == b.reason &&
		len(a.refs) > 0 && slices.Equal(a.refs, b.refs)
}

// hiddenLosses says where a loss could not be seen. A file that holds a
// definition in a string or a nested mapping beside the definitions read
// from it refuses the pair at any release, since that definition is not
// compared. Excluded content that is not read as definitions refuses the
// pair when a release of the later line does not have the same bytes at the
// same path as every earlier release read that had it, unless both releases
// prove the file hides the same class, reason and external references (and no
// definition), in which case the change is accepted and returned with both
// digests; a file of a cleared tree is not sealed (sealExcluded), so it is
// not asked.
func hiddenLosses(from, to []*tagState) ([]string, []ExcludedChange) {
	var out []string
	named := map[string]bool{}
	total := 0
	refuse := func(path, reason string) {
		if named[path] {
			return
		}
		named[path] = true
		if total++; total <= maxUnlistedLosses {
			out = append(out, reason)
		}
	}
	type sealed struct {
		tag     string
		file    sealedFile
		changed bool
	}
	had := map[string]*sealed{}
	var accepted []ExcludedChange
	seenAccepted := map[string]bool{}
	recordAccepted := func(path, fromTag, fromSHA, toTag, toSHA, class, reason string) {
		key := path + "\x00" + fromTag + "\x00" + fromSHA + "\x00" + toTag + "\x00" + toSHA
		if seenAccepted[key] {
			return
		}
		seenAccepted[key] = true
		accepted = append(accepted, ExcludedChange{
			Path:       path,
			FromTag:    fromTag,
			FromSHA256: fromSHA,
			ToTag:      toTag,
			ToSHA256:   toSHA,
			Class:      class,
			Reason:     reason,
		})
	}
	for i, st := range append(append([]*tagState{}, from...), to...) {
		// An incomplete release is unattestable by itself.
		if !st.complete() {
			continue
		}
		var here map[string]sealedFile
		nested := st.inv.nested
		if st.scan != nil {
			here = st.scan.sealed
			nested = append(append([]string{}, nested...), st.scan.nested...)
		}
		for _, p := range nested {
			refuse(p, fmt.Sprintf("%s: %s holds a CustomResourceDefinition in a string or a nested mapping beside the definitions read from it: its loss could not be seen", st.tag.Name, p))
		}
		if i >= len(from) {
			for _, p := range sortedPaths(had) {
				was := had[p]
				now, ok := here[p]
				if !ok || now.id == "" || was.changed {
					refuse(p, fmt.Sprintf("%s: %s, excluded with content that is not read as definitions, is not as it was at %s", st.tag.Name, p, was.tag))
					continue
				}
				if now.id != was.file.id {
					if sameHidden(was.file, now) {
						recordAccepted(p, was.tag, was.file.id, st.tag.Name, now.id, now.class, now.reason)
					} else {
						refuse(p, fmt.Sprintf("%s: %s, excluded with content that is not read as definitions, is not as it was at %s", st.tag.Name, p, was.tag))
					}
				}
			}
		}
		for _, p := range sortedPaths(here) {
			now := here[p]
			if was := had[p]; was == nil {
				had[p] = &sealed{tag: st.tag.Name, file: now}
			} else if was.file.id != now.id {
				if sameHidden(was.file, now) {
					if i < len(from) {
						recordAccepted(p, was.tag, was.file.id, st.tag.Name, now.id, now.class, now.reason)
					}
				} else {
					was.changed = true
				}
			}
		}
	}
	if total > maxUnlistedLosses {
		out = append(out, fmt.Sprintf("and %d more files whose losses could not be seen", total-maxUnlistedLosses))
	}
	accepted = slices.DeleteFunc(accepted, func(c ExcludedChange) bool { return named[c.Path] })
	sort.Slice(accepted, func(i, j int) bool {
		if accepted[i].Path != accepted[j].Path {
			return accepted[i].Path < accepted[j].Path
		}
		if accepted[i].FromTag != accepted[j].FromTag {
			return accepted[i].FromTag < accepted[j].FromTag
		}
		if accepted[i].ToTag != accepted[j].ToTag {
			return accepted[i].ToTag < accepted[j].ToTag
		}
		if accepted[i].FromSHA256 != accepted[j].FromSHA256 {
			return accepted[i].FromSHA256 < accepted[j].FromSHA256
		}
		return accepted[i].ToSHA256 < accepted[j].ToSHA256
	})
	return out, accepted
}

func sortedPaths[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

type carriedKey struct{ path, name string }

type carriedAt struct {
	tag    string
	served map[string]bool
}

// carry adds the definition c of the file at p, first seen at tag.
func carry(m map[carriedKey]*carriedAt, p, tag string, c *CRD) {
	k := carriedKey{path: p, name: c.Name}
	e := m[k]
	if e == nil {
		e = &carriedAt{tag: tag, served: map[string]bool{}}
		m[k] = e
	}
	for _, v := range c.Versions {
		if v.Served {
			e.served[member(c.Group, v.Name, c.Kind)] = true
		}
	}
}

func sortedCarried(m map[carriedKey]*carriedAt) []carriedKey {
	keys := make([]carriedKey, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].path != keys[j].path {
			return keys[i].path < keys[j].path
		}
		return keys[i].name < keys[j].name
	})
	return keys
}

// listedLosses says what the listed paths lost between the releases ([] when
// nothing): definition names a release of the later line no longer has, having
// had them at an earlier release read (any release of the earlier line, or an
// earlier one of the later line), whatever versions they served; and served
// versions of a name it keeps, or of a name an install channel keeps, that no
// rule of the pair removes (a version added and dropped again within the later
// line has no rule). No rule covers a lost name: a rule ranges over versions of
// a definition the later line keeps. A version the main paths drop while a
// channel serves it at that release is retained, not lost. The names in defs
// are left out, being removed definitions that already keep the pair from
// attestation.
func listedLosses(from, to []*tagState, defs []DefinitionRemoval, removals []Removal) []string {
	named := map[string]bool{}
	for _, d := range defs {
		named[d.CRD] = true
	}
	ruled := map[string]bool{}
	for _, rm := range removals {
		ruled[rm.Member] = true
	}
	had := map[string]string{}
	// served are the members seen served, by channel ("" for the listed
	// paths) and definition name.
	served := map[carriedKey]*carriedAt{}
	add := func(st *tagState) {
		if !st.complete() {
			return
		}
		for i := range st.inv.CRDs {
			if n := st.inv.CRDs[i].Name; had[n] == "" {
				had[n] = st.tag.Name
			}
			carry(served, "", st.tag.Name, &st.inv.CRDs[i])
		}
		for _, ch := range st.inv.Channels {
			for i := range ch.CRDs {
				carry(served, ch.Name, st.tag.Name, &ch.CRDs[i])
			}
		}
	}
	for _, st := range from {
		add(st)
	}
	var out, versions []string
	total, lost := 0, 0
	gone := map[string]bool{}
	for _, st := range to {
		// An incomplete release is unattestable by itself.
		if !st.complete() {
			continue
		}
		here := map[carriedKey]*carriedAt{}
		for i := range st.inv.CRDs {
			carry(here, "", st.tag.Name, &st.inv.CRDs[i])
		}
		for _, ch := range st.inv.Channels {
			for i := range ch.CRDs {
				carry(here, ch.Name, st.tag.Name, &ch.CRDs[i])
			}
		}
		for _, k := range sortedCarried(served) {
			now := here[k]
			// A name that is gone is accounted for by name below.
			if now == nil && k.path == "" {
				continue
			}
			var members []string
			for m := range served[k].served {
				if (now == nil || !now.served[m]) && !ruled[m] && (k.path != "" || st.channelServed[m] == "") {
					members = append(members, m)
				}
			}
			slices.Sort(members)
			for _, m := range members {
				key := k.path + "\x00" + k.name + "\x00" + m
				if gone[key] {
					continue
				}
				gone[key] = true
				where := "the listed paths"
				if k.path != "" {
					where = "install channel " + k.path
				}
				if lost++; lost <= maxUnlistedLosses {
					versions = append(versions, fmt.Sprintf("%s: %s of %s, seen at %s, is no longer served by %s and no rule of the pair removes it", st.tag.Name, m, k.name, served[k].tag, where))
				}
			}
		}
		names := make([]string, 0, len(had))
		for n := range had {
			names = append(names, n)
		}
		slices.Sort(names)
		for _, n := range names {
			if st.byName[n] != nil || named[n] {
				continue
			}
			named[n] = true
			if total++; total <= maxUnlistedLosses {
				out = append(out, fmt.Sprintf("%s: %s is no longer defined under the listed paths, which defined it at %s", st.tag.Name, n, had[n]))
			}
		}
		add(st)
	}
	if total > maxUnlistedLosses {
		out = append(out, fmt.Sprintf("and %d more definitions lost under the listed paths", total-maxUnlistedLosses))
	}
	out = append(out, versions...)
	if lost > maxUnlistedLosses {
		out = append(out, fmt.Sprintf("and %d more served versions lost under the listed paths", lost-maxUnlistedLosses))
	}
	return out
}

// carriedDef is what the files outside the listed paths carried of one
// definition at the releases read before a loss: the first release that
// carried it, the first file in sorted order that carried it there, every
// file of that release, and every member any file served at any of those
// releases.
type carriedDef struct {
	tag, path string
	paths     map[string]bool
	served    map[string]bool
}

// carryDef records the definition c of the file at p, read at tag, under its
// name. The first file and release stay, and so do the files of that release;
// the served members are united.
func carryDef(m map[string]*carriedDef, p, tag string, c *CRD) {
	e := m[c.Name]
	if e == nil {
		e = &carriedDef{tag: tag, path: p, paths: map[string]bool{p: true}, served: map[string]bool{}}
		m[c.Name] = e
	} else if tag == e.tag {
		e.paths[p] = true
	}
	for _, v := range c.Versions {
		if v.Served {
			e.served[member(c.Group, v.Name, c.Kind)] = true
		}
	}
}

// openCarriers are the paths a release carries in the open tree (the finding
// of the path has no location): unattributed, those of class unattributed;
// every, those of every class but copy. A carrier under a default-excluded
// directory, a reviewed exclusion or a cleared tree is in neither.
func openCarriers(st *tagState) (unattributed, every map[string]bool) {
	unattributed, every = map[string]bool{}, map[string]bool{}
	if st.scan == nil {
		return unattributed, every
	}
	where := map[string]Finding{}
	for _, f := range st.scan.Findings {
		// Two findings may share a path: the first location one of them
		// states stands, so a file under a default-excluded directory or a
		// reviewed exclusion is never read as open tree.
		if w, ok := where[f.Path]; ok && w.Location != "" {
			continue
		}
		where[f.Path] = f
	}
	for _, p := range sortedPaths(st.scan.carried) {
		if st.scan.inClearedTree(p) || where[p].Location != "" {
			continue
		}
		every[p] = true
		if where[p].Class == ClassUnattributed {
			unattributed[p] = true
		}
	}
	return unattributed, every
}

// unlistedLosses says what the files outside the listed paths lost between the
// releases, in the order of the releases ([] when nothing). from and to are
// the releases of the two lines in version order; removals are the pair's
// rules. The comparison is by definition: a definition is lost at a release
// when no file outside the listed paths carries it there, and a served
// version when no file serves it there and no rule of the pair removes it; a
// file that moves or is renamed is no loss. It is by path, too, for a path
// that still carries the definition at the release: a version that path held
// (as a copy, ScanRecord.copied, or carried) and no longer serves, that no
// rule removes, is lost although another file serves it. A copy is not carried
// (ScanRecord.carried), and a file under a tree the proof cleared at a
// release is left out of that release (ScanRecord.inClearedTree).
//
// It is by location, too, for a definition that a file of class unattributed
// carried in the open tree: carried is the only guard of such a definition
// (the inventory holds nothing of it), and the union by definition would let
// a stale file under a default-excluded directory or a reviewed exclusion
// stand in for an open-tree carrier that moved and dropped a served version.
// So at every later release read the open-tree carriers of the definition
// must together serve every member the open-tree carriers of class
// unattributed served before, unless a rule of the pair removes it.
func unlistedLosses(from, to []*tagState, removals []Removal) []string {
	ruled := map[string]bool{}
	for _, rm := range removals {
		ruled[rm.Member] = true
	}
	outside := map[string]*carriedDef{}
	// open is what the open-tree carriers of class unattributed served of
	// each definition at the releases read before, by name: the first such
	// path in sorted order, and every member.
	open := map[string]*carriedDef{}
	// held is what each file held of each definition at the releases read
	// before, by path and name: what it carried, and what it held as a copy
	// (ScanRecord.copied). It is asked only of a path that still carries the
	// definition (not as a copy) at the later release.
	held := map[carriedKey]*carriedAt{}
	add := func(st *tagState, m map[string]*carriedDef, paths map[carriedKey]*carriedAt) {
		if st.scan == nil {
			return
		}
		// In sorted order: the first file that carried a definition is
		// the one a loss names.
		for _, p := range sortedPaths(st.scan.carried) {
			if st.scan.inClearedTree(p) {
				continue
			}
			crds := st.scan.carried[p]
			for i := range crds {
				carryDef(m, p, st.tag.Name, &crds[i])
				carry(paths, p, st.tag.Name, &crds[i])
			}
		}
	}
	addOpen := func(st *tagState) {
		unattributed, _ := openCarriers(st)
		// In sorted order: the first open-tree file that carried a
		// definition as unattributed is the one a loss names.
		for _, p := range sortedPaths(unattributed) {
			crds := st.scan.carried[p]
			for i := range crds {
				carryDef(open, p, st.tag.Name, &crds[i])
			}
		}
	}
	// addCopies records what the copies of a release held: they are not
	// carried, but a path that holds the definition as a non-copy at a later
	// release must not serve less than its copy did.
	addCopies := func(st *tagState, paths map[carriedKey]*carriedAt) {
		if st.scan == nil {
			return
		}
		for _, p := range sortedPaths(st.scan.copied) {
			if st.scan.inClearedTree(p) {
				continue
			}
			crds := st.scan.copied[p]
			for i := range crds {
				carry(paths, p, st.tag.Name, &crds[i])
			}
		}
	}
	for _, st := range from {
		add(st, outside, held)
		addCopies(st, held)
		addOpen(st)
	}
	var out []string
	named := map[string]bool{}
	total := 0
	lose := func(what, reason string) {
		if named[what] {
			return
		}
		named[what] = true
		if total++; total <= maxUnlistedLosses {
			out = append(out, reason)
		}
	}
	for _, st := range to {
		// An incomplete release is unattestable by itself.
		if !st.complete() {
			continue
		}
		here := map[string]*carriedDef{}
		hereAt := map[carriedKey]*carriedAt{}
		add(st, here, hereAt)
		// The state of a path at this release is what it carries or holds
		// as a copy: a drop in place that turns the file into a copy of the
		// listed definition is still a drop. Only the by-path comparison
		// reads it; by definition a copy is no carrier.
		addCopies(st, hereAt)
		for _, n := range sortedPaths(outside) {
			was, now := outside[n], here[n]
			if now == nil {
				// The first file in sorted order is named and, when
				// several files of that release carried the definition,
				// how many did.
				carried := fmt.Sprintf("which it carried at %s", was.tag)
				if files := len(was.paths); files > 1 {
					carried = fmt.Sprintf("which %d files carried at %s, the first of them being %s", files, was.tag, was.path)
				}
				lose(n, fmt.Sprintf("%s: %s, outside the listed paths, no longer carries %s, %s", st.tag.Name, was.path, n, carried))
				continue
			}
			var members []string
			for m := range was.served {
				if !now.served[m] && !ruled[m] {
					members = append(members, m)
				}
			}
			slices.Sort(members)
			for _, m := range members {
				lose(n+"\x00"+m, fmt.Sprintf("%s: %s, outside the listed paths, no longer serves %s of %s, which no rule of the pair removes", st.tag.Name, was.path, m, n))
			}
		}
		// By path where the path still carries the definition: a file that
		// serves less than it held (as a copy or not) has lost it although
		// another file serves it. A path that no longer carries the
		// definition is compared by definition only (above).
		// A path whose finding blocks at this release keeps the pair from
		// attestation by itself (Clean), and is not asked again.
		blocking := map[string]bool{}
		if st.scan != nil {
			for _, f := range st.scan.Findings {
				if f.blocks() {
					blocking[f.Path] = true
				}
			}
		}
		for _, k := range sortedCarried(held) {
			at := hereAt[k]
			if at == nil || blocking[k.path] {
				continue
			}
			var members []string
			for m := range held[k].served {
				if !at.served[m] && !ruled[m] {
					members = append(members, m)
				}
			}
			slices.Sort(members)
			for _, m := range members {
				lose(k.name+"\x00"+m, fmt.Sprintf("%s: %s, outside the listed paths, no longer serves %s of %s, which no rule of the pair removes", st.tag.Name, k.path, m, k.name))
			}
		}
		// By location for a definition an open-tree carrier served as
		// unattributed: what the open-tree carriers of the release serve of
		// it, whatever their class, must cover every member served before.
		// A loss the comparisons above named is not named again.
		if len(open) > 0 {
			_, inOpen := openCarriers(st)
			hereOpen := map[string]map[string]bool{}
			for _, p := range sortedPaths(inOpen) {
				crds := st.scan.carried[p]
				for i := range crds {
					c := &crds[i]
					for _, v := range c.Versions {
						if v.Served {
							if hereOpen[c.Name] == nil {
								hereOpen[c.Name] = map[string]bool{}
							}
							hereOpen[c.Name][member(c.Group, v.Name, c.Kind)] = true
						}
					}
				}
			}
			for _, n := range sortedPaths(open) {
				was := open[n]
				var members []string
				for m := range was.served {
					if !hereOpen[n][m] && !ruled[m] {
						members = append(members, m)
					}
				}
				slices.Sort(members)
				for _, m := range members {
					lose(n+"\x00"+m, fmt.Sprintf("%s: %s, in the open tree, no longer serves %s of %s, which no rule of the pair removes", st.tag.Name, was.path, m, n))
				}
			}
		}
		add(st, outside, held)
		addCopies(st, held)
		addOpen(st)
	}
	if total > maxUnlistedLosses {
		out = append(out, fmt.Sprintf("and %d more losses in files outside the listed paths", total-maxUnlistedLosses))
	}
	return out
}
