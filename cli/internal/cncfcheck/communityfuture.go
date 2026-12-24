// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

// Community projects this build does not know.
//
// From CommunityTargetFloor on, a client reads a package whose targets role
// and index list a community project outside its own compiled table: the
// project is told by the shape of its path (the community prefix, a slug of
// the pattern, at most 64 characters, the community catalog marker in the
// index). This holds once the client reads the package at all: its engine
// capability digest is equal, or the index carries a base capability equal to
// the client's own. A project new to the table changes the engine capability,
// so the base capability decides then. The target keeps
// every integrity check that holds for any target (signed length and hash, the
// index entry, bounded and duplicate-free JSON, the envelope's own capability,
// revision and purpose) and nothing else, so its rule digest, records flag,
// evidence expiry and ownership are not compared: its data is neither parsed, stored
// for use, evaluated, nor answered for. Every check of that project is the
// ordinary answer for an unknown project, and the client counts the projects
// it does not know.
//
// A slug this client knows as a landscape project under the community prefix,
// or a community slug under the CNCF prefix, is still refused, as is a
// malformed path.

// FutureCommunityProjectFromTargetPath returns the slug of a target path
// under the community prefix whose project this build does not know: not a
// community project of its table and not a project of its landscape. A
// path that names a known project (ProjectFromTargetPath) or is malformed
// returns false. A build whose knowledge cannot be loaded returns false.
func FutureCommunityProjectFromTargetPath(targetPath string) (string, bool) {
	slug, ok := communityShapeSlug(targetPath)
	if !ok {
		return "", false
	}
	base, err := load()
	if err != nil || !futureCommunitySlug(base, slug) {
		return "", false
	}
	return slug, true
}

// communityShapeSlug is the slug of a well-formed community target path.
func communityShapeSlug(targetPath string) (string, bool) {
	match := externalCommunityTargetRE.FindStringSubmatch(targetPath)
	if match == nil || len(match[1]) > 64 {
		return "", false
	}
	return match[1], true
}

// futureCommunitySlug reports whether slug is unknown to base in both
// catalogs: neither a community project of the table nor a landscape one.
func futureCommunitySlug(base bundle, slug string) bool {
	return !base.isCommunity(slug) && !base.hasKnowledgeProject(slug)
}

// futureCommunityEntry checks an index entry of a community project this
// build does not know, in any capability mode: only its path shape and its
// community marker. The strict index parser and the TUF targets role bind the
// rest of the entry.
func futureCommunityEntry(base bundle, entry ExternalIndexEntry) bool {
	if entry.Catalog != CatalogCommunity || entry.TargetPath != ExternalCommunityTargetPrefix+entry.Project+ExternalProjectTargetSuffix {
		return false
	}
	slug, ok := communityShapeSlug(entry.TargetPath)
	return ok && slug == entry.Project && futureCommunitySlug(base, slug)
}

// UnknownCommunityProject reports whether project is listed in this index as
// a community project this build does not know. Such a project is kept as
// signed bytes and never read.
func (x ExternalIndex) UnknownCommunityProject(project string) bool {
	if x.seal == nil || x.base == nil {
		return false
	}
	entry, ok := x.Entry(project)
	return ok && futureCommunityEntry(*x.base, entry)
}
