// SPDX-License-Identifier: AGPL-3.0-only

// Package crdversions is the crd.version-removal extractor family. For one
// catalog project and each pair of consecutive release lines it parses
// every CustomResourceDefinition manifest under the project's listed paths
// at every final release tag of both lines, scans the whole repository at
// each of those tags for definitions outside the listed paths, and derives,
// per CRD, a forbid_set_member rule over the project's custom-resource
// version set listing the versions the earlier line serves and the later
// line no longer serves (absent, served: false, or the definition removed
// from the repository). When every tag of both lines is established
// completely the rule ranges over both whole lines; otherwise it holds for
// the pair of first releases only. Storage-version changes are recorded in
// the proof, never emitted. See docs/extractors/crd.version-removal.md for
// the public specification.
package crdversions

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// Identity.
const (
	// IDPrefix is followed by the project slug: one extractor id per
	// project, since a run reads one repository.
	IDPrefix = "crd.version-removal."
	Version  = "2.23.0"
	// SourceDir is this package's directory under the module's internal/.
	SourceDir = "extract/crdversions"
)

// source is the package's code and its reviewed target files. The code
// digest of one extractor id covers the code and that id's own target file
// only (see SourceFiles).
//
//go:embed *.go target-*.json
var source embed.FS

const (
	reasonCode = "CRD_VERSION_NOT_SERVED"
	maxIDBytes = 128
	maxNext    = 256
	// maxTagsPerLine bounds the release tags read for one line.
	maxTagsPerLine = 64
)

// Removal reasons.
const (
	ReasonAbsent   = "absent"
	ReasonUnserved = "unserved"
)

// Extractor implements extract.Extractor for one target. It caches each
// commit's inventory and scan and each blob's summary; it is a pure
// function of pinned bytes.
type Extractor struct {
	target      Target
	concurrency int
	// index is the table that decides which project a definition belongs to.
	index customresources.Index

	mu          sync.Mutex
	indexFrozen bool
	indexError  error
	cache       map[string]inventoryResult
	scans       map[string]*ScanRecord
	blobs       map[string]*blobInfo
	// surfaces holds each install-surface file's summary (see guard.go).
	surfaces map[string]*surfaceInfo
	// lines is the release lines of the last Pairs call, by line key.
	lines map[string]*releaseLine
	// lineOf maps a tag name to its line key.
	lineOf map[string]string
	// deriveTrees: clear nominated non-install trees (treeproof.go);
	// treeWords holds the words of the files the proof reads, by object id.
	deriveTrees bool
	treeWords   map[string]surfaceWords
	// otherSets: accept second sets of the listed definitions (variants.go)
	// and patch fragments wherever they lie. No target turns it on.
	otherSets bool
	// removedDefinitions: emit a rule for a definition the later line no
	// longer ships (removeddefinitions.go). No target turns it on.
	removedDefinitions bool
}

type inventoryResult struct {
	inv *Inventory
	err error
}

// New returns the extractor of a target.
func New(t Target) *Extractor { return NewConcurrent(t, 1) }

// NewConcurrent returns the extractor of a target that reads up to
// concurrency files at a time during the scan. Output never depends on it.
func NewConcurrent(t Target, concurrency int) *Extractor {
	return &Extractor{target: t, concurrency: max(concurrency, 1), index: customresources.DefaultIndex(), cache: map[string]inventoryResult{}, scans: map[string]*ScanRecord{}, blobs: map[string]*blobInfo{}, surfaces: map[string]*surfaceInfo{}, treeWords: map[string]surfaceWords{}, lines: map[string]*releaseLine{}, lineOf: map[string]string{}}
}

// WithIndex makes the extractor attribute definitions by ix instead of the
// embedded reviewed table: an onboarding dry run passes the table the change
// proposes, which the embedded one does not hold yet. Configure it before
// reading source identity or inventories. A later call leaves the index
// unchanged and makes subsequent extraction fail.
func (x *Extractor) WithIndex(ix customresources.Index) *Extractor {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.indexFrozen {
		x.indexError = errors.New("custom-resource ownership index cannot change after source identity or inventory reads")
		return x
	}
	x.index = ix
	return x
}

func (x *Extractor) freezeIndex() (customresources.Index, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.indexFrozen = true
	return x.index, x.indexError
}

// ID implements extract.Extractor.
func (x *Extractor) ID() string { return x.target.ExtractorID() }

// Version implements extract.Extractor.
func (x *Extractor) Version() string { return Version }

// SourceFiles implements extract.CodeSource: the package's code and the
// target file of this extractor's own project, so that a change to another
// target, or a new one, does not move this id's code digest. It also folds in
// the listings of the table (the index the extractor attributes by) that can
// change what this project's extraction keeps: see CodeViewWithIndex.
func (x *Extractor) SourceFiles() (string, fs.FS) {
	ix, _ := x.freezeIndex()
	return SourceDir, CodeViewWithIndex(source, x.target.Project, ix)
}

// Applies implements extract.Extractor.
func (x *Extractor) Applies(repo extract.RepoRef) bool { return repo.Key == x.target.Repo }

// MechanicalFamilies implements extract.MechanicalEmitter.
func (x *Extractor) MechanicalFamilies() []string {
	return []string{lineattest.FamilyCustomResourceVersions}
}

// AttestedFamilies implements extract.LineAttester: the custom-resource
// version family, for a target that attests.
func (x *Extractor) AttestedFamilies() []string {
	if !x.target.Attest {
		return []string{}
	}
	return []string{lineattest.FamilyCustomResourceVersions}
}

// AttestedComponent implements extract.ComponentAttester.
func (x *Extractor) AttestedComponent() string { return x.target.Component }

// releaseLine is one major.minor line and its final release tags, lowest
// patch first. The anchor is the first tag.
type releaseLine struct {
	Major, Minor int
	Tags         []extract.Tag
	Versions     []string
	// Problem is set when a version is tagged under two prefixes at
	// different commits, or the line has too many tags.
	Problem string
}

func (l *releaseLine) key() string { return fmt.Sprintf("%d.%d", l.Major, l.Minor) }

// releaseLines groups the final release tags of the index by line.
func (x *Extractor) releaseLines(index extract.ReleaseIndex) []*releaseLine {
	type rel struct {
		major, minor, patch int
		tag                 extract.Tag
		version             string
		rank                int
		padded              bool
	}
	byVersion := map[string]rel{}
	unread := map[string]bool{}
	// sets applies the one twin rule (FinalSet) per line.
	sets := map[string]*FinalSet{}
	for _, t := range index.Tags {
		if x.target.ReleaseScheme == SchemeCalverEdge {
			// A tag shaped like a release that the grammar cannot read may
			// be a release of its line: the line is not complete.
			if line, bad := CalverEdgeUnread(t.Name); bad {
				unread[line] = true
			}
		}
		if !extract.IsCommitSHA(t.Commit) {
			continue
		}
		version, rank, padded, ok := x.target.releaseOf(t.Name)
		if !ok {
			continue
		}
		parts := strings.Split(version, ".")
		major, _ := strconv.Atoi(parts[0])
		minor, _ := strconv.Atoi(parts[1])
		patch, _ := strconv.Atoi(parts[2])
		if !x.target.withinCeiling(major, minor) {
			// Whole lines at or above the ceiling are outside the run.
			continue
		}
		r := rel{major, minor, patch, t, version, rank, padded}
		lk := fmt.Sprintf("%d.%d", major, minor)
		if sets[lk] == nil {
			sets[lk] = &FinalSet{}
		}
		sets[lk].Add(version, padded, t.Commit)
		if prev, dup := byVersion[version]; dup {
			// Keep the canonical spelling, then the earlier prefix of the
			// table.
			if (prev.padded == padded && prev.rank <= rank) || (!prev.padded && padded) {
				continue
			}
		}
		byVersion[version] = r
	}
	lines := map[string]*releaseLine{}
	var rels []rel
	for _, r := range byVersion {
		rels = append(rels, r)
	}
	sort.Slice(rels, func(i, j int) bool {
		a, b := rels[i], rels[j]
		if a.major != b.major {
			return a.major < b.major
		}
		if a.minor != b.minor {
			return a.minor < b.minor
		}
		return a.patch < b.patch
	})
	var out []*releaseLine
	for _, r := range rels {
		k := fmt.Sprintf("%d.%d", r.major, r.minor)
		l := lines[k]
		if l == nil {
			l = &releaseLine{Major: r.major, Minor: r.minor}
			lines[k] = l
			out = append(out, l)
		}
		l.Tags = append(l.Tags, r.tag)
		l.Versions = append(l.Versions, r.version)
	}
	for _, l := range out {
		var setErr error
		if sets[l.key()] != nil {
			setErr = sets[l.key()].Err()
		}
		switch {
		case setErr != nil:
			l.Problem = setErr.Error()
		case unread[l.key()]:
			l.Problem = "a tag of the line has the shape of a release the release grammar does not read"
		case len(l.Tags) > maxTagsPerLine:
			l.Problem = fmt.Sprintf("the line has %d release tags, over the bound of %d", len(l.Tags), maxTagsPerLine)
		}
	}
	return out
}

// MinPaddedMajor and MaxPaddedMajor bound the major versions whose minor may
// be zero-padded in a release tag (v26.02.0): a calendar-versioned project
// with a two-digit year. Outside the range a padded minor (1.02.3, v19.02.0,
// v100.02.0, v2024.02.1) is no release.
const (
	MinPaddedMajor = 20
	MaxPaddedMajor = 99
)

// finalTagRE matches prefix followed by X.Y.Z. A component is a canonical
// number; the minor may also be two digits with a leading zero ("02"), which
// ReadFinalTag accepts only for a major from MinPaddedMajor to MaxPaddedMajor.
func finalTagRE(prefix string, digits int) *regexp.Regexp {
	n := fmt.Sprintf("0|[1-9][0-9]{0,%d}", digits-1)
	return regexp.MustCompile(`^` + regexp.QuoteMeta(prefix) + `(` + n + `)\.(0[1-9]|` + n + `)\.(` + n + `)$`)
}

// ReadFinalTag reads a final release tag: prefix followed by X.Y.Z, each
// component a number of at most digits digits without leading zeros, except
// that the minor of a release of a major from MinPaddedMajor to MaxPaddedMajor may be written
// with one leading zero (v26.02.0). version is the canonical X.Y.Z (26.2.0);
// padded reports the padded spelling. Any other leading zero (v20.00.0,
// v20.010.1, v1.02.3, v100.02.0, 26.2.03) is no release. This is the one definition of
// the final-tag grammar for the extractor and the release completeness check
// of the knowledge gate.
func ReadFinalTag(prefix string, digits int, tag string) (version string, padded, ok bool) {
	m := finalTagRE(prefix, digits).FindStringSubmatch(tag)
	if m == nil {
		return "", false, false
	}
	if len(m[2]) == 2 && m[2][0] == '0' {
		major, _ := strconv.Atoi(m[1])
		if major < MinPaddedMajor || major > MaxPaddedMajor {
			return "", false, false
		}
		padded = true
	}
	minor, _ := strconv.Atoi(m[2])
	return m[1] + "." + strconv.Itoa(minor) + "." + m[3], padded, true
}

// Pairs implements extract.Extractor: every two consecutive release lines
// (consecutive in version order, so a major release follows the last minor
// of the previous major, and a skipped minor number is skipped) whose
// earlier line is at or after MinFrom. Each pair is named by the first
// final release of each line. Release candidates never count.
func (x *Extractor) Pairs(index extract.ReleaseIndex) []extract.VersionPair {
	lines := x.releaseLines(index)
	x.mu.Lock()
	x.lines, x.lineOf = map[string]*releaseLine{}, map[string]string{}
	for _, l := range lines {
		x.lines[l.key()] = l
		for _, t := range l.Tags {
			x.lineOf[t.Name] = l.key()
		}
	}
	x.mu.Unlock()
	var out []extract.VersionPair
	for i := 1; i < len(lines); i++ {
		from, to := lines[i-1], lines[i]
		if from.Major < x.target.MinFrom[0] || (from.Major == x.target.MinFrom[0] && from.Minor < x.target.MinFrom[1]) {
			continue
		}
		out = append(out, extract.VersionPair{
			Repo: index.Repo,
			From: from.Versions[0], FromTag: from.Tags[0].Name, FromCommit: from.Tags[0].Commit,
			To: to.Versions[0], ToTag: to.Tags[0].Name, ToCommit: to.Tags[0].Commit,
		})
	}
	return out
}

// lineFor returns the line of an anchor tag, or a one-tag line when the
// tag was not seen by Pairs (an inventory of a single commit).
func (x *Extractor) lineFor(tag, commit, version string) *releaseLine {
	x.mu.Lock()
	defer x.mu.Unlock()
	if k, ok := x.lineOf[tag]; ok {
		if l := x.lines[k]; l != nil && l.Tags[0].Name == tag && l.Tags[0].Commit == commit {
			return l
		}
	}
	l := &releaseLine{Tags: []extract.Tag{{Name: tag, Commit: commit}}, Versions: []string{version}}
	if m := regexp.MustCompile(`^([0-9]{1,4})\.([0-9]{1,4})\.`).FindStringSubmatch(version); m != nil {
		l.Major, _ = strconv.Atoi(m[1])
		l.Minor, _ = strconv.Atoi(m[2])
	}
	return l
}

// Inventory is every CRD under the listed paths at one commit: the proof
// of what each tag serves and stores.
type Inventory struct {
	ConstructorGrant   *SourceGrant `json:"constructorGrant,omitempty"`
	ConstructorProfile string       `json:"constructorProfile,omitempty"`
	Tag                string       `json:"tag"`
	Commit             string       `json:"commit"`
	Complete           bool         `json:"complete"`
	Problem            string       `json:"problem,omitempty"`
	Paths              []PathRecord `json:"paths"`
	Files              []FileRecord `json:"files"`
	CRDs               []CRD        `json:"crds"`
	// Legacy are the apiextensions.k8s.io/v1beta1 definitions of the listed
	// paths left out beside a v1 definition of the same name, group and
	// kind (see LegacyNote), in file order then document order; absent when
	// there are none.
	Legacy []LegacyNote `json:"legacy,omitempty"`
	// Foreign names the definitions found under the listed paths that were
	// left out because the reviewed custom-resource table assigns their
	// group and kind to another project, or the verified Antrea mode profile
	// identifies an exact installed dependency; absent when there are none.
	Foreign []string `json:"foreign,omitempty"`
	// nested are the listed files that hold a definition beside the ones
	// read from them (unlisted.go; not serialised).
	nested []string
	// Remote records where the definitions were read when the release
	// installs from another repository; absent otherwise.
	Remote *RemoteRecord `json:"remote,omitempty"`
	// Channels are the other install channels of the project read at the
	// release (Target.Channels); absent for a project with one install.
	Channels []ChannelInventory `json:"channels,omitempty"`
	// Scan is the full-tree scan at the commit; absent when the inventory
	// is not complete.
	Scan *ScanRecord `json:"scan,omitempty"`
}

// ChannelInventory is every CRD of one other install channel at a release.
type ChannelInventory struct {
	Name  string       `json:"name"`
	Paths []PathRecord `json:"paths"`
	Files []FileRecord `json:"files"`
	CRDs  []CRD        `json:"crds"`
	// Legacy are the channel's v1beta1 definitions left out beside a v1
	// definition of the same name, group and kind, as Inventory.Legacy;
	// absent when there are none.
	Legacy []LegacyNote `json:"legacy,omitempty"`
}

// PathRecord is one listed path and what was found there.
type PathRecord struct {
	Path string `json:"path"`
	Kind string `json:"kind"` // "file", "directory" or "missing"
	// Files is the number of files read for it; Ignored the directory
	// entries whose names do not match (files) or that are not files.
	Files   int `json:"files"`
	Ignored int `json:"ignored"`
}

func (x *Extractor) inventory(r extract.PinnedReader, repo extract.RepoRef, tag, commit, version string) (*Inventory, error) {
	if _, err := x.freezeIndex(); err != nil {
		return nil, err
	}
	x.mu.Lock()
	res, ok := x.cache[commit]
	x.mu.Unlock()
	if ok {
		if res.inv != nil {
			cp := *res.inv
			cp.Tag = tag
			return &cp, res.err
		}
		return nil, res.err
	}
	var inv *Inventory
	var err error
	at := x.attribution()
	if x.target.Component == antreaComponent {
		// Preserve all parsed definitions until the source-bound dependency
		// dependency identities have been verified. readTag attributes a
		// copy; the cached source inventory remains raw.
		at = attribution{}
	}
	if line := x.lineFor(tag, commit, version); x.target.Remote.appliesTo(line.Major, line.Minor) {
		inv, err = readRemoteInventory(r, repo, x.target, at, commit)
	} else {
		inv, err = readInventory(r, repo, x.target, at, commit)
	}
	if inv != nil {
		inv.Tag = tag
		inv.Complete = err == nil
		if p, ok := asProblem(err); ok {
			inv.Problem = p.msg
		}
	}
	if _, isProblem := asProblem(err); err == nil || isProblem {
		x.mu.Lock()
		x.cache[commit] = inventoryResult{inv, err}
		x.mu.Unlock()
	}
	return inv, err
}

func isNotFound(err error) bool { return errors.Is(err, extract.ErrNotFound) }

// listFiles lists a directory's matching files (recursively when asked).
func listFiles(r extract.PinnedReader, repo extract.RepoRef, commit string, p PathSpec, pr *PathRecord) ([]string, error) {
	var files []string
	dirs := []string{p.Path}
	for len(dirs) > 0 {
		dir := dirs[0]
		dirs = dirs[1:]
		entries, err := r.List(repo, commit, dir)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			name := e.Path[strings.LastIndex(e.Path, "/")+1:]
			if e.Type == "tree" && p.Recursive {
				dirs = append(dirs, e.Path)
				continue
			}
			if e.Type != "blob" || !p.Match.MatchString(name) {
				if p.Guard != nil && p.Guard.MatchString(name) && e.Type != "tree" {
					return nil, problemf("%s looks like a CRD manifest but is not read (its name does not match the listed pattern)", e.Path)
				}
				pr.Ignored++
				continue
			}
			if e.Mode == "120000" {
				return nil, problemf("%s is a symbolic link", e.Path)
			}
			pr.Files++
			files = append(files, e.Path)
		}
	}
	return files, nil
}

// attribution decides, by the reviewed custom-resource table, whether a
// definition belongs to the target's project.
type attribution struct {
	project string
	index   customresources.Index
}

func (x *Extractor) attribution() attribution {
	return attribution{project: x.target.Project, index: x.index}
}

// foreign reports whether the table assigns the group and kind (exactly, to
// one project) to a project other than the target's. An unlisted or
// ambiguous definition is kept.
func (a attribution) foreign(group, kind string) bool {
	owner, attr := a.index.OwnerOf(group, kind)
	return attr == customresources.Owned && owner != a.project
}

// readInventory reads every listed path at commit. On a problem it returns
// the partial inventory with the problem.
func readInventory(r extract.PinnedReader, repo extract.RepoRef, t Target, at attribution, commit string) (*Inventory, error) {
	inv := &Inventory{Commit: commit, Paths: []PathRecord{}, Files: []FileRecord{}, CRDs: []CRD{}}
	files, err := listPaths(r, repo, commit, t.Paths, inv)
	if err != nil {
		return inv, err
	}
	if _, err := readDefinitions(r, repo, commit, files, inv, nil, at); err != nil {
		return inv, err
	}
	if t.ConstructorProfile != "" {
		if err := readKubeVirtConstructors(r, repo, commit, t, inv); err != nil {
			return inv, err
		}
	}
	// The other install channels, each read in full: a definition is
	// unique within its channel, and the channels are free to define the
	// same custom resources differently.
	for _, ch := range t.Channels {
		ci := &Inventory{Paths: []PathRecord{}, Files: []FileRecord{}, CRDs: []CRD{}}
		cfiles, err := listPaths(r, repo, commit, ch.Paths, ci)
		if err == nil {
			_, err = readDefinitions(r, repo, commit, cfiles, ci, nil, at)
		}
		if err != nil {
			if p, ok := asProblem(err); ok {
				return inv, problemf("channel %s: %s", ch.Name, p.msg)
			}
			return inv, err
		}
		inv.Channels = append(inv.Channels, ChannelInventory{Name: ch.Name, Paths: ci.Paths, Files: ci.Files, CRDs: ci.CRDs, Legacy: ci.Legacy})
		inv.nested = append(inv.nested, ci.nested...)
	}
	return inv, nil
}

// listPaths lists the files of the listed paths at commit, recording each
// path in inv.
func listPaths(r extract.PinnedReader, repo extract.RepoRef, commit string, paths []PathSpec, inv *Inventory) ([]string, error) {
	var files []string
	for _, p := range paths {
		if !p.Dir {
			if p.Optional {
				if _, err := r.Read(repo, commit, p.Path); isNotFound(err) {
					inv.Paths = append(inv.Paths, PathRecord{Path: p.Path, Kind: "missing"})
					continue
				} else if err != nil {
					return nil, err
				}
			}
			inv.Paths = append(inv.Paths, PathRecord{Path: p.Path, Kind: "file", Files: 1})
			files = append(files, p.Path)
			continue
		}
		pr := PathRecord{Path: p.Path, Kind: "directory"}
		found, err := listFiles(r, repo, commit, p, &pr)
		if isNotFound(err) {
			if p.Optional {
				inv.Paths = append(inv.Paths, PathRecord{Path: p.Path, Kind: "missing"})
				continue
			}
			return nil, problemf("listed directory %s does not exist", p.Path)
		}
		if err != nil {
			return nil, err
		}
		inv.Paths = append(inv.Paths, pr)
		if pr.Files == 0 {
			return nil, problemf("listed directory %s holds no CRD manifest file", p.Path)
		}
		files = append(files, found...)
	}
	return files, nil
}

// origin names another repository and commit a set of definitions is read
// from (a Remote source).
type origin struct {
	repo   extract.RepoRef
	commit string
}

// readDefinitions reads the listed files of repo at commit into inv, in path
// order, and checks that no definition is repeated. other is nil for the
// release's own repository. A definition whose group and kind the reviewed
// custom-resource table assigns to another project is not this project's
// (a bundled copy of another project's CRDs): it is left out of the
// inventory, and recorded by name in inv.Foreign.
//
// An apiextensions.k8s.io/v1beta1 definition, complete or not, whose name
// the same listing holds as a v1 definition of the same group and kind kept
// as this project's own is left out and recorded as a LegacyNote: the v1
// definition is the source. The files are read in path order until an error
// stops the reading, as they always were, unless a file read without an
// error holds a v1beta1 definition: the reading then goes on, because a
// later file may hold the v1 definition. The files read are decided in path
// order and their documents in document order, and a stop is the first of
// them, with the inventory as it stood there. Without such a v1 definition
// every outcome is as it was: a complete v1beta1 definition is a source, the
// spec.version-only form is one for a group and kind of this project alone,
// and an incomplete one refuses its file with the narrow reader's reason.
func readDefinitions(r extract.PinnedReader, repo extract.RepoRef, commit string, files []string, inv *Inventory, other *origin, at attribution) (*Inventory, error) {
	sort.Strings(files)
	// One listed file as it was read: what it holds until it is decided.
	type listed struct {
		// parsed: the file was read as a manifest and has a record.
		parsed   bool
		rec      FileRecord
		included []FileRecord
		crds     []CRD
		legacy   []legacyDocument
		// nested: the file holds a definition beside the ones read from it.
		nested bool
		err    error
	}
	read := make([]listed, len(files))
	// mayApply: a file read so far without an error holds a v1beta1
	// definition, so the rule may apply to it.
	mayApply := false
	// hold keeps the error of file i and reports whether the reading stops
	// there: the files after it are not read.
	hold := func(i int, lf listed) bool {
		read[i] = lf
		if mayApply {
			return false
		}
		read = read[:i+1]
		return true
	}
	var claims *specIncludeClaims
	for i, f := range files {
		lf := listed{}
		if i > 0 && files[i-1] == f {
			lf.err = problemf("%s is listed twice", f)
			if hold(i, lf) {
				break
			}
			continue
		}
		data, err := r.Read(repo, commit, f)
		if isNotFound(err) {
			lf.err = problemf("listed file %s does not exist", f)
			if hold(i, lf) {
				break
			}
			continue
		}
		if err != nil {
			lf.err = err
			if hold(i, lf) {
				break
			}
			continue
		}
		lf.rec, lf.crds, lf.legacy, err = parseInventoryFile(f, data)
		lf.parsed = true
		// A form of another project's group and kind is not a source: it goes
		// to the listing as a document the reader does not read, with the line
		// it had before the form was read, so the file is refused over it
		// unless a v1 definition of its name is listed; none is counted.
		leftOut, kept := lf.legacy, lf.crds[:0:0]
		for n, c := range lf.crds {
			if !c.specVersionForm() || !at.foreign(c.Group, c.Kind) {
				kept = append(kept, c)
				continue
			}
			others := c.Document - 1 - n
			for _, d := range leftOut {
				if d.document < c.Document {
					others--
				}
			}
			lf.legacy = append(lf.legacy, legacyDocument{document: c.Document, name: c.Name, group: c.Group, kind: c.Kind, refusal: narrowRefusal(f, c.Document, specVersionOnlyText), others: others})
			lf.rec.CRDs--
		}
		lf.crds = kept
		sort.SliceStable(lf.legacy, func(a, b int) bool { return lf.legacy[a].document < lf.legacy[b].document })
		if err != nil && other == nil {
			// A template of the admitted spec-include shape (specinclude.go);
			// any refusal leaves the failure above.
			if sh := parseSpecIncludeTemplate(data); sh != nil {
				inc, ierr := readSpecInclude(r, repo, commit, f, sh)
				if ierr != nil {
					lf.parsed, lf.err = false, ierr
					if hold(i, lf) {
						break
					}
					continue
				}
				if claims == nil {
					claims = newSpecIncludeClaims(files)
				}
				if inc != nil && claims.take(f, inc.Path) {
					recs := inc.records(lf.rec)
					lf.rec, lf.included, lf.crds, lf.legacy, err = recs[0], recs[1:], inc.CRDs, nil, nil
				}
			}
		}
		if other != nil {
			lf.rec.Repo, lf.rec.Commit = other.repo.Key, other.commit
		}
		lf.err = err
		if err == nil && holdsMore(data, len(lf.crds)+len(lf.legacy)) {
			lf.nested = true
		}
		if err != nil {
			if hold(i, lf) {
				break
			}
			continue
		}
		read[i] = lf
		mayApply = mayApply || len(lf.legacy) > 0
		for j := range lf.crds {
			mayApply = mayApply || lf.crds[j].SourceAPIVersion != ""
		}
	}
	// The v1 definitions a v1beta1 document can be left out beside: those of
	// the files read without an error that are this project's own (the first
	// of a name in path order).
	v1 := map[string]*CRD{}
	for i := range read {
		if read[i].err != nil {
			continue
		}
		for j := range read[i].crds {
			c := &read[i].crds[j]
			if c.SourceAPIVersion == "" && !at.foreign(c.Group, c.Kind) && v1[c.Name] == nil {
				v1[c.Name] = c
			}
		}
	}
	byName := map[string]string{}
	byKind := map[string]string{}
	for i := range read {
		lf := &read[i]
		f := files[i]
		recAt := len(inv.Files)
		if lf.parsed {
			inv.Files = append(append(inv.Files, lf.rec), lf.included...)
		}
		if lf.err != nil {
			return inv, lf.err
		}
		// A file with an incomplete v1beta1 document the listing does not
		// leave out is refused as a whole, as its reader refused it before
		// anything of it was counted: none of its documents is decided, and
		// its record counts no definition.
		for _, d := range lf.legacy {
			if s := v1[d.name]; s == nil || s.Group != d.group || s.Kind != d.kind {
				inv.Files[recAt].CRDs, inv.Files[recAt].OtherDocuments = 0, d.others
				return inv, problem{d.refusal}
			}
		}
		if lf.nested {
			inv.nested = append(inv.nested, f)
		}
		note := func(n LegacyNote) error {
			inv.Legacy = append(inv.Legacy, n)
			inv.Files[recAt].Legacy++
			if n.Complete {
				// The reader counted the definition under crds. Left out, it
				// is not a source: for a file, documents = crds +
				// otherDocuments + legacy.
				inv.Files[recAt].CRDs--
			}
			if len(inv.Legacy) > MaxCRDsPerTag {
				return problemf("more than %d %s definitions beside v1 definitions", MaxCRDsPerTag, crdAPIVersionV1beta1)
			}
			return nil
		}
		// The file's documents, in document order.
		for ci, li := 0, 0; ci < len(lf.crds) || li < len(lf.legacy); {
			if li == len(lf.legacy) || (ci < len(lf.crds) && lf.crds[ci].Document < lf.legacy[li].document) {
				c := lf.crds[ci]
				ci++
				if at.foreign(c.Group, c.Kind) {
					inv.Foreign = append(inv.Foreign, c.Name)
					continue
				}
				if supersedes(v1[c.Name], &c) {
					if err := note(legacyNote(f, &c, v1[c.Name])); err != nil {
						return inv, err
					}
					continue
				}
				if other != nil {
					c.Repo, c.Commit = other.repo.Key, other.commit
				}
				if prev, dup := byName[c.Name]; dup {
					return inv, problemf("CustomResourceDefinition %s is defined in both %s and %s", c.Name, prev, c.Path)
				}
				gk := c.Group + "/" + c.Kind
				if prev, dup := byKind[gk]; dup {
					return inv, problemf("kind %s is defined by both %s and %s", gk, prev, c.Name)
				}
				byName[c.Name], byKind[gk] = c.Path, c.Name
				inv.CRDs = append(inv.CRDs, c)
				if len(inv.CRDs) > MaxCRDsPerTag {
					return inv, problemf("more than %d CustomResourceDefinitions", MaxCRDsPerTag)
				}
				continue
			}
			// Every incomplete document of the file is left out: the check
			// before the loop refused the file otherwise.
			d := lf.legacy[li]
			li++
			s := v1[d.name]
			if err := note(LegacyNote{Path: f, Document: d.document, Name: d.name, SourcePath: s.Path, SourceDocument: s.Document}); err != nil {
				return inv, err
			}
		}
	}
	if len(inv.CRDs) == 0 {
		return inv, problemf("no CustomResourceDefinition under the listed paths: an absence of removals cannot be told from a moved manifest")
	}
	sort.Slice(inv.CRDs, func(i, j int) bool { return inv.CRDs[i].Name < inv.CRDs[j].Name })
	sort.Strings(inv.Foreign)
	return inv, nil
}

// legacyNote is the note of the complete v1beta1 definition c of the listed
// file f, left out beside the v1 definition src.
func legacyNote(f string, c, src *CRD) LegacyNote {
	n := LegacyNote{Path: f, Document: c.Document, Name: c.Name, Complete: true, SourcePath: src.Path, SourceDocument: src.Document}
	for _, v := range c.Versions {
		if v.Served {
			n.Served = append(n.Served, member(c.Group, v.Name, c.Kind))
		}
	}
	sort.Strings(n.Served)
	return n
}

// Removal is one version served in the earlier line and not served in the
// later one.
type Removal struct {
	CRD     string `json:"crd"`
	Member  string `json:"member"`
	Version string `json:"version"`
	// Reason is "absent" (no longer listed) or "unserved" (served: false).
	Reason string `json:"reason"`
	// FromTag is the earlier-line release cited for the version.
	FromTag  string `json:"fromTag"`
	FromPath string `json:"fromPath"`
	// FromStartLine..FromEndLine is the version's entry at FromTag.
	FromStartLine int    `json:"fromStartLine"`
	FromEndLine   int    `json:"fromEndLine"`
	ToPath        string `json:"toPath"`
	// ToLine is the served: false line at the later anchor, 0 otherwise.
	ToLine int `json:"toServedLine"`
	// WasStorage: the version is the storage version of the CRD at some
	// release read (see storageHistory). Objects stored in it must be
	// migrated, and it must leave status.storedVersions, before an API
	// server accepts a definition without it.
	WasStorage bool `json:"wasStorage"`
}

// DefinitionRemoval is a CRD that a release of the later line defines
// nowhere in the repository (the listed paths hold no definition and the
// full-tree scan rules out a definition elsewhere), while an earlier
// release defines it: either the later anchor no longer defines a CRD of
// the earlier line, or a later release of the later line no longer defines
// a CRD of its anchor. It is never a rule: whether an upgraded cluster
// keeps the old definition (kubectl apply, Helm crds/) or deletes it with
// every object of it (Helm templates, GitOps pruning) depends on the
// install method and is not established. A pair with one is not
// attestable, and a removal at a later release keeps the pair's rules to
// the anchor pair.
type DefinitionRemoval struct {
	CRD     string   `json:"crd"`
	Members []string `json:"members"`
	// FromTag and FromPath are the latest release before the removal that
	// defines the CRD; AbsentAt the later-line releases that do not.
	FromTag  string   `json:"fromTag"`
	FromPath string   `json:"fromPath"`
	AbsentAt []string `json:"absentAt"`
	// Successor is the definition of the later anchor with the same kind
	// and plural under another group (a renamed API group), when exactly
	// one exists and no earlier-line release defines it. It is recorded
	// only: whether the objects of the removed definition are converted to
	// it is not established, so it is never a rule and the removal still
	// keeps the pair from being attestable.
	Successor string `json:"successor,omitempty"`
}

// StorageHistory is every storage version one CRD has at the releases read.
type StorageHistory struct {
	CRD      string   `json:"crd"`
	Versions []string `json:"versions"`
}

// UnlistedRemoval is a version that a definition outside the listed paths
// (a file of class extra, such as Rook's deploy/examples/csi-operator.yaml)
// serves in the earlier line and that no file of the later line serves. It
// is recorded, never a rule: the file is not a listed path.
type UnlistedRemoval struct {
	Member  string `json:"member"`
	FromTag string `json:"fromTag"`
	Path    string `json:"path"`
}

// StorageChange records a CRD whose storage version differs between the
// anchors. It is never a removal by itself.
type StorageChange struct {
	CRD     string `json:"crd"`
	Earlier string `json:"from"`
	Later   string `json:"to"`
}

// PairProof is recorded in the run manifest for every pair.
type PairProof struct {
	Target         string          `json:"target"`
	FactID         string          `json:"factId"`
	From           *Inventory      `json:"from"`
	To             *Inventory      `json:"to"`
	Lines          *LinesRecord    `json:"lines,omitempty"`
	Removals       []Removal       `json:"removals"`
	StorageChanges []StorageChange `json:"storageChanges"`
	// DefinitionsRemoved are the CRDs a release of the later line no
	// longer defines.
	DefinitionsRemoved []DefinitionRemoval `json:"definitionsRemoved"`
	// StorageHistory is the storage versions of every CRD at the releases
	// read.
	StorageHistory []StorageHistory `json:"storageHistory"`
	// UnlistedRemovals are versions served outside the listed paths in the
	// earlier line and nowhere in the later line.
	UnlistedRemovals []UnlistedRemoval `json:"unlistedRemovals"`
	// ChannelRetained are versions the declared channel stops serving that
	// another install channel of the project still serves at a release of
	// the later line (Target.Channels): no rule is derived for them. It is
	// absent for a project with one install.
	ChannelRetained []ChannelRetained `json:"channelRetained,omitempty"`
	Completeness    *Completeness     `json:"completeness,omitempty"`
	// Variants are the accepted second sets per release (variants.go);
	// absent when there are none.
	Variants []ReleaseVariants `json:"variants,omitempty"`
	// DefinitionRules says, per definition of DefinitionsRemoved, which rule
	// was emitted or why none was; absent while removedDefinitions is off.
	DefinitionRules []DefinitionRuleDecision `json:"definitionRules,omitempty"`
}

// ChannelRetained is a member removed from the declared channel and still
// served by another channel, with the first release of the later line that
// serves it there.
type ChannelRetained struct {
	CRD     string `json:"crd"`
	Member  string `json:"member"`
	Channel string `json:"channel"`
	ToTag   string `json:"toTag"`
}

// LinesRecord is every release of both lines and whether the pair's rules
// hold for the whole lines.
type LinesRecord struct {
	From     LineRecord `json:"from"`
	To       LineRecord `json:"to"`
	LineWide bool       `json:"lineWide"`
	// NotLineWide says why the rules hold for the anchor pair only.
	NotLineWide []string `json:"notLineWide"`
}

// LineRecord is one line and each of its releases.
type LineRecord struct {
	Line string    `json:"line"`
	Tags []LineTag `json:"tags"`
}

// LineTag is one release of a line: its inventory and scan in brief, and
// how its served versions differ from the line's anchor.
type LineTag struct {
	Tag      string `json:"tag"`
	Commit   string `json:"commit"`
	Complete bool   `json:"complete"`
	Problem  string `json:"problem,omitempty"`
	CRDs     int    `json:"crds"`
	// Added and Dropped are served members relative to the anchor.
	Added   []string `json:"added"`
	Dropped []string `json:"dropped"`
	// ScanClean is the full-tree scan's verdict; ScanFindings its
	// findings other than copies.
	ScanClean    bool      `json:"scanClean"`
	ScanFindings []Finding `json:"scanFindings"`
}

// Hop shapes of a pair.
const (
	// HopPreviousMinor: consecutive minor lines of one major, M.(m-1) ->
	// M.m, the only shape a line attestation covers.
	HopPreviousMinor = "previous-minor"
	// HopMajor: the last line of one major to the first of the next.
	HopMajor = "major"
	// HopSkippedMinor: minor numbers are skipped within one major.
	HopSkippedMinor = "skipped-minor"
)

// Completeness is the account a line attestation of the later line would
// rest on (it is recorded, not acted on, by this version). It covers the
// repository's own files at every release of both lines, outside nothing:
// definitions from other repositories (Helm chart dependencies, remote
// kustomize resources), release assets and sources the scan does not read
// (ScanRecord.NotRead) are not established, and a pair that has them is
// not attestable when the scan sees them. A definition of class unattributed
// is established as carried only: an account that holds still counts them,
// per release read, among its reasons.
type Completeness struct {
	// Declared: every listed path was read completely at every release of
	// both lines.
	Declared bool `json:"declared"`
	// Scan: the full-tree scan is clean at every release of both lines.
	Scan bool `json:"scan"`
	// LineWide: every rule of the pair ranges over both whole lines.
	LineWide bool `json:"lineWide"`
	// Hop is the shape of the pair: previous-minor, major or
	// skipped-minor. Only previous-minor is attestable.
	Hop        string   `json:"hop"`
	Attestable bool     `json:"attestable"`
	Reasons    []string `json:"reasons"`
	// ExcludedChanges records sealed excluded files whose bytes differed
	// between releases of the pair and that were accepted because what each
	// file hides (its class, reason and external references) did not change;
	// absent when none changed or when the file was refused.
	ExcludedChanges []ExcludedChange `json:"excludedChanges,omitempty"`
}

// ExcludedChange records one accepted byte change of a sealed excluded file
// between two releases of a pair, with both digests so a reader can inspect
// both versions of the file.
type ExcludedChange struct {
	Path       string `json:"path"`
	FromTag    string `json:"fromTag"`
	FromSHA256 string `json:"fromSha256"`
	ToTag      string `json:"toTag"`
	ToSHA256   string `json:"toSha256"`
	Class      string `json:"class"`
	Reason     string `json:"reason"`
}

// tagState is everything read at one release.
type tagState struct {
	tag     extract.Tag
	version string
	inv     *Inventory
	err     error
	scan    *ScanRecord
	served  map[string]bool
	byName  map[string]*CRD
	// channelServed maps each member served by another install channel to
	// the first such channel (Target.Channels).
	channelServed map[string]string
	// channelDefines holds the names of the CRDs another install channel
	// defines at the release.
	channelDefines map[string]bool
}

func (s *tagState) complete() bool { return s.err == nil && s.inv != nil && s.inv.Complete }

func (s *tagState) scanClean() bool { return s.complete() && s.scan.Clean() }

// gone reports that a CRD has no definition anywhere at this release: not
// under the listed paths, and a complete scan of the rest of the tree in
// which every CRD-like file was read and none defines it.
func (s *tagState) gone(name string) bool {
	return s.complete() && s.byName[name] == nil && !s.scan.holds(name) && !s.channelDefines[name]
}

func (x *Extractor) readTag(ctx context.Context, r extract.PinnedReader, repo extract.RepoRef, tag extract.Tag, version string) (*tagState, error) {
	st := &tagState{tag: tag, version: version, served: map[string]bool{}, byName: map[string]*CRD{}, channelServed: map[string]string{}, channelDefines: map[string]bool{}}
	st.inv, st.err = x.inventory(r, repo, tag.Name, tag.Commit, version)
	if st.err != nil {
		if _, ok := asProblem(st.err); !ok {
			return nil, st.err
		}
		return st, nil
	}
	sc, err := x.scan(ctx, r, repo, tag.Commit, st.inv)
	if err != nil {
		return nil, err
	}
	st.scan = sc
	if x.target.Component == antreaComponent {
		attributed, err := x.attributedAntreaInventory(repo, st.inv, sc.AntreaModes)
		if err != nil {
			st.err = err
			return st, nil
		}
		st.inv = attributed
	}
	inv := *st.inv
	inv.Scan = sc
	st.inv = &inv
	for i := range st.inv.CRDs {
		c := &st.inv.CRDs[i]
		st.byName[c.Name] = c
		for _, v := range c.Versions {
			if v.Served {
				st.served[member(c.Group, v.Name, c.Kind)] = true
			}
		}
	}
	for _, ch := range st.inv.Channels {
		for _, c := range ch.CRDs {
			st.channelDefines[c.Name] = true
			for _, v := range c.Versions {
				if m := member(c.Group, v.Name, c.Kind); v.Served && st.channelServed[m] == "" {
					st.channelServed[m] = ch.Name
				}
			}
		}
	}
	return st, nil
}

// Extract implements extract.Extractor.
func (x *Extractor) Extract(ctx context.Context, r extract.PinnedReader, pair extract.VersionPair) (extract.Extraction, error) {
	if _, err := x.freezeIndex(); err != nil {
		return extract.Extraction{}, err
	}
	if !x.Applies(pair.Repo) {
		return extract.Extraction{}, fmt.Errorf("repository %s", pair.Repo.Key)
	}
	proof := PairProof{Target: x.target.Project, FactID: x.target.FactID(), Removals: []Removal{}, StorageChanges: []StorageChange{}, DefinitionsRemoved: []DefinitionRemoval{}, StorageHistory: []StorageHistory{}, UnlistedRemovals: []UnlistedRemoval{}}
	withhold := func(err error) (extract.Extraction, error) {
		if p, ok := asProblem(err); ok {
			// A withheld pair writes one side only (the later-tag inventory
			// with its findings when it was read): its proof is never a
			// usable two-sided read.
			shown := proof
			if shown.To != nil {
				shown.From = nil
			}
			return extract.Extraction{}, &extract.Withheld{Reason: p.msg, Proof: shown}
		}
		return extract.Extraction{}, err
	}
	if !x.target.pairWithinCeiling(pair) {
		return withhold(problemf("the pair is not two releases below maxBefore %d.%d.0 of the target: from that release on the listed paths are not reviewed", x.target.MaxBefore[0], x.target.MaxBefore[1]))
	}
	fromLine := x.lineFor(pair.FromTag, pair.FromCommit, pair.From)
	toLine := x.lineFor(pair.ToTag, pair.ToCommit, pair.To)
	// The anchors decide whether the pair is derived at all.
	fa, err := x.readTag(ctx, r, pair.Repo, fromLine.Tags[0], fromLine.Versions[0])
	if err != nil {
		return withhold(err)
	}
	proof.From = fa.inv
	if !fa.complete() {
		return withhold(problemf("at %s: %s", pair.FromTag, problemOf(fa)))
	}
	ta, err := x.readTag(ctx, r, pair.Repo, toLine.Tags[0], toLine.Versions[0])
	if err != nil {
		return withhold(err)
	}
	proof.To = ta.inv
	if !ta.complete() {
		return withhold(problemf("at %s: %s", pair.ToTag, problemOf(ta)))
	}
	for _, l := range []*releaseLine{fromLine, toLine} {
		if l.Problem != "" {
			return withhold(problemf("line %s: %s", l.key(), l.Problem))
		}
	}
	for _, st := range []*tagState{fa, ta} {
		if c := st.scan.conflicts(); len(c) > 0 {
			return withhold(problemf("at %s: %s defines %s differently from the listed paths (%s)", st.tag.Name, c[0].Path, strings.Join(c[0].CRDs, ", "), c[0].Detail))
		}
	}
	if err := sameIdentity([]*tagState{fa, ta}); err != nil {
		return withhold(err)
	}
	// Every other release of both lines.
	var fromTags, toTags []*tagState
	for i, l := range []*releaseLine{fromLine, toLine} {
		for j, t := range l.Tags {
			var st *tagState
			switch {
			case j == 0 && i == 0:
				st = fa
			case j == 0:
				st = ta
			default:
				if st, err = x.readTag(ctx, r, pair.Repo, t, l.Versions[j]); err != nil {
					return withhold(err)
				}
			}
			if i == 0 {
				fromTags = append(fromTags, st)
			} else {
				toTags = append(toTags, st)
			}
		}
	}
	lines := &LinesRecord{From: lineRecord(fromLine, fromTags), To: lineRecord(toLine, toTags), NotLineWide: []string{}}
	proof.Lines = lines
	for _, f := range fa.inv.CRDs {
		if t := ta.byName[f.Name]; t != nil && f.StorageVersion != t.StorageVersion {
			proof.StorageChanges = append(proof.StorageChanges, StorageChange{CRD: f.Name, Earlier: f.StorageVersion, Later: t.StorageVersion})
		}
	}
	lines.NotLineWide = lineWideProblems(fromTags, toTags)
	laterDefs, laterProblems := laterLineRemovals(toTags)
	lines.NotLineWide = append(lines.NotLineWide, laterProblems...)
	var removals []Removal
	var defsRemoved []DefinitionRemoval
	if len(lines.NotLineWide) == 0 {
		removals, defsRemoved, lines.NotLineWide, err = lineRemovals(fromTags, toTags)
		if err != nil {
			return withhold(err)
		}
	}
	lines.LineWide = len(lines.NotLineWide) == 0
	if !lines.LineWide {
		if removals, defsRemoved, err = anchorRemovals(fa, ta); err != nil {
			return withhold(err)
		}
	}
	scope := toTags
	if !lines.LineWide {
		scope = []*tagState{ta}
	}
	removals, proof.ChannelRetained = dropChannelRetained(removals, scope)
	setSuccessors(defsRemoved, fromTags, ta)
	all := append(append([]*tagState{}, fromTags...), toTags...)
	history := storageHistory(all)
	for i := range removals {
		removals[i].WasStorage = slicesContains(history[removals[i].CRD], removals[i].Version)
	}
	proof.StorageHistory = storageRecords(history)
	proof.Removals = append([]Removal{}, removals...)
	proof.DefinitionsRemoved = append(append([]DefinitionRemoval{}, defsRemoved...), laterDefs...)
	proof.UnlistedRemovals = unlistedRemovals(fromTags, toTags)
	proof.Variants = releaseVariants(all)
	if err := retainedByVariant(removals, toTags); err != nil {
		return withhold(err)
	}
	byCRD := map[string][]Removal{}
	var names []string
	for _, rm := range removals {
		if byCRD[rm.CRD] == nil {
			names = append(names, rm.CRD)
		}
		byCRD[rm.CRD] = append(byCRD[rm.CRD], rm)
	}
	sort.Strings(names)
	states := map[string]*tagState{}
	for _, st := range append(append([]*tagState{}, fromTags...), toTags...) {
		states[st.tag.Name] = st
	}
	if len(names) > 0 && (lineattest.CalverComponent(x.target.Component) || lineattest.PublishedLineComponent(x.target.Component)) {
		// Rule bounds are minor lines of one major; a calendar line or a
		// published line has none.
		return withhold(problemf("a removal under the %s release scheme is not derived: rules for calendar lines are not defined", x.target.ReleaseScheme))
	}
	var out []extract.Candidate
	var suppressed []string
	seenSuppressed := map[string]bool{}
	for _, name := range names {
		f, _, err := removalDefinitions(states, fa, ta, byCRD[name])
		if err != nil {
			return withhold(err)
		}
		owner, attribution := x.index.OwnerOf(f.Group, f.Kind)
		if attribution != customresources.Owned || owner != x.target.Project {
			identity := f.Group + "/" + f.Kind
			if !seenSuppressed[identity] {
				suppressed = append(suppressed, identity)
				seenSuppressed[identity] = true
			}
			continue
		}
		c, err := x.candidate(pair, fromLine, toLine, states, fa, ta, byCRD[name], lines.LineWide)
		if err != nil {
			return withhold(err)
		}
		out = append(out, c)
	}
	if x.removedDefinitions {
		defRules, decisions, err := x.removedDefinitionRules(ctx, r, pair, fromLine, toLine, fromTags, toTags, defsRemoved, lines.LineWide)
		if err != nil {
			return withhold(err)
		}
		out = append(out, defRules...)
		proof.DefinitionRules = decisions
	}
	if err := uniqueIDs(out); err != nil {
		return withhold(err)
	}
	// A rule must not forbid a version that an unread or templated CRD
	// source at the later anchor may still serve.
	if u := ta.scan.unreadable(); (len(names) > 0 || x.removedDefinitions && len(defsRemoved) > 0) && len(u) > 0 {
		return withhold(problemf("at %s: %s is %s (%s): a version the rules forbid may still be served there", ta.tag.Name, u[0].Path, u[0].Class, u[0].Detail))
	}
	proof.Completeness = completeness(x.target.Component, fromLine, toLine, fromTags, toTags, lines, proof.DefinitionsRemoved, proof.UnlistedRemovals)
	proof.Completeness.refuseLosses(listedLosses(fromTags, toTags, proof.DefinitionsRemoved, removals))
	proof.Completeness.refuseLosses(unlistedLosses(fromTags, toTags, removals))
	proof.Completeness.refuseLosses(variantLosses(fromTags, toTags))
	losses, excludedChanges := hiddenLosses(fromTags, toTags)
	proof.Completeness.refuseLosses(losses)
	if len(excludedChanges) > 0 {
		proof.Completeness.ExcludedChanges = excludedChanges
	}
	res := extract.Extraction{Candidates: out, Proof: proof}
	att, why := x.attestation(pair, fromLine, toLine, fa, ta, out, proof.Completeness, states)
	if len(suppressed) > 0 {
		sort.Strings(suppressed)
		att = nil
		if why != "" {
			why += "; "
		}
		why += "removals not attributed uniquely to " + x.target.Project + ": " + strings.Join(suppressed, ", ")
	}
	if att != nil {
		res.Attestations = []extract.AttestationCandidate{*att}
	} else {
		res.NotAttested = why
	}
	return res, nil
}

// dropChannelRetained removes from removals every member that another
// install channel still serves at one of the later-line releases in scope:
// the rule would forbid a version that a user of that channel can still
// use. The dropped members are returned for the proof, one per member, in
// the order of removals, with the first release that serves them.
func dropChannelRetained(removals []Removal, scope []*tagState) ([]Removal, []ChannelRetained) {
	var kept []Removal
	var retained []ChannelRetained
	for _, rm := range removals {
		var channel, tag string
		for _, st := range scope {
			if c := st.channelServed[rm.Member]; c != "" {
				channel, tag = c, st.tag.Name
				break
			}
		}
		if channel == "" {
			kept = append(kept, rm)
			continue
		}
		retained = append(retained, ChannelRetained{CRD: rm.CRD, Member: rm.Member, Channel: channel, ToTag: tag})
	}
	return kept, retained
}

// attestation states that the pair's rules are every rule of the
// custom-resource version family for the later line, or says why it does
// not. It attests only a pair whose derivation is complete enough
// (completeness.attestable: every release of both lines read completely, a
// clean scan of the whole tree at each, rules over both whole lines, no
// definition removed), of the family's hop shape (the next minor line of
// the same major), for a target that attests and a component the family
// covers. The attestation names every release of both lines it read, so it
// covers no release published later.
func (x *Extractor) attestation(pair extract.VersionPair, fromLine, toLine *releaseLine, fa, ta *tagState, rules []extract.Candidate, c *Completeness, states map[string]*tagState) (*extract.AttestationCandidate, string) {
	family, _ := lineattest.LookupFamily(lineattest.FamilyCustomResourceVersions)
	switch {
	case x.target.Remote != nil:
		return nil, "the target installs from another repository from some line on: its lines are not attested"
	case len(x.target.Channels) > 0 && !x.target.ProfileAttestation:
		return nil, "the project ships more than one install channel: its lines are not attested"
	case !x.target.Attest:
		return nil, "the target does not attest its lines (attest is off in its target file)"
	case !family.Admits(x.target.Component):
		return nil, "the custom-resource version family does not cover " + x.target.Component
	case !c.Attestable:
		return nil, "the derivation does not establish the whole lines: " + strings.Join(c.Reasons, "; ")
	case hopShape(x.target.Component, fromLine, toLine) != HopPreviousMinor:
		return nil, fmt.Sprintf("%s is not the minor line after %s in the same major; only such an upgrade is attested", toLine.key(), fromLine.key())
	case !x.adjacentPublished(fromLine, toLine):
		return nil, fmt.Sprintf("%s is not the published line just below %s in the tag index; only such an upgrade is attested", fromLine.key(), toLine.key())
	}
	fromFile, toFile := firstCRDFile(fa), firstCRDFile(ta)
	if fromFile == "" || toFile == "" {
		return nil, "no CustomResourceDefinition manifest to cite at both first releases"
	}
	ids := make([]string, 0, len(rules))
	for _, r := range rules {
		ids = append(ids, r.Rule.ID)
	}
	sort.Strings(ids)
	releases := func(l *releaseLine) []lineattest.Release {
		out := make([]lineattest.Release, 0, len(l.Tags))
		for i, t := range l.Tags {
			out = append(out, lineattest.Release{Version: l.Versions[i], Commit: t.Commit})
		}
		return out
	}
	att := &extract.AttestationCandidate{
		Basis: extract.BasisMechanical, Component: x.target.Component, Line: toLine.key(), FactFamily: lineattest.FamilyCustomResourceVersions, RuleIDs: ids,
		Releases: &lineattest.Releases{From: releases(fromLine), To: releases(toLine)},
		Sources: []extract.SourceRef{
			{ID: "crds-" + slug(pair.From), Repo: pair.Repo, Commit: pair.FromCommit, Path: fromFile},
			{ID: "crds-" + slug(pair.To), Repo: pair.Repo, Commit: pair.ToCommit, Path: toFile},
		},
	}
	if x.target.ProfileAttestation {
		if err := x.installProfiles(pair.Repo, fromLine, toLine, states, att); err != nil {
			return nil, "install profile source census is incomplete"
		}
	}
	return att, ""
}

// sourceOf is the repository and commit a definition is cited at: the
// release's own, or, for a definition read from another repository (Remote),
// that repository and the full commit it was read at.
func sourceOf(repo extract.RepoRef, commit string, c *CRD) (extract.RepoRef, string) {
	if c == nil || c.Repo == "" {
		return repo, commit
	}
	other, err := extract.ParseRepo(c.Repo)
	if err != nil {
		return repo, commit
	}
	return other, c.Commit
}

// firstCRDFile is the first path, in path order, of a definition the
// release's inventory holds.
func firstCRDFile(st *tagState) string {
	first := ""
	for _, c := range st.inv.CRDs {
		if first == "" || c.Path < first {
			first = c.Path
		}
	}
	return first
}

// adjacentPublished is true for a component that is not of the published-line
// set, and for one that is when both lines are lines the extractor's own tag
// index showed and hopFrom is the highest published line below hopTo, the same
// lineattest.AdjacentPublishedLine the knowledge gate applies to the live
// tags. A line the index lists but cannot read is still a line, so it blocks
// the hop; a line the index did not show (a synthetic one-tag line) never
// passes.
func (x *Extractor) adjacentPublished(hopFrom, hopTo *releaseLine) bool {
	if !lineattest.PublishedLineComponent(x.target.Component) {
		return true
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.lines[hopFrom.key()] != hopFrom || x.lines[hopTo.key()] != hopTo {
		return false
	}
	keys := make([]string, 0, len(x.lines))
	for k := range x.lines {
		keys = append(keys, k)
	}
	prev, ok := lineattest.AdjacentPublishedLine(keys, hopTo.key())
	return ok && prev == hopFrom.key()
}

// hopShape names the shape of a pair of lines.
func hopShape(component string, from, to *releaseLine) string {
	if lineattest.PublishedLineComponent(component) {
		// Published lines: consecutive lines of the tag index, in one era;
		// whether they are consecutive is the index's (adjacentPublished).
		switch {
		case lineattest.LineHop(component, from.key(), to.key()):
			return HopPreviousMinor
		case (from.Major < lineattest.CalverMajorFrom) != (to.Major < lineattest.CalverMajorFrom):
			return HopMajor
		}
		return HopSkippedMinor
	}
	if lineattest.CalverComponent(component) {
		// Lines are calendar months: the previous line of January is
		// December of the year before, and a year is no major.
		if prev, ok := lineattest.PreviousLine(component, to.key()); ok && prev == from.key() {
			return HopPreviousMinor
		}
		return HopSkippedMinor
	}
	switch {
	case from.Major == to.Major && from.Minor+1 == to.Minor:
		return HopPreviousMinor
	case from.Major != to.Major:
		return HopMajor
	}
	return HopSkippedMinor
}

// laterLineRemovals finds the CRDs the later anchor defines that a later
// release of its line does not: a definition gone there (clean scan) is
// recorded as removed; either way the pair's rules do not hold for the
// whole later line.
func laterLineRemovals(to []*tagState) ([]DefinitionRemoval, []string) {
	ta := to[0]
	if !ta.complete() {
		return nil, nil
	}
	var defs []DefinitionRemoval
	var problems []string
	for i := range ta.inv.CRDs {
		c := &ta.inv.CRDs[i]
		var absent []string
		last := ta
		for _, st := range to[1:] {
			if !st.complete() {
				continue
			}
			if st.byName[c.Name] != nil {
				if len(absent) == 0 {
					last = st
				}
				continue
			}
			if !st.gone(c.Name) {
				problems = append(problems, fmt.Sprintf("%s: %s is not under the listed paths and the scan does not establish that it is gone", st.tag.Name, c.Name))
				continue
			}
			absent = append(absent, st.tag.Name)
		}
		if len(absent) == 0 {
			continue
		}
		problems = append(problems, fmt.Sprintf("%s: %s is no longer defined anywhere in the repository", strings.Join(absent, ", "), c.Name))
		lc := last.byName[c.Name]
		var members []string
		for _, v := range lc.Versions {
			if v.Served {
				members = append(members, member(lc.Group, v.Name, lc.Kind))
			}
		}
		sort.Strings(members)
		defs = append(defs, DefinitionRemoval{CRD: c.Name, Members: members, FromTag: last.tag.Name, FromPath: lc.Path, AbsentAt: absent})
	}
	return defs, problems
}

// storageHistory maps each CRD to every storage version it has at the
// releases read, sorted.
func storageHistory(states []*tagState) map[string][]string {
	out := map[string][]string{}
	for _, st := range states {
		if !st.complete() {
			continue
		}
		for i := range st.inv.CRDs {
			c := &st.inv.CRDs[i]
			if !slicesContains(out[c.Name], c.StorageVersion) {
				out[c.Name] = append(out[c.Name], c.StorageVersion)
				sort.Strings(out[c.Name])
			}
		}
	}
	return out
}

func storageRecords(h map[string][]string) []StorageHistory {
	out := []StorageHistory{}
	for name, vs := range h {
		out = append(out, StorageHistory{CRD: name, Versions: vs})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CRD < out[j].CRD })
	return out
}

// unlistedRemovals compares the definitions outside the listed paths that
// the inventory does not hold (class extra or unattributed, anywhere but a
// reviewed exclusion): a version one of them serves in the earlier line that
// no file of the later line serves. A definition of class unattributed does
// not block the scan, so its dropped versions are named here and in the
// losses of unlisted.go, and either keeps the pair from being attested
// (completeness).
func unlistedRemovals(from, to []*tagState) []UnlistedRemoval {
	later := map[string]bool{}
	for _, st := range to {
		if !st.complete() {
			continue
		}
		for m := range st.served {
			later[m] = true
		}
		for _, f := range st.scan.Findings {
			for _, m := range f.Served {
				later[m] = true
			}
		}
	}
	seen := map[string]bool{}
	out := []UnlistedRemoval{}
	for _, st := range from {
		if !st.complete() {
			continue
		}
		for _, f := range st.scan.Findings {
			if f.Class != ClassExtra && f.Class != ClassUnattributed {
				continue
			}
			for _, m := range f.Served {
				if later[m] || seen[m] {
					continue
				}
				seen[m] = true
				out = append(out, UnlistedRemoval{Member: m, FromTag: st.tag.Name, Path: f.Path})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Member < out[j].Member })
	return out
}

func problemOf(st *tagState) string {
	if p, ok := asProblem(st.err); ok {
		return p.msg
	}
	if st.inv != nil && st.inv.Problem != "" {
		return st.inv.Problem
	}
	return "the inventory is not complete"
}

// sameIdentity requires a CRD name to define the same group and kind at
// every release read.
func sameIdentity(states []*tagState) error {
	seen := map[string]*CRD{}
	where := map[string]string{}
	for _, st := range states {
		if !st.complete() {
			continue
		}
		for i := range st.inv.CRDs {
			c := &st.inv.CRDs[i]
			if p, ok := seen[c.Name]; ok && (p.Group != c.Group || p.Kind != c.Kind) {
				return problemf("CustomResourceDefinition %s names %s/%s at %s and %s/%s at %s", c.Name, p.Group, p.Kind, where[c.Name], c.Group, c.Kind, st.tag.Name)
			}
			seen[c.Name], where[c.Name] = c, st.tag.Name
		}
	}
	return nil
}

func lineRecord(l *releaseLine, states []*tagState) LineRecord {
	rec := LineRecord{Line: l.key(), Tags: []LineTag{}}
	anchor := states[0]
	for _, st := range states {
		lt := LineTag{Tag: st.tag.Name, Commit: st.tag.Commit, Complete: st.complete(), Added: []string{}, Dropped: []string{}, ScanFindings: []Finding{}}
		if !lt.Complete {
			lt.Problem = problemOf(st)
		} else {
			lt.CRDs = len(st.inv.CRDs)
			lt.ScanClean = st.scan.Clean()
			if !st.scan.Complete {
				lt.ScanFindings = append(lt.ScanFindings, Finding{Class: ClassUnread, Detail: st.scan.Problem})
			}
			lt.ScanFindings = append(lt.ScanFindings, st.scan.Findings...)
			if anchor.complete() {
				for m := range st.served {
					if !anchor.served[m] {
						lt.Added = append(lt.Added, m)
					}
				}
				for m := range anchor.served {
					if !st.served[m] {
						lt.Dropped = append(lt.Dropped, m)
					}
				}
				sort.Strings(lt.Added)
				sort.Strings(lt.Dropped)
			}
		}
		rec.Tags = append(rec.Tags, lt)
	}
	return rec
}

// lineWideProblems lists what keeps the pair's rules from ranging over the
// whole lines before the removals are compared: an incomplete release, a
// conflicting definition, a CRD whose group or kind changes.
func lineWideProblems(from, to []*tagState) []string {
	var out []string
	all := append(append([]*tagState{}, from...), to...)
	for _, st := range all {
		switch {
		case !st.complete():
			out = append(out, fmt.Sprintf("%s: %s", st.tag.Name, problemOf(st)))
		case len(st.scan.conflicts()) > 0:
			c := st.scan.conflicts()[0]
			out = append(out, fmt.Sprintf("%s: %s defines %s differently from the listed paths", st.tag.Name, c.Path, strings.Join(c.CRDs, ", ")))
		}
	}
	// A later-line release with an unread or templated CRD source may
	// serve a version the rules forbid.
	for _, st := range to {
		if !st.complete() {
			continue
		}
		if u := st.scan.unreadable(); len(u) > 0 {
			out = append(out, fmt.Sprintf("%s: %s is %s: a version the rules forbid may still be served there", st.tag.Name, u[0].Path, u[0].Class))
		}
	}
	if err := sameIdentity(all); err != nil {
		out = append(out, err.Error())
	}
	return out
}

// served union and intersection over releases.
func union(states []*tagState) map[string]bool {
	out := map[string]bool{}
	for _, st := range states {
		for m := range st.served {
			out[m] = true
		}
	}
	return out
}

func intersection(states []*tagState) map[string]bool {
	out := map[string]bool{}
	for m := range states[0].served {
		in := true
		for _, st := range states[1:] {
			if !st.served[m] {
				in = false
				break
			}
		}
		if in {
			out[m] = true
		}
	}
	return out
}

// lineRemovals derives the removals of the whole lines: every member some
// earlier-line release serves that no later-line release serves. It also
// returns why the lines do not support a line-wide rule: a member served
// in the earlier line that some later-line releases serve and others do
// not, or a removed definition that is not gone from the whole repository
// at every later-line release that lacks it.
func lineRemovals(from, to []*tagState) ([]Removal, []DefinitionRemoval, []string, error) {
	uf, ut, it := union(from), union(to), intersection(to)
	var notLineWide []string
	var flapping []string
	for m := range uf {
		if ut[m] && !it[m] {
			flapping = append(flapping, m)
		}
	}
	sort.Strings(flapping)
	for _, m := range flapping {
		notLineWide = append(notLineWide, fmt.Sprintf("%s is served by some releases of the later line and not by others", m))
	}
	ta := to[0]
	// Every CRD some earlier-line release defines.
	defined := map[string]bool{}
	var names []string
	for _, st := range from {
		for i := range st.inv.CRDs {
			if n := st.inv.CRDs[i].Name; !defined[n] {
				defined[n] = true
				names = append(names, n)
			}
		}
	}
	sort.Strings(names)
	var out []Removal
	var defs []DefinitionRemoval
	for _, name := range names {
		var removed []string
		for _, st := range from {
			c := st.byName[name]
			if c == nil {
				continue
			}
			for _, v := range c.Versions {
				m := member(c.Group, v.Name, c.Kind)
				if v.Served && !ut[m] && !slicesContains(removed, m) {
					removed = append(removed, m)
				}
			}
		}
		if len(removed) == 0 {
			continue
		}
		absentAt := []*tagState{}
		for _, st := range to {
			if st.byName[name] == nil {
				absentAt = append(absentAt, st)
			}
		}
		// A definition missing at the later anchor without a clean scan
		// there is not line-wide (the anchor is in absentAt); the anchor
		// comparison then withholds the pair.
		for _, st := range absentAt {
			if !st.gone(name) {
				notLineWide = append(notLineWide, fmt.Sprintf("%s: %s is not under the listed paths and the scan is not clean", st.tag.Name, name))
			}
		}
		sort.Strings(removed)
		if ta.byName[name] == nil {
			defs = append(defs, definitionRemoval(name, removed, from, absentAt))
			continue
		}
		for _, m := range removed {
			rm, err := removalFor(name, m, from, ta)
			if err != nil {
				return nil, nil, nil, err
			}
			out = append(out, rm)
		}
	}
	return out, defs, notLineWide, nil
}

// definitionRemoval records a CRD the later anchor defines nowhere, citing
// the latest earlier-line release that defines it.
func definitionRemoval(name string, members []string, from, absentAt []*tagState) DefinitionRemoval {
	d := DefinitionRemoval{CRD: name, Members: members, AbsentAt: []string{}}
	for _, st := range absentAt {
		d.AbsentAt = append(d.AbsentAt, st.tag.Name)
	}
	for i := len(from) - 1; i >= 0; i-- {
		if c := from[i].byName[name]; c != nil {
			d.FromTag, d.FromPath = from[i].tag.Name, c.Path
			break
		}
	}
	return d
}

// setSuccessors records, for each definition the later anchor no longer
// defines, the one definition of the later anchor with the same kind and
// plural under another group, when there is exactly one and no
// earlier-line release defines it.
func setSuccessors(defs []DefinitionRemoval, from []*tagState, ta *tagState) {
	for i := range defs {
		var old *CRD
		for j := len(from) - 1; j >= 0 && old == nil; j-- {
			if from[j].complete() {
				old = from[j].byName[defs[i].CRD]
			}
		}
		if old == nil {
			continue
		}
		var found []string
		for k := range ta.inv.CRDs {
			c := &ta.inv.CRDs[k]
			if c.Kind == old.Kind && c.Plural == old.Plural && c.Group != old.Group {
				found = append(found, c.Name)
			}
		}
		if len(found) != 1 {
			continue
		}
		earlier := false
		for _, st := range from {
			earlier = earlier || (st.complete() && st.byName[found[0]] != nil)
		}
		if !earlier {
			defs[i].Successor = found[0]
		}
	}
}

func slicesContains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// removalFor cites a removed member: the earlier-line anchor when it serves
// the member, otherwise the highest earlier-line release that does; and the
// later anchor's state of the version.
func removalFor(name, m string, from []*tagState, ta *tagState) (Removal, error) {
	var cite *tagState
	var entry CRDVersion
	var crd *CRD
	for i := len(from) - 1; i >= 0; i-- {
		st := from[i]
		c := st.byName[name]
		if c == nil {
			continue
		}
		for _, v := range c.Versions {
			if v.Served && member(c.Group, v.Name, c.Kind) == m && (cite == nil || i == 0) {
				cite, entry, crd = st, v, c
			}
		}
	}
	if cite == nil {
		return Removal{}, fmt.Errorf("internal: no earlier release serves %s", m)
	}
	rm := Removal{CRD: name, Member: m, Version: entry.Name, FromTag: cite.tag.Name, FromPath: crd.Path, FromStartLine: entry.StartLine, FromEndLine: entry.EndLine}
	if entry.SourcePath != "" {
		rm.FromPath = entry.SourcePath
	}
	t := ta.byName[name]
	if t == nil {
		return Removal{}, fmt.Errorf("internal: %s is not defined at %s", name, ta.tag.Name)
	}
	rm.ToPath = t.Path
	if t.VersionsPath != "" {
		rm.ToPath = t.VersionsPath
	}
	lv, present := t.version(entry.Name)
	switch {
	case !present:
		rm.Reason = ReasonAbsent
	case !lv.Served:
		rm.Reason, rm.ToLine = ReasonUnserved, lv.ServedLine
		if lv.SourcePath != "" {
			rm.ToPath = lv.SourcePath
		}
	default:
		return Removal{}, fmt.Errorf("internal: %s is served at %s", m, ta.tag.Name)
	}
	return rm, nil
}

// anchorRemovals compares the two anchors only, as version 1 did, except
// that a definition missing from the later anchor is recorded as removed
// (not withheld) when the whole repository is established at that release
// and holds it nowhere.
func anchorRemovals(fa, ta *tagState) ([]Removal, []DefinitionRemoval, error) {
	var out []Removal
	var defs []DefinitionRemoval
	for i := range fa.inv.CRDs {
		f := &fa.inv.CRDs[i]
		t := ta.byName[f.Name]
		if t == nil && !ta.gone(f.Name) {
			return nil, nil, problemf("CustomResourceDefinition %s at %s is not under the listed paths at %s and the rest of the repository is not established (scan not clean): a removed definition cannot be told from a moved one", f.Name, fa.tag.Name, ta.tag.Name)
		}
		var removed []string
		for _, v := range f.Versions {
			if m := member(f.Group, v.Name, f.Kind); v.Served && !ta.served[m] {
				removed = append(removed, m)
			}
		}
		sort.Strings(removed)
		if t == nil {
			defs = append(defs, definitionRemoval(f.Name, removed, []*tagState{fa}, []*tagState{ta}))
			continue
		}
		for _, m := range removed {
			rm, err := removalFor(f.Name, m, []*tagState{fa}, ta)
			if err != nil {
				return nil, nil, err
			}
			out = append(out, rm)
		}
	}
	return out, defs, nil
}

func completeness(component string, fromLine, toLine *releaseLine, from, to []*tagState, lines *LinesRecord, defs []DefinitionRemoval, unlisted []UnlistedRemoval) *Completeness {
	c := &Completeness{Declared: true, Scan: true, LineWide: lines.LineWide, Hop: hopShape(component, fromLine, toLine), Reasons: []string{}}
	legacy := false
	for _, st := range append(append([]*tagState{}, from...), to...) {
		if !st.complete() {
			c.Declared = false
			c.Scan = false
			c.Reasons = append(c.Reasons, fmt.Sprintf("%s: the listed paths are not complete", st.tag.Name))
			continue
		}
		if !st.scan.Clean() {
			c.Scan = false
			var classes []string
			seen := map[string]bool{}
			for _, f := range st.scan.Findings {
				if !f.blocks() {
					continue
				}
				k := f.Class
				if f.Location != "" {
					k += " (" + f.Location + ")"
				}
				if !seen[k] {
					seen[k] = true
					classes = append(classes, k)
				}
			}
			if !st.scan.Complete {
				classes = append(classes, "incomplete")
			}
			sort.Strings(classes)
			c.Reasons = append(c.Reasons, fmt.Sprintf("%s: the full-tree scan found %s files", st.tag.Name, strings.Join(classes, ", ")))
		}
		// No line attestation over a v1beta1 definition left out beside a
		// v1 one: a rule speaks for the listed v1 definition, and a cluster
		// before 1.22 installed from the v1beta1 document serves what that
		// document states.
		if n := supersededCount(st.inv, st.scan); n > 0 {
			legacy = true
			c.Reasons = append(c.Reasons, fmt.Sprintf("%s: %d %s %s: a line attestation names what the listed v1 definitions serve", st.tag.Name, n, crdAPIVersionV1beta1, legacyLeftOutText))
		}
		// The gap is written: a release whose scan recorded definitions of
		// class unattributed counts them, once per release read, in the
		// order of the releases. The count refuses nothing: the attestation
		// speaks for the listed definitions only, and the record says how
		// many it does not speak for.
		if n := unattributedCount(st.scan); n > 0 {
			noun, verb := "definitions", "are"
			if n == 1 {
				noun, verb = "definition", "is"
			}
			c.Reasons = append(c.Reasons, fmt.Sprintf("%s: %d %s outside the listed paths %s %s", st.tag.Name, n, noun, verb, unattributedCountText))
		}
	}
	if !lines.LineWide {
		c.Reasons = append(c.Reasons, "the rules hold for the anchor pair only")
	}
	if c.Hop != HopPreviousMinor {
		c.Reasons = append(c.Reasons, fmt.Sprintf("the pair is a %s hop: a line attestation covers only the previous minor line", c.Hop))
	}
	for _, d := range defs {
		where := "the later line"
		if len(d.AbsentAt) > 0 {
			where = strings.Join(d.AbsentAt, ", ")
		}
		reason := fmt.Sprintf("%s no longer defines %s: whether an upgraded cluster keeps the old definition or deletes it with its objects depends on the install method and is not established", where, d.CRD)
		if d.Successor != "" {
			reason += fmt.Sprintf("; a definition of kind %s exists as %s; whether objects are converted is not established", kindOf(d.CRD, from), d.Successor)
		}
		c.Reasons = append(c.Reasons, reason)
	}
	for _, u := range unlisted {
		c.Reasons = append(c.Reasons, fmt.Sprintf("%s is served outside the listed paths (%s at %s) and by no file of the later line", u.Member, u.Path, u.FromTag))
	}
	if problems := antreaModeProblems(component, append(append([]*tagState{}, from...), to...)); len(problems) > 0 {
		c.Scan = false
		c.Reasons = append(c.Reasons, problems...)
	}
	// A pair that holds an unlisted removal is never attestable. An extra
	// definition already keeps the scan from being clean; an unattributed
	// one does not block, so the removal is refused here, by its own term.
	c.Attestable = c.Declared && c.Scan && c.LineWide && c.Hop == HopPreviousMinor && len(defs) == 0 && !legacy && len(unlisted) == 0
	return c
}

// legacyLeftOutText is the middle of the completeness reason that counts the
// v1beta1 definitions a release read left out beside v1 ones. The oracle
// knows the reason by it.
const legacyLeftOutText = "definition(s) beside v1 definitions of the same name were left out"

// unattributedCountText ends the completeness reason that counts, per release
// read, the definitions the scan recorded with the class unattributed: the
// words of the class, never one that says whose definitions they are or
// whether they are installed.
const unattributedCountText = "recorded, not attributed, and covered by no rule"

// unattributedCount counts the definitions a release's scan recorded with the
// class unattributed, by name: two files of one definition count once.
func unattributedCount(scan *ScanRecord) int {
	if scan == nil {
		return 0
	}
	names := map[string]bool{}
	for _, f := range scan.Findings {
		if f.Class == ClassUnattributed {
			for _, c := range f.CRDs {
				names[c] = true
			}
		}
	}
	return len(names)
}

// UnattributedFindings reports whether the proof holds, at any release of
// both lines, a finding of class unattributed in the open tree and under a
// default-excluded directory. The result line counts an attested pair once
// for each place: a count of attestations, never of covered definitions.
func (p PairProof) UnattributedFindings() (openTree, defaultDir bool) {
	if p.Lines == nil {
		return
	}
	for _, line := range []LineRecord{p.Lines.From, p.Lines.To} {
		for i := range line.Tags {
			for _, f := range line.Tags[i].ScanFindings {
				if f.Class != ClassUnattributed {
					continue
				}
				if f.Location == "" {
					openTree = true
				} else if strings.HasPrefix(f.Location, "default: ") {
					defaultDir = true
				}
			}
		}
	}
	return
}

// supersededCount counts the v1beta1 definitions a complete release read
// left out beside v1 definitions of the same name: the notes of the listed
// paths (also those of another repository the release installs from), the
// notes of every install channel, and the superseded copies of its scan. A
// superseded copy is a finding of class legacy-copy whose superseded texts
// are not empty; the class alone never counts, an agreeing copy is a legacy
// copy too.
func supersededCount(inv *Inventory, scan *ScanRecord) int {
	n := len(inv.Legacy)
	for i := range inv.Channels {
		n += len(inv.Channels[i].Legacy)
	}
	if scan == nil {
		return n
	}
	for _, f := range scan.Findings {
		if f.Class == ClassLegacyCopy && len(f.superseded) > 0 {
			n++
		}
	}
	return n
}

// kindOf is the kind of a definition some release of the earlier line
// holds.
func kindOf(name string, from []*tagState) string {
	for _, st := range from {
		if st.complete() && st.byName[name] != nil {
			return st.byName[name].Kind
		}
	}
	return ""
}

// nameSlug turns a CRD name into a rule id part without collisions: a
// hyphen becomes two hyphens and a dot one. Valid names never hold ".-",
// "-." or "..", so the mapping is injective on them.
func nameSlug(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(s), "-", "--"), ".", "-")
}

func channelNames(t Target) string {
	names := make([]string, 0, len(t.Channels))
	for _, c := range t.Channels {
		names = append(names, c.Name)
	}
	return strings.Join(names, ", ")
}

func slug(s string) string {
	return strings.NewReplacer(".", "-", "_", "-").Replace(strings.ToLower(s))
}

// uniqueIDs withholds a pair whose rules would share an id: the run would
// otherwise fail as a whole.
func uniqueIDs(cands []extract.Candidate) error {
	seen := map[string]bool{}
	for _, c := range cands {
		if seen[c.Rule.ID] {
			return problemf("two rules would have the id %s", c.Rule.ID)
		}
		seen[c.Rule.ID] = true
	}
	return nil
}

// versionRank orders Kubernetes version names: GA above beta above alpha,
// then by major and stability number; other names sort lowest.
func versionRank(v string) [3]int {
	m := kubeVersionRE.FindStringSubmatch(v)
	if m == nil {
		return [3]int{-1, 0, 0}
	}
	major, _ := strconv.Atoi(m[1])
	n, _ := strconv.Atoi(m[3])
	stab := 2
	switch m[2] {
	case "alpha":
		stab = 0
	case "beta":
		stab = 1
	}
	return [3]int{stab, major, n}
}

var kubeVersionRE = regexp.MustCompile(`^v([0-9]+)(?:(alpha|beta)([0-9]+))?$`)

func higher(a, b string) bool {
	x, y := versionRank(a), versionRank(b)
	for i := range x {
		if x[i] != y[i] {
			return x[i] > y[i]
		}
	}
	return a > b
}

// replacement is the highest version the later CRD serves, "" when none.
func replacement(t *CRD) string {
	best := ""
	if t == nil {
		return best
	}
	for _, v := range t.Versions {
		if v.Served && (best == "" || higher(v.Name, best)) {
			best = v.Name
		}
	}
	return best
}

// nextAction tells the user what to do before the upgrade. A removed version
// that was ever a storage version may still hold stored objects and stay
// listed in status.storedVersions, and an API server refuses a definition
// that drops a stored version: the objects are migrated first.
func nextAction(f *CRD, repl string, stored []string, to string) string {
	api := fmt.Sprintf("identify a supported migration for %s manifests/clients", f.Kind)
	if repl != "" {
		api = fmt.Sprintf("migrate %s manifests/clients to %s/%s", f.Kind, f.Group, repl)
	}
	next := fmt.Sprintf("%s; for managed objects, follow supported controller migration or investigate before upgrade to %s", api, to)
	if len(stored) > 0 {
		next = "verify completed storage migration before removing old status.storedVersions; " + next
	}
	return next
}

// lineRange is the range of a line-wide rule. Consecutive minor lines of one
// major take the release-boundary shape (the later line's first release is
// the boundary); any other pair of lines (a new major, skipped minor
// numbers) ranges over each whole line without a boundary.
func lineRange(from, to *releaseLine, fromSource, toSource string) *constraintengine.VersionRange {
	at := func(major, minor int) string { return fmt.Sprintf("%d.%d.0", major, minor) }
	r := &constraintengine.VersionRange{
		From: constraintengine.VersionBound{Gte: at(from.Major, from.Minor), Lt: at(from.Major, from.Minor+1)},
		To:   constraintengine.VersionBound{Gte: at(to.Major, to.Minor), Lt: at(to.Major, to.Minor+1)},
	}
	if from.Major == to.Major && from.Minor+1 == to.Minor {
		r.Bounds = []constraintengine.RangeBound{
			{Bound: "from.gte", Basis: constraintengine.BasisPreviousMinorLine, SourceID: fromSource},
			{Bound: "from.lt", Basis: constraintengine.BasisRemovedInRelease, SourceID: fromSource},
			{Bound: "to.gte", Basis: constraintengine.BasisRemovedInRelease, SourceID: toSource},
			{Bound: "to.lt", Basis: constraintengine.BasisTargetSeries, SourceID: toSource},
		}
		return r
	}
	r.Bounds = []constraintengine.RangeBound{
		{Bound: "from.gte", Basis: constraintengine.BasisUpgradeFromSeries, SourceID: fromSource},
		{Bound: "from.lt", Basis: constraintengine.BasisUpgradeFromSeries, SourceID: fromSource},
		{Bound: "to.gte", Basis: constraintengine.BasisTargetSeries, SourceID: toSource},
		{Bound: "to.lt", Basis: constraintengine.BasisTargetSeries, SourceID: toSource},
	}
	return r
}

// removalDefinitions selects exactly the definitions candidate cites, including
// a definition first added in an earlier-line patch. A conflicting patch
// elsewhere must not replace the anchor identity during anchor fallback.
func removalDefinitions(states map[string]*tagState, fa, ta *tagState, removed []Removal) (*CRD, *CRD, error) {
	if len(removed) == 0 || fa == nil || ta == nil {
		return nil, nil, problemf("removal has no anchor identity")
	}
	f := fa.byName[removed[0].CRD]
	if f == nil {
		if st := states[removed[0].FromTag]; st != nil {
			f = st.byName[removed[0].CRD]
		}
	}
	if f == nil {
		return nil, nil, problemf("removal %s has no cited earlier definition", removed[0].CRD)
	}
	t := ta.byName[f.Name]
	if t != nil && (t.Group != f.Group || t.Kind != f.Kind) {
		return nil, nil, problemf("removal %s has conflicting anchor identities", f.Name)
	}
	for _, rm := range removed {
		st := states[rm.FromTag]
		if st == nil || st.byName[rm.CRD] == nil {
			return nil, nil, problemf("removal %s has no definition at %s", rm.CRD, rm.FromTag)
		}
		c := st.byName[rm.CRD]
		if c.Name != f.Name || c.Group != f.Group || c.Kind != f.Kind || rm.Member != member(f.Group, rm.Version, f.Kind) || t == nil {
			return nil, nil, problemf("removal %s has inconsistent member or definition identity", rm.CRD)
		}
		earlier, present := c.version(rm.Version)
		later, retained := t.version(rm.Version)
		if !present || !earlier.Served || (retained && later.Served) ||
			(!retained && rm.Reason != ReasonAbsent) || (retained && rm.Reason != ReasonUnserved) {
			return nil, nil, problemf("removal %s is not a served-to-unserved member transition", rm.CRD)
		}
	}
	return f, t, nil
}

func (x *Extractor) candidate(pair extract.VersionPair, fromLine, toLine *releaseLine, states map[string]*tagState, fa, ta *tagState, removed []Removal, lineWide bool) (extract.Candidate, error) {
	tg := x.target
	f, t, err := removalDefinitions(states, fa, ta, removed)
	if err != nil {
		return extract.Candidate{}, err
	}
	members := make([]string, 0, len(removed))
	versions := make([]string, 0, len(removed))
	type span struct {
		start, end int
		path       string
	}
	fromSpans := map[string]*span{}
	var fromOrder []string
	var toSources []extract.SourceRef
	absent := false
	for _, rm := range removed {
		members = append(members, rm.Member)
		versions = append(versions, rm.Version)
		sp := fromSpans[rm.FromTag]
		if sp == nil {
			sp = &span{start: 1 << 30, path: rm.FromPath}
			fromSpans[rm.FromTag] = sp
			fromOrder = append(fromOrder, rm.FromTag)
		}
		sp.start, sp.end = min(sp.start, rm.FromStartLine), max(sp.end, rm.FromEndLine)
		if sp.path != rm.FromPath {
			return extract.Candidate{}, problemf("removal spans multiple constructor source files")
		}
		switch rm.Reason {
		case ReasonAbsent:
			absent = true
		default:
			repo, commit := sourceOf(pair.Repo, pair.ToCommit, t)
			toSources = append(toSources, extract.SourceRef{ID: "served-false-" + rm.Version + "-" + slug(pair.To), Repo: repo, Commit: commit, Path: rm.ToPath, StartLine: rm.ToLine, EndLine: rm.ToLine})
		}
	}
	sort.Strings(members)
	sort.Slice(versions, func(i, j int) bool { return higher(versions[j], versions[i]) })
	if absent || len(toSources) > 7 {
		repo, commit := sourceOf(pair.Repo, pair.ToCommit, t)
		toPath := t.Path
		if t.VersionsPath != "" {
			toPath = t.VersionsPath
		}
		toSources = []extract.SourceRef{{ID: "crd-" + slug(pair.To), Repo: repo, Commit: commit, Path: toPath}}
	}
	// The anchor first, then any later earlier-line release, by tag.
	sort.SliceStable(fromOrder, func(i, j int) bool {
		if fromOrder[i] == fa.tag.Name || fromOrder[j] == fa.tag.Name {
			return fromOrder[i] == fa.tag.Name
		}
		return fromOrder[i] < fromOrder[j]
	})
	var sources []extract.SourceRef
	for _, tagName := range fromOrder {
		st := states[tagName]
		sp := fromSpans[tagName]
		repo, commit := sourceOf(pair.Repo, st.tag.Commit, st.byName[f.Name])
		sources = append(sources, extract.SourceRef{ID: "crd-versions-" + slug(st.version), Repo: repo, Commit: commit, Path: sp.path, StartLine: sp.start, EndLine: sp.end})
	}
	fromSource, toSource := sources[0].ID, toSources[0].ID
	sources = append(sources, toSources...)
	id := fmt.Sprintf("%s.crd-version-removal.%s.%s-to-%s", tg.Project, nameSlug(f.Name), slug(pair.From), slug(pair.To))
	if len(id) > maxIDBytes {
		return extract.Candidate{}, problemf("rule id for %s would be %d bytes, over %d", f.Name, len(id), maxIDBytes)
	}
	repl := replacement(t)
	var stored []string
	for _, rm := range removed {
		if rm.WasStorage {
			stored = append(stored, rm.Version)
		}
	}
	sort.Slice(stored, func(i, j int) bool { return higher(stored[j], stored[i]) })
	next := nextAction(f, repl, stored, pair.To)
	var pass []string
	if repl != "" {
		pass = []string{member(f.Group, repl, f.Kind)}
	}
	if len(next) > maxNext {
		return extract.Candidate{}, problemf("next action for %s would be %d bytes, over %d", f.Name, len(next), maxNext)
	}
	vs := "version " + versions[0]
	if len(versions) > 1 {
		vs = "versions " + strings.Join(versions, ", ")
	}
	what := fmt.Sprintf("%s %s no longer serves %s of %s (CustomResourceDefinition %s), which %s served.", tg.Name, pair.To, vs, f.Kind, f.Name, pair.From)
	basis := "Derived from the complete CustomResourceDefinition manifests at both release tags."
	if tg.DeclaredChannel != "" {
		// The rule is about the declared channel, and no member another
		// channel still serves is forbidden.
		basis = fmt.Sprintf("Derived from the complete CustomResourceDefinition manifests of the %s install channel at both release tags; a version that another install channel (%s) still serves is not forbidden.", tg.DeclaredChannel, channelNames(tg))
	}
	var rng *constraintengine.VersionRange
	if lineWide {
		basis = fmt.Sprintf("Derived from the complete CustomResourceDefinition manifests at every release of %s and %s, with a scan of the whole repository at each; it holds for upgrades from any %s release to any %s release.", fromLine.key(), toLine.key(), fromLine.key(), toLine.key())
		if tg.DeclaredChannel != "" {
			basis = fmt.Sprintf("Derived from the complete CustomResourceDefinition manifests of the %s install channel at every release of %s and %s, with a scan of the whole repository at each; it holds for upgrades from any %s release to any %s release. A version that another install channel (%s) still serves at a release of %s is not forbidden.", tg.DeclaredChannel, fromLine.key(), toLine.key(), fromLine.key(), toLine.key(), channelNames(tg), toLine.key())
		}
		rng = lineRange(fromLine, toLine, fromSource, toSource)
	}
	return extract.Candidate{
		Basis:       extract.BasisMechanical,
		Project:     tg.Project,
		Description: what + " " + basis + " Storage versions, stored objects, conversion and schema changes are not checked.",
		RequiredFacts: []extract.Fact{{
			Side: "proposed", ID: tg.FactID(), Component: tg.Component, Type: string(constraintengine.FactSet),
			Description: fmt.Sprintf("Custom-resource versions (group/version/Kind) of the %s custom resources in the complete target apply set.", tg.Name),
		}},
		Rule: extract.Rule{
			ID:           id,
			Operator:     constraintengine.OperatorForbidSetMember,
			Subject:      extract.Subject{Component: tg.Component, From: pair.From, To: pair.To},
			SetCondition: &extract.SetCondition{Side: "proposed", Component: tg.Component, FactID: tg.FactID(), Members: members},
			Range:        rng,
			ReasonCode:   reasonCode,
			NextAction:   next,
		},
		Sources:     sources,
		PassMembers: pass,
	}, nil
}
