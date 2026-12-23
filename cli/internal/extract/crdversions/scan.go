// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract"
)

// The full-tree scan (completeness condition Q2): at every tag the
// extractor reads, every directory of the repository is listed, and every
// YAML or JSON file, every template, jsonnet or cue source, and every Go
// source whose path names "crd" outside the listed paths is read and
// searched for CustomResourceDefinition content. Helm chart dependencies
// and remote kustomize resources (definitions that come from another
// repository) are found as well. Each such file is classified against the
// tag's inventory and its location (the open tree, a default-excluded
// directory such as examples/ or test/, or a reviewed exclusion). Only a
// clean scan lets a disappeared definition count as removed, and only a
// pair whose every tag scans clean is attestable.

// Finding classes.
const (
	// ClassCopy: every definition in the file is in the inventory with the
	// same versions and served flags.
	ClassCopy = "copy"
	// ClassTemplatedCopy: a templated file outside a reviewed copies
	// exclusion that is a copy once its template directives are removed;
	// its directives are only a whole-file condition and directives in
	// metadata, and its expressions lie in metadata and spec.conversion.
	ClassTemplatedCopy = "templated-copy"
	// ClassSchemaPatch: a kustomization whose only CustomResourceDefinition
	// references are patch targets, and whose patches only touch version
	// schemas, conversion settings or metadata labels and annotations.
	ClassSchemaPatch = "schema-patch"
	// ClassConflict: a definition of an inventory CRD with other versions
	// or served flags. In the open tree the pair is withheld (at an
	// anchor) or not line-wide; elsewhere it blocks attestation.
	ClassConflict = "conflict"
	// ClassExtra: a definition the inventory does not hold.
	ClassExtra = "extra"
	// ClassUnattributed: a definition the inventory does not hold, read from
	// a plain decoded file in the open tree or under a default-excluded
	// directory, whose group is related to none of the target's (its
	// inventory or its row of the reviewed table), that no row of the
	// reviewed table lists under the target or under two projects, and whose
	// kind no listed definition has. It is recorded, carried and compared
	// across releases like an extra definition, and it does not block
	// attestation. The class says nothing of whose definition it is or
	// whether the project installs it.
	ClassUnattributed = "unattributed"
	// ClassReference: the file holds the CustomResourceDefinition kind as a
	// value (a nested object, a kind field, an embedded manifest) but
	// defines none at the top level, and is not a schema-only
	// kustomization.
	ClassReference = "reference"
	// ClassUnread: names the kind and is templated (in a form whose
	// rendered versions cannot be determined, or that is not a copy), not
	// strictly decodable, over the bounds, or a submodule.
	ClassUnread = "unread"
	// ClassUnsupported: a source the scan does not parse that names the
	// kind (a template, jsonnet or cue file, a packaged Helm chart).
	ClassUnsupported = "unsupported"
	// ClassGoDefined: Go code that builds a definition as a composite
	// literal; its served versions are not read.
	ClassGoDefined = "go-defined"
	// ClassExternal: a Helm chart dependency or a kustomize resource that
	// comes from another repository; its definitions are not read.
	ClassExternal = "external"
	// ClassExcluded: a CRD-like file under a reviewed exclusion, recorded
	// (with the definitions it holds); it does not block attestation.
	ClassExcluded = "excluded"
	// ClassExcludedUnread: a file under a reviewed exclusion whose content
	// could not be read. It does not block attestation, but a definition
	// cannot be established to be gone while one exists.
	ClassExcludedUnread = "excluded-unread"
	// ClassPrePatchCopy: a file under a reviewed pre-patch exclusion that
	// the kustomization it names renders into the listed paths: with that
	// kustomization's patches applied (version schemas, conversion
	// settings, metadata, and unserved versions added), its definitions
	// are the listed ones. See checkPrePatch.
	ClassPrePatchCopy = "pre-patch-copy"
	// ClassPrePatch: the kustomization of a reviewed pre-patch exclusion
	// whose rendering checkPrePatch accepted.
	ClassPrePatch = "pre-patch"
	// ClassNoDefinition: a file under a reviewed exclusion that declares its
	// files define nothing (defines: none) for which definesNothing holds
	// at this release. Recorded with its sha256; it does not block
	// attestation.
	ClassNoDefinition = "no-definition"
)

// definesNonePrefix starts the location of a file under a reviewed
// exclusion that declares its files define nothing.
const definesNonePrefix = "defines none: "

// Scan bounds.
const (
	// MaxScanFilesPerTag bounds the candidate files read at one tag.
	MaxScanFilesPerTag = 100000
	// MaxScanDirsPerTag bounds the directories listed at one tag.
	MaxScanDirsPerTag = 50000
	// maxKustomizePatches bounds the patch files one kustomization names.
	maxKustomizePatches = 64
	// maxExternalSources bounds the external sources named in one finding.
	maxExternalSources = 16
	// placeholder replaces a template expression inside a line when a
	// checked copy is read.
	placeholder = "TEMPLATED"
	// fileWord stands for the file in a reason recorded for its bytes:
	// a reason never names a path, because the same bytes may lie at many.
	fileWord = "the file"
	// maxGzipLiterals bounds the gzip-compressed string literals read in
	// one Go source; maxGzipBytes bounds the bytes one of them, and all of
	// them together, decompress to.
	maxGzipLiterals = 1000
	maxGzipBytes    = 16 << 20
)

// What a candidate file is, by its name.
const (
	kindNone = iota
	// kindData: YAML or JSON (decoded), or a file named Kustomization.
	kindData
	// kindSource: a template, jsonnet or cue source (searched only).
	kindSource
	// kindGo: Go source whose path names crd (searched only).
	kindGo
	// kindPackagedChart: a .tgz in a directory named charts (not read).
	kindPackagedChart
	// kindNoDef: a YAML or JSON file under a reviewed exclusion that
	// declares its files define nothing: read like kindData, and checked
	// by definesNothing.
	kindNoDef
)

var (
	dataNameRE   = regexp.MustCompile(`(?i)\.(ya?ml|json)$`)
	sourceNameRE = regexp.MustCompile(`(?i)\.(tmpl|tpl|gotmpl|jsonnet|libsonnet|cue|j2|jinja|jinja2)$`)
	crdPathRE    = regexp.MustCompile(`(?i)crd`)
	// wordRE is the bare kind name, anywhere.
	wordRE = regexp.MustCompile(`CustomResourceDefinition`)
	// wordFoldRE is wordRE without letter-case sensitivity, used only on the
	// comparable sealed-excluded path.
	wordFoldRE = regexp.MustCompile(`(?i)CustomResourceDefinition`)
	// kindValueRE is the kind as the value of a kind key, on the same line
	// or the next one: what makes undecodable bytes CRD-like (a mention in
	// a comment or a description is not).
	kindValueRE = regexp.MustCompile(`["']?\bkind["']?[ \t]*:[ \t]*(\r?\n[ \t-]*)?["']?CustomResourceDefinition\b`)
	// embeddedKindRE is a manifest line naming the kind, inside a string.
	embeddedKindRE = regexp.MustCompile(`(?m)^[ \t-]*["']?kind["']?[ \t]*:[ \t]*["']?CustomResourceDefinition\b`)
	// looseKindRE is the kind as the value of a key that ends in "kind", on
	// one line or in flow style, behind quotes, escapes, a tag, an anchor, a
	// block scalar marker or a comment. It says what a string, or bytes that
	// cannot be decoded, may hold beside the definitions read, so it errs
	// towards matching. It does not change how a file is classified.
	looseKindRE = regexp.MustCompile(`kind\\*["']?(?:\s|\\[nrt])*:` +
		`(?:\s|\\[nrt]|\\*["']|[\\-]|!<[^>\s]*>|![^\s,{}\[\]"'<\\]*|&[^\s,{}\[\]"'\\]+|[|>][0-9+-]*|#[^\r\n]*)*` +
		`CustomResourceDefinition\b`)
	// looseKindFoldRE is looseKindRE without letter-case sensitivity, used
	// only on the comparable sealed-excluded path so a lower-case or
	// mixed-case CustomResourceDefinition value inside a string cannot pass.
	looseKindFoldRE = regexp.MustCompile(`(?i)kind\\*["']?(?:\s|\\[nrt])*:` +
		`(?:\s|\\[nrt]|\\*["']|[\\-]|!<[^>\s]*>|![^\s,{}\[\]"'<\\]*|&[^\s,{}\[\]"'\\]+|[|>][0-9+-]*|#[^\r\n]*)*` +
		`CustomResourceDefinition\b`)
	// goConstructRE is Go code that builds a definition, its spec or a
	// version as a composite literal with fields.
	goConstructRE = regexp.MustCompile(`CustomResourceDefinition(Spec|Version|Names)?\{\s*[A-Z][A-Za-z0-9]*\s*:`)
	// gzipLiteralRE is an interpreted Go string literal that starts with
	// the gzip magic bytes, as go generate writes compressed manifests
	// ([]byte("\x1f\x8b...")).
	gzipLiteralRE = regexp.MustCompile(`"\\x1f\\x8b(?:[^"\\\n]|\\.)*"`)
	// sourceKeysRE marks a file that may name another repository: a Helm
	// chart's dependencies or a kustomization's resources.
	sourceKeysRE = regexp.MustCompile(`(?m)^(dependencies|resources|components|bases)[ \t]*:`)
	patchPathRE  = regexp.MustCompile(`^/(spec/versions/(0|[1-9][0-9]{0,2})/schema|spec/conversion|metadata/(annotations|labels))(/[^\x00-\x1f]*)?$|^/spec/preserveUnknownFields$`)
	templateRE   = regexp.MustCompile(`\{\{.*?\}\}`)
	valueExprRE  = regexp.MustCompile(`^(\s*[^\s#{][^:{]*:)\s*\{\{[^{}]*\}\}\s*$`)
	// templatedKindRE is a top-level apiVersion or kind whose value is a
	// template expression (on the same line or the next).
	templatedKindRE = regexp.MustCompile(`(?m)^["']?(?:apiVersion|kind)["']?[ \t]*:(?:[^\n]*\{\{|[ \t]*\r?\n[ \t]+[^\n]*\{\{)`)
	// assignRE is a template variable assignment ($x := ..., $x = ...).
	assignRE = regexp.MustCompile(`\$[A-Za-z0-9_]*\s*:?=`)
	// releaseRefRE is an action whose output is a release or chart name
	// (one line, never a document separator).
	releaseRefRE = regexp.MustCompile(`^\.(Release\.(Name|Namespace|Service|Revision)|Chart\.(Name|Version))$`)
	// quotedRE is a field reference piped to quote, which renders one
	// double-quoted line (line breaks escaped).
	quotedRE = regexp.MustCompile(`^\$?(\.[A-Za-z_][A-Za-z0-9_]*)+\s*\|\s*quote$`)
	// indentedRE is a pipeline that ends in indent or nindent by at least
	// one column, so no line of its output that a newline starts reaches
	// column 0 (indent pads only after a newline: another line break in the
	// text a template or value renders, which is not read, is not bounded).
	indentedRE = regexp.MustCompile(`\|\s*n?indent\s+[1-9][0-9]*\s*$`)
	// templateCommentRE is a template comment as the template lexer reads
	// one: "/*" right after the opening delimiter (or "{{- "), "*/" right
	// before the closing one (or " -}}").
	templateCommentRE = regexp.MustCompile(`^\{\{(- )?/\*(?s:.*)\*/( -)?\}\}$`)
)

func indentOf(line string) int { return len(line) - len(strings.TrimLeft(line, " ")) }

// NotRead are the files the scan does not read, recorded in every scan.
var NotRead = []string{
	"files that are not YAML, JSON, template, jsonnet, cue or Go sources, or packaged Helm charts",
	"Go sources whose path does not contain crd, Go test files (_test.go), and Go sources under a default-excluded directory or a reviewed exclusion (of those the install-surface guard reads only the //go:embed directives)",
	"definitions held in Go sources as encoded bytes other than gzip-compressed string literals (base64, byte-slice literals, other compressions)",
	"symbolic links (the install-surface guard does not follow them either), CI configuration, shell scripts other than .sh and .bash files, build files other than Dockerfiles, Containerfiles, Earthfiles and nix files (Bazel, Tilt, ko configuration), a container build or nix file that copies its whole context or a source directory above an excluded path and selects files while it runs, and Go code that opens a path at run time",
}

// ScanRecord is what the full-tree scan found at one commit.
type ScanRecord struct {
	// Complete is false when the scan could not be finished (a bound).
	Complete bool   `json:"complete"`
	Problem  string `json:"problem,omitempty"`
	// Files is the number of candidate files read; DefaultFiles and
	// ExcludedFiles are the ones of them under a default-excluded
	// directory and under a reviewed exclusion.
	Files         int `json:"files"`
	DefaultFiles  int `json:"defaultFiles"`
	ExcludedFiles int `json:"excludedFiles"`
	// Exclusions are the default segments and reviewed entries that hold
	// a candidate file, sorted.
	Exclusions []string `json:"exclusions"`
	// NotRead are the kinds of files the scan does not read.
	NotRead []string `json:"notRead"`
	// Copies are the files of class copy, sorted.
	Copies []string `json:"copies"`
	// Variants are the accepted second sets (variants.go); absent when
	// there are none.
	Variants []VariantRecord `json:"variants,omitempty"`
	// CopyRecords say, for each file of Copies, what makes it a copy (a
	// reason code), its digest and the definitions it holds. They only
	// record: nothing reads them to decide a pair.
	CopyRecords []CopyRecord `json:"copyRecords,omitempty"`
	// ForeignCopies name, for the files of Copies and Findings that hold
	// definitions the reviewed table assigns to another project (left out
	// of the comparison), those definitions; absent when there are none.
	ForeignCopies []ForeignCopy `json:"foreignCopies,omitempty"`
	// ReservedCopies name, for the files of Copies and Findings under a
	// default-excluded directory that hold definitions of a reserved
	// namespace (ReservedLeftOut) left out of the comparison, those
	// definitions with the file's digest; absent when there are none.
	ReservedCopies []ReservedCopy `json:"reservedCopies,omitempty"`
	// Findings are the files of every other class, sorted by path.
	Findings []Finding `json:"findings"`
	// TreeVerdicts are the decisions on the nominated non-install trees
	// (see treeproof.go); absent unless the extractor derives them and a
	// blocking finding lies under a default-excluded directory.
	TreeVerdicts []TreeVerdict `json:"treeVerdicts,omitempty"`
	// AntreaModes is freshly verified against the complete pinned mode
	// source inventory, independently of the CRD-word candidate filter.
	AntreaModes *AntreaModeRecord `json:"antreaModes,omitempty"`
	// carried holds, for each file the scan read definitions from, the
	// project's definitions in it, whatever the file's class or location, a
	// file under a cleared tree included (TreeVerdicts), but never a copy
	// (Copies): at that release the listed paths serve the same, so a copy
	// is never the only place of a served version. It is compared across
	// releases by definition (unlisted.go), which leaves a file out at the
	// releases where its tree is cleared, and is not serialised.
	carried map[string][]CRD
	// copied holds, for each copy (Copies), the definitions it held. A copy is
	// not carried, but a later release that has the same path as a non-copy
	// is asked not to serve less than the copy did (unlisted.go). Not
	// serialised.
	copied map[string][]CRD
	// nested are the files, outside reviewed exclusions and cleared trees,
	// that hold a definition beside the ones read from them; sealed maps each
	// excluded path outside a cleared tree with content that is not read as
	// definitions to the identity of its bytes and, when its hidden surface
	// is bounded, to what made the scan seal it (a file of a cleared tree is
	// not compared between releases). Both are for unlisted.go and not
	// serialised.
	nested []string
	sealed map[string]sealedFile
}

// sealedFile is what ScanRecord.sealed records for one excluded path with
// content that is not read as definitions (not serialised). comparable is true
// only when the decoded file proves it holds no CustomResourceDefinition and
// no other manifest reference besides refs, so hiddenLosses may compare
// (class, reason, refs) across releases instead of bytes.
type sealedFile struct {
	id         string
	comparable bool
	class      string
	reason     string
	refs       []string
}

// CopyRecord is one file of class copy: why the scan took it for a copy.
type CopyRecord struct {
	Path     string `json:"path"`
	SHA256   string `json:"sha256,omitempty"`
	Location string `json:"location,omitempty"`
	// Reason is a code: the form the definitions were read in (v1, v1beta1,
	// gzip, templated) with "-same-serving", or with "-foreign-only" when
	// every definition is another project's.
	Reason string `json:"reason"`
	// Definitions are the names of the project's own definitions in the
	// file, sorted, at most maxRecordedNames (then an "and N more" entry).
	Definitions []string `json:"definitions,omitempty"`
}

// The codes of Finding.Reason and CopyRecord.Reason. They only name what
// the scan did; no code changes how a file is classified.
const (
	ReasonSubmodule            = "submodule"
	ReasonPackagedChart        = "packaged-chart"
	ReasonSourceTemplate       = "source-template"
	ReasonGoBuilt              = "go-built"
	ReasonGzipUnread           = "gzip-unread"
	ReasonTemplateUnread       = "template-unread"
	ReasonTemplateNotCopy      = "template-not-copy"
	ReasonUndecodable          = "undecodable"
	ReasonLegacyUnread         = "v1beta1-unread"
	ReasonFragment             = "patch-fragment"
	ReasonPinnedSource         = "pinned-source"
	ReasonPatchNotStrict       = "patch-not-strict"
	ReasonPatchNotUnderDir     = "patch-not-under-definition-dir"
	ReasonPatchNameNotListed   = "patch-name-not-in-inventory"
	ReasonExternalSource       = "external-source"
	ReasonKustomizationOpen    = "kustomization-open"
	ReasonKustomizationRefused = "kustomization-refused"
	ReasonNoTopLevel           = "no-top-level-definition"
	ReasonEmbedded             = "embedded-manifest"
	ReasonConfigRefused        = "transformer-config-refused"
	ReasonKustomizeConfig      = "kustomize-config"
	ReasonNoDefinition         = "no-definition"
	ReasonDefinesNoneRefused   = "defines-none-refused"
	ReasonV1                   = "v1"
	ReasonLegacy               = "v1beta1"
	ReasonLegacySuperseded     = "v1beta1-superseded"
	ReasonGzip                 = "gzip"
	ReasonTemplated            = "templated"

	maxRecordedNames = 16
)

// reasoned sets a definition-compared finding's reason code from the form
// the definitions were read in and the class compareDefinitions gave, and
// keeps the names of the file's own definitions for the copy record. It
// changes nothing else.
func reasoned(fd Finding, form string, crds []CRD, at attribution) Finding {
	var own []CRD
	for _, c := range crds {
		if !at.foreign(c.Group, c.Kind) && !slices.Contains(fd.Reserved, c.Name) {
			own = append(own, c)
		}
	}
	switch fd.Class {
	case ClassCopy:
		if len(own) == 0 && len(fd.Reserved) > 0 && len(fd.Foreign) == 0 {
			fd.Reason = form + "-reserved-only"
		} else if len(own) == 0 {
			fd.Reason = form + "-foreign-only"
		} else {
			fd.Reason = form + "-same-serving"
		}
		names, _ := definitionsOf(own)
		if len(names) > maxRecordedNames {
			rest := len(names) - maxRecordedNames
			names = append(names[:maxRecordedNames:maxRecordedNames], fmt.Sprintf("and %d more", rest))
		}
		fd.copyNames = names
	case ClassConflict:
		fd.Reason = form + "-conflict"
	case ClassExtra:
		fd.Reason = form + "-extra"
	}
	return fd
}

// ForeignCopy is the definitions of one file left out because the table
// assigns them to another project.
type ForeignCopy struct {
	Path        string   `json:"path"`
	Definitions []string `json:"definitions"`
}

// ReservedCopy is the definitions of one file left out because their group
// is a documentation name or lies in a Kubernetes-reserved namespace the
// target does not own (ReservedLeftOut).
type ReservedCopy struct {
	Path        string   `json:"path"`
	SHA256      string   `json:"sha256"`
	Definitions []string `json:"definitions"`
}

// Finding is one file outside the listed paths with CRD-like content, or
// one that names another repository's definitions.
type Finding struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256,omitempty"`
	Class  string `json:"class"`
	// Location is "" in the open tree, "default: <name>" under a
	// default-excluded directory, "void: <entry>" under a reviewed
	// exclusion that does not hold at the release, "defines none: <entry>"
	// under a reviewed exclusion that declares its files define nothing,
	// or the reviewed exclusion entry.
	Location string   `json:"location,omitempty"`
	CRDs     []string `json:"crds,omitempty"`
	// Served are the members the file's definitions serve.
	Served []string `json:"served,omitempty"`
	// Foreign names the definitions of the file left out because the
	// reviewed table assigns their group and kind to another project: it
	// shows why a file is a copy. Absent when there are none.
	Foreign []string `json:"foreign,omitempty"`
	// Reserved are the definitions left out because their group is a
	// documentation name or lies in a reserved namespace (ReservedLeftOut).
	Reserved []string `json:"reserved,omitempty"`
	Detail   string   `json:"detail,omitempty"`
	// Reason is a short code for why the scan gave the file this class (the
	// Reason constants); Detail is the text.
	Reason string `json:"reason,omitempty"`
	// copyNames are the file's own definitions when it is a copy (for the
	// copy record; not serialised).
	copyNames []string
	// superseded are the texts compareDefinitions collects for the file's
	// v1beta1 definitions that differ from the listed v1 definition of
	// their name, group and kind: the detail of a superseded copy, and what
	// completeness counts (not serialised).
	superseded []string
	// defined are the project's definitions read from the file, copy or not
	// (ScanRecord.carried keeps them unless the file is a copy; not
	// serialised).
	defined []CRD
	// nested: the file holds a definition beside the ones read from it.
	// tracked: every definition of the file is in ScanRecord.carried. oid
	// identifies content the scan has no digest of. externalRefs holds the
	// complete, sorted external references when the decoded bytes prove the
	// file hides nothing else. All for ScanRecord.sealed and not serialised.
	nested, tracked bool
	oid             string
	externalRefs    []string

	// asked is set on an extra definition of the open tree or of a
	// default-excluded directory, and refusal is the term that refuses it
	// the class unattributed ("" when the rule admits it): the scan applies
	// the outcome after the tree proof (attributeUnattributed). Not
	// serialised.
	asked   bool
	refusal string
}

// blocks reports whether a finding keeps the scan from being clean. The list
// of classes that do not block is an allow-list: a class it does not name
// blocks, whatever a reason says.
func (f Finding) blocks() bool {
	switch f.Class {
	case ClassSchemaPatch, ClassCRDPatch, ClassKustomizeConfig, ClassLegacyCopy, ClassTemplatedCopy, ClassPrePatchCopy, ClassPrePatch, ClassExcluded, ClassExcludedUnread, ClassNoDefinition, ClassAntreaModePatch, ClassUnattributed, ClassVariant, ClassImportWrapper:
		return false
	}
	return true
}

// opaque reports whether a finding's content is not known: a definition
// may hide in it.
func (f Finding) opaque() bool {
	switch f.Class {
	case ClassUnread, ClassUnsupported, ClassGoDefined, ClassExternal, ClassReference, ClassExcludedUnread:
		return true
	}
	return false
}

// defaultLike reports a finding in a place the project does not normally
// install from by its name: a default-excluded directory, or an unread file
// under a reviewed exclusion that also lies in one (a test-fixture entry
// such as test/e2e/manifests/; the reviewer's evidence only adds to what
// the directory name says). A void entry is not default-like: the files may
// be installed.
func (f Finding) defaultLike() bool {
	return strings.HasPrefix(f.Location, "default: ") || (f.Class == ClassExcludedUnread && defaultSegment(f.Path) != "")
}

// unreadable reports a finding that may serve, to the users of a release,
// a version the inventory does not show: a templated, unreadable,
// unsupported or Go-defined CRD source in the open tree or among declared
// copies, or a declared copy (a chart template) that serves other
// versions. A file under a default-excluded directory, a void entry or an
// entry that declares its files define nothing only blocks attestation.
func (f Finding) unreadable() bool {
	if strings.HasPrefix(f.Location, "default: ") || strings.HasPrefix(f.Location, voidPrefix) || strings.HasPrefix(f.Location, definesNonePrefix) {
		return false
	}
	switch f.Class {
	case ClassUnread, ClassUnsupported, ClassGoDefined, ClassConflict:
		return true
	}
	return false
}

// Clean reports a complete scan with nothing but copies (v1, v1beta1,
// templated or pre-patch), schema-only kustomizations, kubebuilder patch
// fragments and transformer configurations, accepted pre-patch
// kustomizations, reviewed exclusions, and unattributed definitions. A clean
// scan says that no file outside the listed paths keeps the pair from being
// attested. Of an unattributed definition it says only that its file is
// recorded and carried, so that a served version of it leaving the files
// read across the releases read refuses the pair (unlisted.go); it does not
// say that a rule covers the definition, whose it is, or whether the project
// installs it.
func (s *ScanRecord) Clean() bool {
	if s == nil || !s.Complete {
		return false
	}
	for _, f := range s.Findings {
		if f.blocks() {
			return false
		}
	}
	return true
}

// conflicts returns the conflict findings in the open tree.
func (s *ScanRecord) conflicts() []Finding {
	var out []Finding
	if s == nil {
		return nil
	}
	for _, f := range s.Findings {
		if f.Class == ClassConflict && f.Location == "" {
			out = append(out, f)
		}
	}
	return out
}

// unreadable returns the findings that may serve versions the inventory
// does not show.
func (s *ScanRecord) unreadable() []Finding {
	var out []Finding
	if s == nil {
		return nil
	}
	for _, f := range s.Findings {
		if f.unreadable() {
			out = append(out, f)
		}
	}
	return out
}

// holds reports whether the scan cannot exclude a definition of name: an
// incomplete scan, a file that defines it, or a file outside the
// default-excluded directories whose content is not known. An unreadable
// test or example file there only blocks attestation: a definition the
// project installs does not move into one in a form the scan cannot read,
// and a removed definition is never a rule.
func (s *ScanRecord) holds(name string) bool {
	if s == nil || !s.Complete {
		return true
	}
	for _, f := range s.Findings {
		if slicesContains(f.CRDs, name) || (f.opaque() && !f.defaultLike()) {
			return true
		}
	}
	return false
}

// blobInfo is what one file's bytes say. It never depends on the path the
// bytes were found at (the same blob may lie at many paths, and is read
// once): every path-dependent decision is taken in classify.
type blobInfo struct {
	sha256 string
	// words counts the bare kind name.
	words int
	// unread is why the bytes could not be decoded ("" when they could or
	// were not decoded).
	unread string
	// decoded is set when the bytes were decoded.
	decoded bool
	// kindLike: the bytes hold the kind as the value of a kind key.
	kindLike bool
	crds     []CRD
	// kinds counts the mappings whose kind is CustomResourceDefinition,
	// at any depth; embedded is set when a string value holds a manifest
	// line naming the kind.
	kinds    int
	embedded bool
	// quoted is set when a string value names the kind as a key's value in
	// any form (looseKindRE): a definition that is not compared.
	quoted bool
	// mentions counts the places the bytes name the kind as a key's value;
	// legacyNested is set when v1beta1 bytes hold a definition beside the
	// ones read.
	mentions     int
	legacyNested bool
	// kust is the bytes read as a kustomization (nil when they are not a
	// single mapping of kind Kustomization or none).
	kust *kustomization
	// chartDeps are the dependencies of the bytes read as a Helm
	// Chart.yaml that come from another repository.
	chartDeps []string
	// sealedKustRefs and sealedChartRefs hold the complete, sorted external
	// references when the decoded single-document bytes prove the file hides
	// nothing besides those external references (nil when not comparable).
	sealedKustRefs  []string
	sealedChartRefs []string
	// template is the result of reading the bytes with their template
	// directives removed (nil when the bytes hold no template syntax or no
	// kind name).
	template *templateRead
	// include is the bytes read as a template of the spec-include shape
	// (specinclude.go); nil when they are not one.
	include *specIncludeShape
	// legacy are the definitions of bytes that hold
	// apiextensions.k8s.io/v1beta1 definitions, all strictly read (nil
	// otherwise); legacyProblem is why such bytes could not be read;
	// legacyImplied is set when one of them states its version by
	// spec.version alone, which the reader takes as served and stored.
	legacy        []CRD
	legacyProblem string
	legacyImplied bool
	// fragment is the bytes read as kubebuilder patch fragments (nil when
	// they are not strictly decodable or were decoded as definitions).
	fragment *fragmentRead
	// configProblem is why the bytes are not a kustomize transformer
	// configuration whose field specs of the kind only reach conversion
	// settings or metadata ("" when they are one).
	configProblem string
	// goConstruct: Go code that builds a definition.
	goConstruct bool
	// gzip is what the gzip-compressed string literals of a Go source hold
	// (nil when it has none).
	gzip *gzipRead
	// noDef is why bytes read as kindNoDef may define something ("" when
	// definesNothing holds for them).
	noDef string
	// uncommented is the bytes read without the comments that hold template
	// markers (nil when they are not read so); commentRead marks that
	// summary (comment_markers.go).
	uncommented *blobInfo
	commentRead bool
}

// gzipRead is what the gzip-compressed string literals of one Go source
// hold, decompressed and read like YAML files.
type gzipRead struct {
	// unread is why a literal could not be read ("" when every one was).
	unread string
	crds   []CRD
	// kinds counts the mappings of kind CustomResourceDefinition.
	kinds int
	// quoted: as blobInfo.quoted, in what a literal holds.
	quoted bool
}

// hides reports bytes that may hold a definition which no comparison reads:
// in a string, or, where the bytes cannot be decoded, anywhere they name the
// kind as a value.
func (b *blobInfo) hides() bool {
	return b.heldInString() || b.unread != "" && b.mentions > 0
}

// heldInString reports a string, also one inside compressed literals, that
// names the kind as a value.
func (b *blobInfo) heldInString() bool {
	return b.quoted || b.gzip != nil && b.gzip.quoted
}

// readGzipLiterals decompresses the gzip string literals of a Go source
// and reads each as a YAML or JSON file. It is a function of the bytes.
func readGzipLiterals(data []byte) *gzipRead {
	lits := gzipLiteralRE.FindAll(data, -1)
	if len(lits) == 0 {
		return nil
	}
	g := &gzipRead{}
	if len(lits) > maxGzipLiterals {
		g.unread = fmt.Sprintf("more than %d gzip-compressed string literals", maxGzipLiterals)
		return g
	}
	total := 0
	for i, lit := range lits {
		raw, err := strconv.Unquote(string(lit))
		if err != nil {
			g.unread = fmt.Sprintf("gzip-compressed string literal %d is not a Go string", i+1)
			return g
		}
		zr, err := gzip.NewReader(strings.NewReader(raw))
		if err != nil {
			g.unread = fmt.Sprintf("gzip-compressed string literal %d: %v", i+1, err)
			return g
		}
		out, err := io.ReadAll(io.LimitReader(zr, maxGzipBytes+1))
		if err != nil {
			g.unread = fmt.Sprintf("gzip-compressed string literal %d: %v", i+1, err)
			return g
		}
		if total += len(out); len(out) > maxGzipBytes || total > maxGzipBytes {
			g.unread = fmt.Sprintf("gzip-compressed string literals decompress to more than %d bytes", maxGzipBytes)
			return g
		}
		sub := summarize(kindData, out)
		if sub.unread != "" {
			if sub.words > 0 {
				g.unread = fmt.Sprintf("gzip-compressed string literal %d: %s", i+1, sub.unread)
				return g
			}
			continue
		}
		g.crds = append(g.crds, sub.crds...)
		g.kinds += sub.kinds
		g.quoted = g.quoted || sub.quoted
		if sub.embedded {
			g.kinds++
		}
	}
	return g
}

// templateRead is a templated file read with its template directives
// removed (see readTemplate).
type templateRead struct {
	// unread is why the rendered versions cannot be determined ("" when
	// they can).
	unread string
	crds   []CRD
	// kindTemplated: a document's apiVersion or kind is a template
	// expression, so what it is cannot be known; such a file is a finding.
	kindTemplated bool
}

// kustomization is a decoded kustomization file's patch references and
// remote sources.
type kustomization struct {
	// configs are the transformer configuration files it names
	// (configurations); configBad is why the list cannot be followed.
	configs   []string
	configBad string
	// crdTargets counts the patch entries whose target kind is
	// CustomResourceDefinition; patchPaths are their files (relative to
	// the kustomization's directory).
	crdTargets int
	patchPaths []string
	// inline counts the entries among them whose patch is given inline as
	// a string; inlineBad is why one of those strings is not a JSON 6902
	// list that only touches version schemas, conversion settings or
	// metadata labels and annotations ("" when each is one).
	inline    int
	inlineBad string
	// problem is why a CRD patch entry cannot be checked ("" when every
	// one names a local file or is an inline string).
	problem string
	// open is why some patch or replacement could select a definition
	// without naming the kind literally ("" when none can): such an entry
	// is never read, so it blocks.
	open string
	// remote are the resources, components and bases from another
	// repository; local are the other resources and bases.
	remote []string
	local  []string
}

type scanFile struct {
	path, oid string
	kind      int
	at        place
	// inc is what the claim pass read of the file's spec include (nil when
	// the file has none, the include was refused or the pass could not read
	// it); incRead is set once the pass ran, so classify does not read the
	// include again. It is kept on the file, not on the blob: the include
	// resolves against the file's path and the commit.
	inc     *specIncludeRead
	incRead bool
	literal bool
}

// fileKind decides what a tree entry is to the scan.
func fileKind(p string, at place) int {
	name := path.Base(p)
	switch {
	case at.definesNone && dataNameRE.MatchString(name) && !isKustomizationName(name) && name != "Chart.yaml":
		return kindNoDef
	case dataNameRE.MatchString(name) || name == "Kustomization":
		return kindData
	case sourceNameRE.MatchString(name):
		return kindSource
	case strings.HasSuffix(name, ".go"):
		if (at.kind != locTree && !at.void && !at.definesNone) || strings.HasSuffix(name, "_test.go") || !crdPathRE.MatchString(p) {
			return kindNone
		}
		return kindGo
	case strings.HasSuffix(strings.ToLower(name), ".tgz") && path.Base(path.Dir(p)) == "charts":
		return kindPackagedChart
	}
	return kindNone
}

// scan walks the whole tree at commit. Reader errors abort (the mirror
// must hold every file); bounds make the record incomplete.
func (x *Extractor) scan(ctx context.Context, r extract.PinnedReader, repo extract.RepoRef, commit string, inv *Inventory) (*ScanRecord, error) {
	x.mu.Lock()
	if s, ok := x.scans[commit]; ok {
		x.mu.Unlock()
		return s, nil
	}
	x.mu.Unlock()
	rec := &ScanRecord{Complete: true, Exclusions: []string{}, NotRead: append([]string{}, NotRead...), Copies: []string{}, Findings: []Finding{}}
	declared := x.declaredFiles(inv)
	hits := map[string]bool{}
	var blobs []extract.TreeEntry
	var modeEntries []extract.TreeEntry
	var commits []string
	gitlinks := map[string]string{}
	dirs := []string{""}
	listed := 0
	for len(dirs) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if listed++; listed > MaxScanDirsPerTag {
			rec.Complete, rec.Problem = false, fmt.Sprintf("more than %d directories", MaxScanDirsPerTag)
			return x.storeScan(commit, rec), nil
		}
		dir := dirs[0]
		dirs = dirs[1:]
		entries, err := r.List(repo, commit, dir)
		if err != nil {
			return nil, fmt.Errorf("scan listing %q at %s: %w", dir, commit, err)
		}
		for _, e := range entries {
			if x.target.Component == antreaComponent && antreaModeScope(e.Path) {
				modeEntries = append(modeEntries, e)
			}
			switch e.Type {
			case "tree":
				dirs = append(dirs, e.Path)
			case "commit":
				commits = append(commits, e.Path)
				gitlinks[e.Path] = e.SHA
			case "blob":
				blobs = append(blobs, e)
			}
		}
	}
	literal, err := x.literalKustomizationProof(r, repo, commit, inv.Tag, blobs)
	if err != nil {
		return nil, err
	}
	// The install-surface guard: a reviewed exclusion that something
	// installing refers to does not hold at this tag.
	voids, voided, err := x.guard(ctx, r, repo, commit, blobs, commits, inv)
	if err != nil {
		return nil, err
	}
	tg := x.target.withVoided(voided)
	rec.Findings = append(rec.Findings, voids...)
	var files []scanFile
	for _, p := range commits {
		at := tg.placeOf(p)
		if at.kind != locTree {
			hits[at.entry] = true
		}
		rec.Findings = append(rec.Findings, placed(Finding{Path: p, Class: ClassUnread, Reason: ReasonSubmodule, Detail: "a submodule: its files are not in this repository", oid: gitlinks[p]}, at))
	}
	for _, e := range blobs {
		if e.Mode == "120000" || declared[e.Path] {
			continue
		}
		at := tg.placeOf(e.Path)
		kind := fileKind(e.Path, at)
		if kind == kindNone {
			continue
		}
		if at.kind != locTree {
			hits[at.entry] = true
		}
		if kind == kindPackagedChart {
			rec.Findings = append(rec.Findings, placed(Finding{Path: e.Path, Class: ClassUnsupported, Reason: ReasonPackagedChart, Detail: "a packaged Helm chart: its files are not read", oid: e.SHA}, at))
			continue
		}
		files = append(files, scanFile{path: e.Path, oid: e.SHA, kind: kind, at: at, literal: literal[e.Path]})
	}
	if len(files) > MaxScanFilesPerTag {
		rec.Complete, rec.Problem = false, fmt.Sprintf("%d candidate files, over the bound of %d", len(files), MaxScanFilesPerTag)
		return x.storeScan(commit, rec), nil
	}
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })
	rec.Files = len(files)
	for _, f := range files {
		switch f.at.kind {
		case locDefault:
			rec.DefaultFiles++
		case locReviewed:
			rec.ExcludedFiles++
		}
	}
	infos := make([]*blobInfo, len(files))
	errs := make([]error, len(files))
	x.parallel(len(files), func(i int) {
		infos[i], errs[i] = x.blob(r, repo, commit, files[i])
	})
	for i := range files {
		if errs[i] != nil {
			return nil, errs[i]
		}
		infos[i] = infos[i].at(files[i].path)
	}
	defDirs := definitionDirs(files, infos, inv, tg)
	// The files that templates of the spec-include shape include are read
	// with the template, not as files of their own.
	claimed := map[string]bool{}
	for i, f := range files {
		if infos[i].include == nil {
			continue
		}
		// A file whose include cannot be read stays what it was before the
		// shape was recognised (unread); it does not stop the scan.
		inc, err := readSpecInclude(r, repo, commit, f.path, infos[i].include)
		if err != nil {
			inc = nil
		}
		files[i].inc, files[i].incRead = inc, true
		if inc != nil {
			claimed[inc.Path] = true
		}
	}
	for i, f := range files {
		if claimed[f.path] {
			continue
		}
		fd, found, err := x.classify(r, repo, commit, f, infos[i], inv, defDirs)
		if err != nil {
			return nil, err
		}
		if !found {
			// Nothing here is a finding, but a definition may be held.
			if infos[i].hides() {
				rec.hide(f, infos[i].sha256)
			}
			continue
		}
		fd.nested = fd.nested || infos[i].heldInString()
		fd.tracked = len(fd.defined) > 0 && !fd.nested
		if fd.nested {
			rec.hide(f, fd.SHA256)
		}
		// A copy is not an unlisted carry (unlisted.go): at this release the
		// listed paths serve the same versions and flags, so a copy is never
		// the only place of a served version and what it holds later says
		// nothing. A file that serves other versions than the listed
		// definition is a conflict, not a copy, and is carried.
		if len(fd.defined) > 0 && fd.Class != ClassCopy {
			if rec.carried == nil {
				rec.carried = map[string][]CRD{}
			}
			rec.carried[f.path], fd.defined = fd.defined, nil
		} else if len(fd.defined) > 0 {
			if rec.copied == nil {
				rec.copied = map[string][]CRD{}
			}
			rec.copied[f.path] = fd.defined
		}
		if len(fd.Foreign) > 0 {
			rec.ForeignCopies = append(rec.ForeignCopies, ForeignCopy{Path: f.path, Definitions: fd.Foreign})
		}
		if len(fd.Reserved) > 0 {
			rec.ReservedCopies = append(rec.ReservedCopies, ReservedCopy{Path: f.path, SHA256: fd.SHA256, Definitions: fd.Reserved})
		}
		if fd.Class == ClassCopy {
			rec.Copies = append(rec.Copies, f.path)
			rec.CopyRecords = append(rec.CopyRecords, CopyRecord{Path: f.path, SHA256: fd.SHA256, Location: fd.Location, Reason: fd.Reason, Definitions: fd.copyNames})
			continue
		}
		rec.Findings = append(rec.Findings, fd)
	}
	for _, e := range tg.Exclude {
		if e.PrePatch == "" {
			continue
		}
		if err := x.checkPrePatch(r, repo, commit, tg, e, rec, inv); err != nil {
			return nil, err
		}
	}
	cfg, err := x.scanConfigs(r, repo, commit, files, infos, defDirs, tg, rec.Findings)
	if err != nil {
		return nil, err
	}
	rec.Findings = append(rec.Findings, cfg...)
	if err := x.checkAntreaModes(r, repo, commit, modeEntries, rec); err != nil {
		return nil, err
	}
	if x.deriveTrees && x.target.Attest && rec.Complete {
		if err := x.clearTrees(ctx, r, repo, commit, blobs, commits, inv, rec); err != nil {
			return nil, err
		}
	}
	if x.otherSets {
		if err := x.classifyOtherSets(r, repo, commit, blobs, inv, rec); err != nil {
			return nil, err
		}
	}
	// After the tree proof: a definition under a tree the proof cleared is
	// recorded as excluded, exactly as it was while extra, and is not asked.
	rec.attributeUnattributed(inv, x.attribution())
	// Two files of the release that are both unattributed and define one
	// name with other versions or served flags both return to extra: which
	// of them is installed is not known, and the comparison across releases
	// unites what the files of a release serve.
	rec.splitUnattributed()
	rec.sealExcluded()
	for h := range hits {
		rec.Exclusions = append(rec.Exclusions, h)
	}
	sort.Strings(rec.Exclusions)
	sort.Slice(rec.Findings, func(i, j int) bool { return rec.Findings[i].Path < rec.Findings[j].Path })
	sort.Slice(rec.CopyRecords, func(i, j int) bool { return rec.CopyRecords[i].Path < rec.CopyRecords[j].Path })
	return x.storeScan(commit, rec), nil
}

// hide records a file that holds a definition which is not compared: under a
// reviewed exclusion without a further claim its bytes are sealed, anywhere
// else it keeps the line from attestation.
func (s *ScanRecord) hide(f scanFile, id string) {
	if f.at.kind == locReviewed && !f.at.copies && f.at.prePatch == "" && !f.at.definesNone {
		s.seal(f.path, id)
		return
	}
	s.nested = append(s.nested, f.path)
}

// seal records the byte identity of excluded content that is not read (not
// comparable across byte changes).
func (s *ScanRecord) seal(p, id string) {
	s.sealFile(p, sealedFile{id: id})
}

func (s *ScanRecord) sealFile(p string, sf sealedFile) {
	if s.sealed == nil {
		s.sealed = map[string]sealedFile{}
	}
	s.sealed[p] = sf
}

// sealExcluded seals every finding that a reviewed exclusion keeps from
// blocking and whose definitions are not all carried, and takes the nested
// files among the excluded ones out of nested (sealed under a reviewed
// exclusion). A file of a cleared tree, a finding at the derived location,
// is neither: the tree is proven not installed at every tag, so the bytes
// of its files say nothing about an upgrade (unlisted.go).
func (s *ScanRecord) sealExcluded() {
	excluded := map[string]bool{}
	for _, f := range s.Findings {
		if f.Class != ClassExcluded && f.Class != ClassExcludedUnread {
			continue
		}
		excluded[f.Path] = true
		if (f.Class == ClassExcluded && f.tracked) || strings.HasPrefix(f.Location, derivedPrefix) {
			continue
		}
		id := f.SHA256
		if id == "" {
			id = f.oid
		}
		sf := sealedFile{id: id}
		if f.Class == ClassExcluded && f.Reason == ReasonExternalSource && !f.nested && f.SHA256 != "" && len(f.externalRefs) > 0 {
			sf.comparable = true
			sf.class = f.Class
			sf.reason = f.Reason
			sf.refs = f.externalRefs
		}
		s.sealFile(f.Path, sf)
	}
	s.nested = slices.DeleteFunc(s.nested, func(p string) bool { return excluded[p] })
}

// attributeUnattributed applies what unattributedTerm decided (asked in
// classifyFile) to the extra findings the tree proof left in place: a file
// the rule admits gets the class, the reason of its form and the detail that
// writes the gap; one it refuses stays extra and its detail names the term.
func (s *ScanRecord) attributeUnattributed(inv *Inventory, at attribution) {
	for i := range s.Findings {
		f := &s.Findings[i]
		if f.Class != ClassExtra || !f.asked {
			continue
		}
		if f.refusal == "" {
			f.Class = ClassUnattributed
			f.Reason = strings.TrimSuffix(f.Reason, "-"+ClassExtra) + "-" + ClassUnattributed
			f.Detail = unattributedDetail(s.carried[f.Path], inv, at)
		} else {
			f.Detail = extraDetail(s.carried[f.Path], f.refusal)
		}
	}
}

// splitUnattributed returns to extra every file of class unattributed that,
// with another such file of the release, defines one name with other
// versions or served flags: which of the files is installed is not known,
// and the comparison across releases (unlisted.go) unites what the files of
// a release serve. Files of one name with the same serving are both kept.
func (s *ScanRecord) splitUnattributed() {
	type file struct {
		i      int
		form   string
		served map[string]string // definition name -> its serving string
	}
	var files []*file
	byName := map[string][]*file{}
	for i := range s.Findings {
		f := &s.Findings[i]
		if f.Class != ClassUnattributed {
			continue
		}
		fe := &file{i: i, form: strings.TrimSuffix(f.Reason, "-unattributed"), served: map[string]string{}}
		for j := range s.carried[f.Path] {
			fe.served[s.carried[f.Path][j].Name] = servingString(&s.carried[f.Path][j])
		}
		files = append(files, fe)
		for n := range fe.served {
			byName[n] = append(byName[n], fe)
		}
	}
	split := map[int]map[string]bool{}
	for _, n := range sortedPaths(byName) {
		fs := byName[n]
		for _, fe := range fs[1:] {
			if fe.served[n] != fs[0].served[n] {
				for _, g := range fs {
					if split[g.i] == nil {
						split[g.i] = map[string]bool{}
					}
					split[g.i][n] = true
				}
			}
		}
	}
	for _, fe := range files {
		if len(split[fe.i]) == 0 {
			continue
		}
		f := &s.Findings[fe.i]
		f.Class, f.Reason = ClassExtra, fe.form+"-extra"
		f.Detail = extraDetail(s.carried[f.Path], fmt.Sprintf("another file of the release defines %s with other versions or served flags", strings.Join(sortedPaths(split[fe.i]), ", ")))
	}
}

// placed records a finding's location. Under a reviewed exclusion that
// does not declare copies, pre-patch copies or that its files define
// nothing, a finding is recorded, never blocking: excluded when its content
// is known, excluded-unread otherwise. Under one that declares them every
// class keeps its effect.
func placed(f Finding, at place) Finding {
	if at.kind == locTree {
		return f
	}
	f.Location = at.entry
	if at.kind != locReviewed || at.copies || at.prePatch != "" || at.definesNone {
		return f
	}
	if at.pinned && (f.Class == ClassUnread || f.Class == ClassUnsupported) {
		// A pinned source whose bytes the reviewer read: not opaque, not
		// blocking (the pin held at this release, see guard).
		f.Class, f.Reason = ClassExcluded, ReasonPinnedSource
		return f
	}
	switch f.Class {
	case ClassCopy, ClassTemplatedCopy, ClassSchemaPatch, ClassCRDPatch, ClassKustomizeConfig, ClassLegacyCopy:
	case ClassUnread, ClassUnsupported, ClassGoDefined:
		f.Class = ClassExcludedUnread
	default:
		f.Class = ClassExcluded
	}
	return f
}

func (x *Extractor) storeScan(commit string, rec *ScanRecord) *ScanRecord {
	x.mu.Lock()
	defer x.mu.Unlock()
	if s, ok := x.scans[commit]; ok {
		return s
	}
	x.scans[commit] = rec
	return rec
}

// declaredFiles are the files the inventory read: the scan does not read
// them again.
func (x *Extractor) declaredFiles(inv *Inventory) map[string]bool {
	out := map[string]bool{}
	if inv != nil {
		for _, f := range inv.Files {
			// A file read from another repository is not a path of this
			// repository's tree.
			if f.Repo == "" {
				out[f.Path] = true
			}
		}
	}
	for _, p := range x.target.allListedPaths() {
		if !p.Dir {
			out[p.Path] = true
		}
	}
	// The files of the other install channels are read by the inventory.
	if inv != nil {
		for _, ch := range inv.Channels {
			for _, f := range ch.Files {
				out[f.Path] = true
			}
		}
	}
	return out
}

// blob reads one file (or reuses an earlier read of the same blob id) and
// summarises it. The summary depends only on the bytes and the kind of
// file, so the cache is keyed by both and any read of the blob may fill it.
func (x *Extractor) blob(r extract.PinnedReader, repo extract.RepoRef, commit string, f scanFile) (*blobInfo, error) {
	key := fmt.Sprintf("%d:%s", f.kind, f.oid)
	x.mu.Lock()
	info, ok := x.blobs[key]
	x.mu.Unlock()
	if ok && f.oid != "" {
		if _, reused := extract.Reuse(r, repo, commit, f.path, f.oid); reused {
			return info, nil
		}
	}
	data, err := r.Read(repo, commit, f.path)
	if err != nil {
		return nil, fmt.Errorf("scan reading %s at %s: %w", f.path, commit, err)
	}
	info = summarize(f.kind, data)
	if f.oid != "" {
		x.mu.Lock()
		if prev, ok := x.blobs[key]; ok {
			info = prev
		} else {
			x.blobs[key] = info
		}
		x.mu.Unlock()
	}
	return info, nil
}

// summarize decides what a file's bytes hold. It is a function of the
// bytes and the file kind only.
func summarize(kind int, data []byte) *blobInfo {
	sum := sha256.Sum256(data)
	info := &blobInfo{sha256: "sha256:" + hex.EncodeToString(sum[:])}
	info.words = len(wordRE.FindAllIndex(data, -1))
	switch kind {
	case kindSource:
		return info
	case kindGo:
		info.goConstruct = info.words > 0 && goConstructRE.Match(data)
		if !info.goConstruct {
			info.gzip = readGzipLiterals(data)
		}
		return info
	case kindNoDef:
		info.noDef = definesNothing(data)
	}
	if info.words == 0 && !sourceKeysRE.Match(data) {
		return info
	}
	info.decoded = true
	info.kindLike = kindValueRE.Match(data)
	info.mentions = len(looseKindRE.FindAllIndex(data, -1))
	_, crds, values, err := parseValues(fileWord, data)
	if err != nil {
		if pr, ok := asProblem(err); ok {
			info.unread = pr.msg
		} else {
			info.unread = err.Error()
		}
		if info.words > 0 && bytes.Contains(data, []byte(templateMarker)) {
			info.template = readTemplate(data)
			info.include = parseSpecIncludeTemplate(data)
		}
		if info.words > 0 && info.template == nil {
			summarizeUnread(data, info)
		}
		info.uncommented = readUncommented(kind, data, info)
		return info
	}
	for i := range crds {
		crds[i].Path = ""
	}
	info.crds = crds
	for _, v := range values {
		countKinds(v, info)
	}
	if len(values) == 1 {
		if obj, ok := values[0].(map[string]any); ok {
			info.kust = readKustomization(obj)
			info.chartDeps = externalChartDeps(obj)
			if len(crds) == 0 && info.kinds == 0 && !info.embedded && !info.quoted && !bytes.Contains(data, []byte(templateMarker)) && !wordFoldRE.Match(data) && definitionInside(values[0]) == "" && !hasDefinitionKindFold(values[0]) {
				info.sealedKustRefs = comparableKustomizationRefs(obj, info.kust)
				info.sealedChartRefs = comparableChartRefs(obj)
			}
		}
		if len(crds) == 0 && info.kinds > 0 {
			info.configProblem = transformerConfig(values[0])
		}
	} else {
		info.configProblem = "not a single document"
	}
	return info
}

// summarizeUnread reads bytes the v1 reader refused, without template
// syntax, as v1beta1 definitions or as kubebuilder patch fragments.
func summarizeUnread(data []byte, info *blobInfo) {
	crds, err := parseLegacy(data)
	switch {
	case err != nil:
		info.legacyProblem = err.Error()
		if pr, ok := asProblem(err); ok {
			info.legacyProblem = pr.msg
		}
	case crds != nil:
		info.legacy = crds
		info.legacyNested = holdsMore(data, len(crds))
		info.legacyImplied = legacyVersionImplied(data)
		return
	}
	if len(data) > MaxFileBytes || bytes.Contains(data, []byte(templateMarker)) {
		return
	}
	if _, values, err := decodeStrict(data); err == nil {
		info.fragment = readFragments(values)
		strs := &blobInfo{}
		for _, v := range values {
			countKinds(v, strs)
		}
		info.quoted = strs.quoted
	}
}

// legacyVersionImplied reports whether a v1beta1 definition of the bytes
// states its version by spec.version alone: the reader then takes that
// version as served and stored, which the file does not say. Bytes that do
// not decode count as implied.
func legacyVersionImplied(data []byte) bool {
	_, values, err := decodeStrict(data)
	if err != nil {
		return true
	}
	for _, v := range values {
		obj, ok := v.(map[string]any)
		if !ok {
			continue
		}
		if av, _ := obj["apiVersion"].(string); av != crdAPIVersionV1beta1 {
			continue
		}
		if k, _ := obj["kind"].(string); k == crdKind {
			if _, has := mapping(obj, "spec")["versions"]; !has {
				return true
			}
		}
	}
	return false
}

// holdsMore reports bytes that may hold a definition beside the defs read
// from them: in a string, or in a mapping that is not one of those documents.
// Bytes that do not decode are counted by the places that name the kind.
func holdsMore(data []byte, defs int) bool {
	_, values, err := decodeStrict(data)
	if err != nil {
		return len(looseKindRE.FindAllIndex(data, -1)) > defs
	}
	info := &blobInfo{}
	for _, v := range values {
		countKinds(v, info)
	}
	return info.embedded || info.quoted || info.kinds > defs
}

// countKinds counts kind: CustomResourceDefinition at any depth and notes
// manifests embedded in strings.
func countKinds(v any, info *blobInfo) {
	switch t := v.(type) {
	case map[string]any:
		if k, _ := t["kind"].(string); k == crdKind {
			info.kinds++
		}
		for _, c := range t {
			countKinds(c, info)
		}
	case []any:
		for _, c := range t {
			countKinds(c, info)
		}
	case string:
		if embeddedKindRE.MatchString(t) {
			info.embedded = true
		}
		if looseKindRE.MatchString(t) {
			info.quoted = true
		}
	}
}

// templateUnread starts the reason a templated file is not read.
const templateUnread = "with template directives, its rendered versions cannot be determined: "

// templateLine is a line of a templated file kept after its directive-only
// lines are removed, and whether it lies in a top-level metadata block.
type templateLine struct {
	text string
	meta bool
}

// templateAction returns the action of one template delimiter pair
// ("{{- if .x }}" is "if .x") and whether it trims the whitespace after
// it.
func templateAction(expr string) (action string, after bool) {
	inner := strings.TrimSuffix(strings.TrimPrefix(expr, "{{"), "}}")
	if len(inner) >= 2 && inner[0] == '-' && strings.ContainsRune(" \t\r\n", rune(inner[1])) {
		inner = inner[1:]
	}
	if n := len(inner); n >= 2 && inner[n-1] == '-' && strings.ContainsRune(" \t\r\n", rune(inner[n-2])) {
		inner, after = inner[:n-1], true
	}
	return strings.TrimSpace(inner), after
}

// directiveWord names a directive by its first word, with its article.
func directiveWord(word string) string {
	switch {
	case word == "":
		return "an empty"
	case strings.ContainsRune("aeiouAEIOU", rune(word[0])):
		return "an " + strconv.Quote(word)
	}
	return "a " + strconv.Quote(word)
}

// templateComment reports a template comment (expr is the whole action
// with its delimiters).
func templateComment(expr string) bool {
	return templateCommentRE.MatchString(expr) && strings.Count(expr, "*/") == 1
}

// boundedOutput returns why the output of an action that renders text may
// reach column 0 or span lines ("" when it cannot): it must be a release or
// chart name outside a with block (where the dot is another value), a field
// reference piped to quote, or a pipeline that ends in indent or nindent.
func boundedOutput(action string, inWith bool) string {
	switch {
	case indentedRE.MatchString(action), quotedRE.MatchString(action):
		return ""
	case releaseRefRE.MatchString(action) && !inWith:
		return ""
	}
	return "a template expression whose output may span lines (only a release or chart name, a quoted field, or a pipeline ending in indent or nindent is read)"
}

// trimsNothing reports that the first line of rest that is not blank
// starts at column 0: trimming the whitespace before it removes only line
// breaks and blank lines.
func trimsNothing(rest []string) bool {
	for _, line := range rest {
		if strings.TrimSpace(line) != "" {
			return strings.TrimLeft(line, " \t\r\v\f") == line
		}
	}
	return false
}

// readTemplate reads a templated file whose rendered definitions are
// determined by its literal lines. It is checked line by line before it
// is decoded:
//   - a line that holds only one template directive is removed, and is
//     accepted only as a template comment (anywhere), as the condition
//     around the whole file (an if on the first line that is not blank or
//     a comment, whose end is the last line that is not blank), or as an
//     if, with, end, include or toYaml directive inside a top-level
//     metadata block (from a metadata: line at column 0 to the next line
//     at column 0 that is not blank or a comment). Every if and with in a
//     metadata block ends inside it. An else, range, define, template or
//     block, a variable assignment, and a directive anywhere else make the
//     file unread;
//   - a directive that trims the line break after it is accepted only on
//     the last line, or on the first line that is not blank when the next
//     line that is not blank starts at column 0 (nothing is joined and no
//     indentation is lost), and an expression inside a line may not trim
//     the line break before or after it: either joins two lines;
//   - an expression inside a line is accepted only in a top-level metadata
//     block or in the conversion block of a top-level spec, and is replaced
//     by a placeholder; a key whose whole value is an expression followed
//     by more indented lines (labels: {{- include ... | nindent 4 }})
//     keeps its literal children, in metadata only;
//   - an expression left open across lines makes the file unread;
//   - every action is well formed (its text holds no "{{" or "}}"), a
//     comment is one as the template lexer reads it, and an action that
//     renders text is bounded (boundedOutput); a directive-only include or
//     toYaml line must end in indent or nindent.
//
// The decoded documents are then walked: a placeholder in a document's
// apiVersion or kind, in a definition's metadata.name, or anywhere in its
// spec but spec.conversion makes the file unread. What is left must decode
// as apiextensions.k8s.io/v1 definitions like any other file.
func readTemplate(data []byte) *templateRead {
	tr := &templateRead{kindTemplated: templatedKindRE.Match(data)}
	refuse := func(why string) *templateRead {
		tr.unread = templateUnread + why
		tr.crds = nil
		return tr
	}
	if len(data) > MaxFileBytes {
		return refuse(fmt.Sprintf("the file is over the %d-byte bound", MaxFileBytes))
	}
	lines := strings.Split(string(data), "\n")
	first, last := -1, -1
	for i, line := range lines {
		if strings.TrimSpace(line) != "" {
			if first < 0 {
				first = i
			}
			last = i
		}
	}
	var kept []templateLine
	// metaStarts and convStarts are the kept lines (1-based) that open a
	// metadata or a spec.conversion block.
	var metaStarts, convStarts []int
	depth, metaDepth := 0, 0
	wrapper, seen := false, false
	// withs holds, for each open if or with, whether it is a with: inside
	// one the dot is another value, so .Release is not the release.
	var withs []bool
	inMeta, inSpec, inConv := false, false, false
	specIndent, convIndent := -1, 0
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "{{") && templateRE.FindString(t) == t {
			if strings.Contains(t[2:], "{{") {
				return refuse("a template action is not well formed")
			}
			action, after := templateAction(t)
			if after && i != last && !(i == first && trimsNothing(lines[i+1:])) {
				return refuse("a directive trims the line break after it")
			}
			if templateComment(t) {
				continue
			}
			if assignRE.MatchString(action) {
				return refuse("a template variable is assigned")
			}
			word := ""
			if f := strings.Fields(action); len(f) > 0 {
				word = f[0]
			}
			first := !seen
			seen = true
			switch {
			case word == "if" && first && depth == 0:
				wrapper, depth = true, 1
				withs = append(withs, false)
			case word == "end" && wrapper && depth == 1:
				if i != last {
					return refuse("the condition around the whole file ends before its last line")
				}
				if inMeta && metaDepth != depth {
					return refuse("a condition in metadata does not end inside it")
				}
				inMeta, depth, withs = false, 0, nil
			case !inMeta:
				return refuse(directiveWord(word) + " directive outside metadata")
			case word == "if" || word == "with":
				depth++
				withs = append(withs, word == "with")
			case word == "end":
				if depth <= metaDepth {
					return refuse("an end in metadata closes a condition opened outside it")
				}
				depth--
				withs = withs[:len(withs)-1]
			case word == "include" || word == "toYaml":
				if !indentedRE.MatchString(action) {
					return refuse(directiveWord(word) + " directive whose output does not end in indent or nindent")
				}
			default:
				return refuse(directiveWord(word) + " directive")
			}
			continue
		}
		if t == "" {
			kept = append(kept, templateLine{text: line, meta: inMeta})
			continue
		}
		comment := strings.HasPrefix(t, "#")
		if !comment {
			seen = true
			indent := indentOf(line)
			switch {
			case indent == 0:
				if inMeta && depth != metaDepth {
					return refuse("a condition in metadata does not end inside it")
				}
				inMeta, inSpec, inConv = false, false, false
				switch strings.TrimRight(line, " \t\r") {
				case "metadata:":
					inMeta, metaDepth = true, depth
					metaStarts = append(metaStarts, len(kept)+1)
				case "spec:":
					inSpec, specIndent = true, -1
				}
			case inSpec:
				if specIndent < 0 {
					specIndent = indent
				}
				if inConv && indent <= convIndent {
					inConv = false
				}
				if indent == specIndent && strings.TrimRight(line, " \t\r") == strings.Repeat(" ", indent)+"conversion:" {
					inConv, convIndent = true, indent
					convStarts = append(convStarts, len(kept)+1)
				}
			}
		}
		if strings.Contains(line, "{{") {
			if !inMeta && !inConv {
				return refuse("a template expression outside metadata and spec.conversion")
			}
			if strings.HasPrefix(t, "{{-") || strings.HasSuffix(t, "-}}") {
				return refuse("a template expression trims a line break")
			}
			// An action whose text holds "}}" ends early: the rest of it is
			// left over.
			if strings.Contains(templateRE.ReplaceAllString(line, ""), "}}") {
				return refuse("a template action is not well formed")
			}
			for _, expr := range templateRE.FindAllString(line, -1) {
				if strings.Contains(expr[2:], "{{") {
					return refuse("a template action is not well formed")
				}
				if templateComment(expr) {
					continue
				}
				action, _ := templateAction(expr)
				word := ""
				if f := strings.Fields(action); len(f) > 0 {
					word = f[0]
				}
				switch {
				case assignRE.MatchString(action):
					return refuse("a template variable is assigned")
				case slicesContains([]string{"if", "else", "end", "range", "with", "define", "template", "block", "break", "continue"}, word):
					return refuse(directiveWord(word) + " directive inside a line")
				case inConv && (strings.Contains(action, "indent") || strings.Contains(action, "toYaml")):
					return refuse("a template expression in spec.conversion that may span lines")
				}
				if why := boundedOutput(action, slices.Contains(withs, true)); why != "" {
					return refuse(why)
				}
			}
		}
		kept = append(kept, templateLine{text: line, meta: inMeta})
	}
	if inMeta && depth != metaDepth {
		return refuse("a condition in metadata does not end inside it")
	}
	if depth != 0 {
		return refuse("a condition does not end")
	}
	var b strings.Builder
	for i, k := range kept {
		line := k.text
		// A key whose whole value is an expression followed by more
		// indented lines (labels: {{- include ... | nindent 4 }}) keeps
		// its literal children: the expression adds entries to them.
		if m := valueExprRE.FindStringSubmatch(line); m != nil && i+1 < len(kept) && indentOf(kept[i+1].text) > indentOf(line) && strings.TrimSpace(kept[i+1].text) != "" {
			if !k.meta {
				return refuse("a key outside metadata whose value is an expression has more lines under it")
			}
			line = m[1]
		}
		line = templateRE.ReplaceAllString(line, placeholder)
		// A closing "}}" alone is text (a brace in a description); an
		// opening "{{" left over starts an expression that spans lines.
		if strings.Contains(line, "{{") {
			return refuse("a template expression spans lines")
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	text := []byte(b.String())
	nodes, values, err := decodeStrict(text)
	if err != nil {
		return refuse("with them removed, the file is not decodable within the strict YAML subset")
	}
	if why := templatedFields(nodes, values, metaStarts, convStarts, tr); why != "" {
		return refuse(why)
	}
	_, crds, err := parseFile(fileWord, text)
	if err != nil {
		msg := err.Error()
		if pr, ok := asProblem(err); ok {
			msg = pr.msg
		}
		return refuse("with them removed, " + msg)
	}
	for i := range crds {
		crds[i].Path = ""
	}
	tr.crds = crds
	return tr
}

// templatedFields checks the decoded documents of a templated file: every
// line that opened a metadata or spec.conversion block is that key of a
// document, no apiVersion or kind is a placeholder, and in a definition a
// placeholder lies only in metadata (not its name) and spec.conversion.
func templatedFields(nodes []*yaml.Node, values []any, metaStarts, convStarts []int, tr *templateRead) string {
	metas, convs := map[int]bool{}, map[int]bool{}
	for _, root := range nodes {
		if key := keyNode(root, "metadata"); key != nil && key.Column == 1 {
			metas[key.Line] = true
		}
		spec, _ := child(root, "spec")
		if key := keyNode(spec, "conversion"); key != nil {
			convs[key.Line] = true
		}
	}
	for _, l := range metaStarts {
		if !metas[l] {
			return "a metadata line is not the metadata of a document"
		}
	}
	for _, l := range convStarts {
		if !convs[l] {
			return "a conversion line is not the spec.conversion of a document"
		}
	}
	for _, v := range values {
		obj, ok := v.(map[string]any)
		if !ok {
			continue
		}
		if templated(obj["apiVersion"]) || templated(obj["kind"]) {
			tr.kindTemplated = true
			return "a document's apiVersion or kind is a template expression"
		}
		if kind, _ := obj["kind"].(string); kind != crdKind {
			continue
		}
		for _, key := range sortedKeys(obj) {
			val := obj[key]
			switch {
			case strings.Contains(key, placeholder):
				return "a top-level key is a template expression"
			case key == "metadata":
				if meta, _ := val.(map[string]any); templated(meta["name"]) {
					return "metadata.name is a template expression"
				}
			case key == "spec":
				spec, ok := val.(map[string]any)
				if !ok && templated(val) {
					return "spec holds a template expression"
				}
				for _, sk := range sortedKeys(spec) {
					if sk != "conversion" && (strings.Contains(sk, placeholder) || templated(spec[sk])) {
						return "spec." + sk + " holds a template expression"
					}
				}
			case templated(val):
				return key + " holds a template expression"
			}
		}
	}
	return ""
}

// keyNode returns the key node of key in a mapping node.
func keyNode(n *yaml.Node, key string) *yaml.Node {
	_, k := child(n, key)
	return k
}

// templated reports a placeholder anywhere in a decoded value.
func templated(v any) bool {
	switch t := v.(type) {
	case string:
		return strings.Contains(t, placeholder)
	case map[string]any:
		for k, c := range t {
			if strings.Contains(k, placeholder) || templated(c) {
				return true
			}
		}
	case []any:
		for _, c := range t {
			if templated(c) {
				return true
			}
		}
	}
	return false
}

// prePatchRefused starts the note added to a pre-patch kustomization whose
// rendering the scan does not accept.
const prePatchRefused = "; not a pre-patch rendering the scan accepts: "

// checkPrePatch checks the claim of a reviewed pre-patch exclusion at one
// tag: the files under the entry are the definitions the kustomization it
// names (e.PrePatch) renders into the listed paths, before its patches
// apply. It is accepted only in this exact shape:
//   - the kustomization, strictly decoded, holds exactly the keys resources
//     and patches; its one resource is a local path that resolves to the
//     entry directory, and each patch entry holds exactly a target (group
//     apiextensions.k8s.io, version v1, kind CustomResourceDefinition and a
//     literal name, whose only regular expression characters are dots and
//     which, anchored as kustomize anchors it, matches no other definition
//     of the resources) and a path to a file inside the kustomization's
//     directory;
//   - the entry directory's kustomization.yaml, strictly decoded, holds
//     exactly the key resources, each a file in that directory; they are
//     every file under the entry that names the kind, and each holds
//     apiextensions.k8s.io/v1 definitions only, strictly read;
//   - every operation of every patch file is one schemaOnlyPatch accepts,
//     or adds to /spec/versions/- a version that the definition does not
//     yet list, with served: false and storage: false as booleans (and
//     only a name and a schema besides); a patch target that no resource
//     defines refuses the entry;
//   - with the patches applied, the definitions are those of the inventory
//     (same names; group, kind, versions and served flags).
//
// Then the resource files are pre-patch copies and the kustomization is
// class pre-patch, neither blocking attestation. Otherwise nothing
// changes: the files keep their classes (a definition that differs from
// the listed paths stays a conflict) and a kustomization that is a
// reference says why the rendering was refused.
func (x *Extractor) checkPrePatch(r extract.PinnedReader, repo extract.RepoRef, commit string, tg Target, e Exclusion, rec *ScanRecord, inv *Inventory) error {
	// The files under the entry that name the kind.
	present := map[string]bool{}
	for _, p := range rec.Copies {
		if exclusionMatches(e.Path, p) {
			present[p] = true
		}
	}
	for _, f := range rec.Findings {
		if exclusionMatches(e.Path, f.Path) {
			present[f.Path] = true
		}
	}
	if len(present) == 0 {
		return nil
	}
	acc, why, err := x.readPrePatch(r, repo, commit, tg, e, present, inv)
	if err != nil {
		return err
	}
	if why != "" {
		for i := range rec.Findings {
			if f := &rec.Findings[i]; f.Path == e.PrePatch && f.Class == ClassReference {
				f.Detail += prePatchRefused + why
			}
		}
		return nil
	}
	var copies []string
	for _, p := range rec.Copies {
		if acc.files[p] == nil {
			copies = append(copies, p)
		}
	}
	rec.Copies = append([]string{}, copies...)
	var records []CopyRecord
	for _, c := range rec.CopyRecords {
		if acc.files[c.Path] == nil {
			records = append(records, c)
		}
	}
	rec.CopyRecords = records
	var out []Finding
	for _, f := range rec.Findings {
		if acc.files[f.Path] == nil && f.Path != e.PrePatch {
			out = append(out, f)
		}
	}
	for p, pf := range acc.files {
		fd := namedCopy(Finding{Path: p, SHA256: pf.sha256, Location: e.Path}, ClassPrePatchCopy, pf.crds, "with the patches of "+e.PrePatch+" applied ("+pf.ops+"), a copy of the listed paths")
		out = append(out, fd)
	}
	kf := Finding{Path: e.PrePatch, SHA256: acc.sha256, Class: ClassPrePatch, Detail: fmt.Sprintf("renders %s into the listed paths with patches that only change version schemas, conversion settings and metadata labels and annotations, or add unserved versions", e.Path)}
	if at := tg.placeOf(e.PrePatch); at.kind != locTree {
		kf.Location = at.entry
	}
	rec.Findings = append(out, kf)
	return nil
}

// prePatchFile is one resource file of an accepted pre-patch rendering:
// its definitions with the patches applied and what the patches did.
type prePatchFile struct {
	sha256 string
	crds   []CRD
	ops    string
}

// prePatchRead is an accepted pre-patch rendering: its resource files by
// path, and the kustomization's sha256.
type prePatchRead struct {
	files  map[string]*prePatchFile
	sha256 string
}

// readPrePatch reads a pre-patch rendering (see checkPrePatch). It returns
// why it is refused ("" when it is accepted); reader errors other than a
// missing file abort.
func (x *Extractor) readPrePatch(r extract.PinnedReader, repo extract.RepoRef, commit string, tg Target, e Exclusion, present map[string]bool, inv *Inventory) (*prePatchRead, string, error) {
	acc := &prePatchRead{files: map[string]*prePatchFile{}}
	entryDir := strings.TrimSuffix(e.Path, "/")
	read := func(p string) ([]byte, string, error) {
		data, err := r.Read(repo, commit, p)
		switch {
		case isNotFound(err):
			return nil, fmt.Sprintf("%s does not exist", p), nil
		case err != nil:
			return nil, "", err
		case len(data) > MaxFileBytes:
			return nil, fmt.Sprintf("%s is over the %d-byte bound", p, MaxFileBytes), nil
		}
		return data, "", nil
	}
	// The patches kustomization.
	data, why, err := read(e.PrePatch)
	if why != "" || err != nil {
		return nil, why, err
	}
	sum := sha256.Sum256(data)
	acc.sha256 = "sha256:" + hex.EncodeToString(sum[:])
	kdir := path.Dir(e.PrePatch)
	obj, why := strictMapping(data, "resources", "patches")
	if why != "" {
		return nil, e.PrePatch + " " + why, nil
	}
	res, ok := obj["resources"].([]any)
	if rel, _ := firstString(res); !ok || len(res) != 1 || rel == "" || remoteSource(rel) || strings.HasPrefix(rel, "/") || path.Join(kdir, rel) != entryDir {
		return nil, fmt.Sprintf("%s does not have exactly one resource, the entry directory %s", e.PrePatch, entryDir), nil
	}
	patches, ok := obj["patches"].([]any)
	if !ok || len(patches) == 0 || len(patches) > maxKustomizePatches {
		return nil, fmt.Sprintf("%s patches is not a list of 1 to %d entries", e.PrePatch, maxKustomizePatches), nil
	}
	type patchRef struct{ name, file string }
	var refs []patchRef
	for i, it := range patches {
		ref, why := prePatchEntry(it, kdir)
		if why != "" {
			return nil, fmt.Sprintf("%s patch %d %s", e.PrePatch, i+1, why), nil
		}
		refs = append(refs, patchRef{ref[0], ref[1]})
	}
	// The resources kustomization of the entry directory.
	ekust := entryDir + "/kustomization.yaml"
	data, why, err = read(ekust)
	if why != "" || err != nil {
		return nil, why, err
	}
	eobj, why := strictMapping(data, "resources")
	if why != "" {
		return nil, ekust + " " + why, nil
	}
	items, ok := eobj["resources"].([]any)
	if !ok || len(items) == 0 {
		return nil, ekust + " resources is not a list of files", nil
	}
	listed := map[string]bool{}
	var paths []string
	for _, it := range items {
		s, _ := it.(string)
		full := path.Join(entryDir, s)
		if s == "" || strings.Contains(s, "/") || remoteSource(s) || !cleanRepoPath(full) || path.Dir(full) != entryDir || listed[full] {
			return nil, fmt.Sprintf("%s resource %q is not a file of the directory", ekust, s), nil
		}
		listed[full] = true
		paths = append(paths, full)
	}
	sort.Strings(paths)
	for _, p := range sortedSet(present) {
		if !listed[p] {
			return nil, fmt.Sprintf("%s names the CustomResourceDefinition kind and is not a resource of %s", p, ekust), nil
		}
	}
	// The definitions before the patches, by name.
	byName := map[string]*CRD{}
	fileOf := map[string]string{}
	var names []string
	for _, p := range paths {
		if !present[p] {
			return nil, fmt.Sprintf("resource %s of %s does not define a CustomResourceDefinition", p, ekust), nil
		}
		if at := tg.placeOf(p); at.entry != e.Path {
			return nil, fmt.Sprintf("resource %s lies under another exclusion", p), nil
		}
		data, why, err := read(p)
		if why != "" || err != nil {
			return nil, why, err
		}
		frec, crds, err := parseFile(fileWord, data)
		if err != nil || frec.OtherDocuments > 0 || len(crds) == 0 {
			return nil, fmt.Sprintf("resource %s is not strictly read as apiextensions.k8s.io/v1 definitions only", p), nil
		}
		acc.files[p] = &prePatchFile{sha256: frec.SHA256}
		for i := range crds {
			c := crds[i]
			c.Path = ""
			if byName[c.Name] != nil {
				return nil, fmt.Sprintf("%s is defined twice among the resources", c.Name), nil
			}
			byName[c.Name], fileOf[c.Name] = &c, p
			names = append(names, c.Name)
		}
	}
	sort.Strings(names)
	// The patches, in order.
	added := map[string][]string{}
	schemaOps := map[string]int{}
	for _, ref := range refs {
		c := byName[ref.name]
		if c == nil {
			return nil, fmt.Sprintf("a patch targets %s, which no resource defines", ref.name), nil
		}
		target := regexp.MustCompile(`^(?:` + ref.name + `)$`)
		for _, n := range names {
			if n != ref.name && target.MatchString(n) {
				return nil, fmt.Sprintf("the patch target %s also selects %s", ref.name, n), nil
			}
		}
		data, why, err := read(ref.file)
		if why != "" || err != nil {
			return nil, why, err
		}
		ops, why := patchOps(data)
		if why != "" {
			return nil, fmt.Sprintf("patch %s: %s", ref.file, why), nil
		}
		for i, o := range ops {
			if schemaOnlyOp(i, o) == "" {
				schemaOps[ref.name]++
				continue
			}
			v, why := unservedVersionOp(o)
			if why != "" {
				return nil, fmt.Sprintf("patch %s operation %d %s", ref.file, i, why), nil
			}
			if _, listed := c.version(v); listed {
				return nil, fmt.Sprintf("patch %s operation %d adds version %s, which %s already lists", ref.file, i, v, ref.name), nil
			}
			c.Versions = append(c.Versions, CRDVersion{Name: v})
			added[ref.name] = append(added[ref.name], v)
		}
	}
	// The patched definitions are the listed ones.
	if inv == nil {
		return nil, "no inventory", nil
	}
	known := map[string]*CRD{}
	for i := range inv.CRDs {
		known[inv.CRDs[i].Name] = &inv.CRDs[i]
	}
	for _, n := range names {
		k := known[n]
		switch {
		case k == nil:
			return nil, fmt.Sprintf("the listed paths do not define %s", n), nil
		case !sameServing(k, byName[n]):
			return nil, fmt.Sprintf("%s: versions %s once patched, %s in %s", n, servingString(byName[n]), servingString(k), k.Path), nil
		}
	}
	for _, c := range inv.CRDs {
		if byName[c.Name] == nil {
			return nil, fmt.Sprintf("the listed paths define %s, which no resource does", c.Name), nil
		}
	}
	for p, pf := range acc.files {
		var parts []string
		for _, n := range names {
			if fileOf[n] != p {
				continue
			}
			pf.crds = append(pf.crds, *byName[n])
			var did []string
			if vs := added[n]; len(vs) > 0 {
				did = append(did, "adds unserved "+strings.Join(vs, ", "))
			}
			switch k := schemaOps[n]; {
			case k == 1:
				did = append(did, "1 schema-only operation")
			case k > 1:
				did = append(did, fmt.Sprintf("%d schema-only operations", k))
			}
			if len(did) == 0 {
				did = append(did, "no patch")
			}
			parts = append(parts, n+": "+strings.Join(did, ", "))
		}
		pf.ops = strings.Join(parts, "; ")
	}
	return acc, "", nil
}

// strictMapping decodes a file as one strict mapping with exactly the
// given keys.
func strictMapping(data []byte, keys ...string) (map[string]any, string) {
	if strings.Contains(string(data), templateMarker) {
		return nil, "is templated"
	}
	_, values, err := decodeStrict(data)
	if err != nil || len(values) != 1 {
		return nil, "is not a single strictly decodable document"
	}
	obj, ok := values[0].(map[string]any)
	if !ok {
		return nil, "is not a mapping"
	}
	for _, k := range sortedKeys(obj) {
		if !slices.Contains(keys, k) {
			return nil, fmt.Sprintf("has key %q (only %s are read)", k, strings.Join(keys, " and "))
		}
	}
	for _, k := range keys {
		if _, ok := obj[k]; !ok {
			return nil, fmt.Sprintf("has no %s", k)
		}
	}
	return obj, ""
}

func sortedSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func firstString(items []any) (string, bool) {
	if len(items) == 0 {
		return "", false
	}
	s, ok := items[0].(string)
	return s, ok
}

// literalNameRE is a definition name whose only regular expression
// characters are its dots.
var literalNameRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)+$`)

// prePatchEntry checks one patch entry of a pre-patch kustomization and
// returns the definition it targets and its file.
func prePatchEntry(v any, kdir string) ([2]string, string) {
	var out [2]string
	entry, ok := v.(map[string]any)
	if !ok {
		return out, "is not a mapping"
	}
	for _, k := range sortedKeys(entry) {
		if k != "target" && k != "path" {
			return out, fmt.Sprintf("has key %q (only target and path are read)", k)
		}
	}
	target, ok := entry["target"].(map[string]any)
	if !ok {
		return out, "has no target mapping"
	}
	for _, k := range sortedKeys(target) {
		switch k {
		case "group", "version", "kind", "name":
		default:
			return out, fmt.Sprintf("target has key %q", k)
		}
	}
	group, _ := target["group"].(string)
	version, _ := target["version"].(string)
	kind, _ := target["kind"].(string)
	name, _ := target["name"].(string)
	switch {
	case group != crdGroup || version != "v1" || kind != crdKind:
		return out, fmt.Sprintf("target is not group %s, version v1, kind %s", crdGroup, crdKind)
	case len(name) > maxNameBytes || !literalNameRE.MatchString(name) || regexp.QuoteMeta(name) != strings.ReplaceAll(name, ".", `\.`):
		return out, fmt.Sprintf("target name %q is not a literal definition name", name)
	}
	rel, _ := entry["path"].(string)
	full := path.Join(kdir, rel)
	if rel == "" || strings.HasPrefix(rel, "/") || remoteSource(rel) || !cleanRepoPath(full) || !strings.HasPrefix(full, kdir+"/") {
		return out, fmt.Sprintf("path %q is not a file inside %s", rel, kdir)
	}
	return [2]string{name, full}, ""
}

// unservedVersionOp reads a JSON 6902 operation that adds an unserved,
// unstored version at the end of spec.versions and returns its name.
func unservedVersionOp(v any) (string, string) {
	op, _ := v.(map[string]any)
	for _, k := range sortedKeys(op) {
		if k != "op" && k != "path" && k != "value" {
			return "", fmt.Sprintf("has key %q", k)
		}
	}
	if o, _ := op["op"].(string); o != "add" {
		return "", fmt.Sprintf("is op %q outside version schemas, conversion settings and metadata labels and annotations", o)
	}
	if p, _ := op["path"].(string); p != "/spec/versions/-" {
		return "", fmt.Sprintf("adds at %q, outside version schemas, conversion settings, metadata labels and annotations and the end of spec.versions", p)
	}
	value, ok := op["value"].(map[string]any)
	if !ok {
		return "", "adds a version that is not a mapping"
	}
	for _, k := range sortedKeys(value) {
		switch k {
		case "name", "served", "storage", "schema":
		default:
			return "", fmt.Sprintf("adds a version with key %q", k)
		}
	}
	name, _ := value["name"].(string)
	served, sok := value["served"].(bool)
	stored, tok := value["storage"].(bool)
	switch {
	case !versionRE.MatchString(name) || len(name) > maxVersionNameByte:
		return "", fmt.Sprintf("adds a version named %q", value["name"])
	case !sok || !tok || served || stored:
		return "", fmt.Sprintf("adds version %s without served: false and storage: false", name)
	}
	return name, ""
}

// remoteSource reports a kustomize resource or chart repository that lies
// in another repository.
func remoteSource(s string) bool {
	s = strings.TrimSpace(s)
	switch {
	case s == "" || strings.HasPrefix(s, "file://"):
		return false
	case strings.Contains(s, "://"), strings.HasPrefix(s, "git@"), strings.HasPrefix(s, "github.com/"), strings.HasPrefix(s, "gitlab.com/"), strings.HasPrefix(s, "bitbucket.org/"), strings.Contains(s, "?ref="), strings.HasPrefix(s, "@"), strings.HasPrefix(s, "oci:"):
		return true
	}
	return false
}

// externalChartDeps lists the dependencies of a Chart.yaml mapping that
// come from another repository (a repository other than a local file://
// path or none).
func externalChartDeps(obj map[string]any) []string {
	deps, ok := obj["dependencies"].([]any)
	if !ok {
		return nil
	}
	if _, chart := obj["apiVersion"]; !chart {
		return nil
	}
	var out []string
	for _, d := range deps {
		m, ok := d.(map[string]any)
		if !ok {
			out = append(out, "a dependency that is not a mapping")
			continue
		}
		repo, _ := m["repository"].(string)
		if !remoteSource(repo) {
			continue
		}
		name, _ := m["name"].(string)
		version, _ := m["version"].(string)
		out = append(out, fmt.Sprintf("%s %s from %s", name, version, repo))
	}
	sort.Strings(out)
	return out
}

// hasDefinitionKindFold reports whether a decoded YAML/JSON value holds the
// CustomResourceDefinition word in any letter case (in any map key or string
// value, including after YAML escape decoding), or an apiextensions.k8s.io
// apiVersion, or a string matching looseKindFoldRE. Used only on the
// comparable sealed-excluded path.
func hasDefinitionKindFold(v any) bool {
	switch t := v.(type) {
	case map[string]any:
		for k, c := range t {
			if wordFoldRE.MatchString(k) {
				return true
			}
			if s, ok := c.(string); ok {
				if strings.EqualFold(k, "apiVersion") && strings.HasPrefix(strings.ToLower(s), strings.ToLower(crdAPIGroupPrefix)) {
					return true
				}
			}
			if hasDefinitionKindFold(c) {
				return true
			}
		}
	case []any:
		for _, c := range t {
			if hasDefinitionKindFold(c) {
				return true
			}
		}
	case string:
		if wordFoldRE.MatchString(t) || looseKindFoldRE.MatchString(t) {
			return true
		}
	}
	return false
}

// comparableKustomizationKeys are the top-level keys a kustomization sealed
// for external sources may hold when its hidden surface is compared across
// releases. Any key that can inject local or generated manifests, CRD files,
// Helm charts or plugins fails closed.
var comparableKustomizationKeys = map[string]bool{
	"apiVersion":        true,
	"kind":              true,
	"metadata":          true,
	"resources":         true,
	"bases":             true,
	"components":        true,
	"patches":           true,
	"patchesJson6902":   true,
	"replacements":      true,
	"namespace":         true,
	"namePrefix":        true,
	"nameSuffix":        true,
	"commonLabels":      true,
	"commonAnnotations": true,
	"labels":            true,
	"images":            true,
	"replicas":          true,
	"sortOptions":       true,
}

// comparableKustomizationRefs returns the complete, sorted external references
// of a decoded single-document kustomization when it holds no local resource,
// component or base, no CRD patch, no open selector or untargeted patch, and
// no key outside comparableKustomizationKeys; nil otherwise.
func comparableKustomizationRefs(obj map[string]any, k *kustomization) []string {
	if k == nil || len(k.remote) == 0 || len(k.local) > 0 || len(k.configs) > 0 || k.configBad != "" ||
		k.crdTargets > 0 || len(k.patchPaths) > 0 || k.inline > 0 || k.inlineBad != "" || k.problem != "" || k.open != "" {
		return nil
	}
	for key := range obj {
		if !comparableKustomizationKeys[key] {
			return nil
		}
	}
	if raw, ok := obj["apiVersion"]; ok {
		av, ok := raw.(string)
		if !ok || strings.HasPrefix(av, crdAPIGroupPrefix) {
			return nil
		}
	}
	if raw, ok := obj["kind"]; ok {
		kind, ok := raw.(string)
		if !ok || (kind != "" && kind != "Kustomization") {
			return nil
		}
	}
	var refs []string
	for _, field := range []string{"resources", "bases", "components"} {
		raw, present := obj[field]
		if !present {
			continue
		}
		items, ok := raw.([]any)
		if !ok {
			return nil
		}
		for _, it := range items {
			s, ok := it.(string)
			if !ok || !remoteSource(s) {
				return nil
			}
			refs = append(refs, "kustomize:"+field+":"+s)
		}
	}
	if len(refs) == 0 {
		return nil
	}
	for _, field := range []string{"patches", "patchesJson6902"} {
		raw, present := obj[field]
		if !present {
			continue
		}
		items, ok := raw.([]any)
		if !ok {
			return nil
		}
		for _, it := range items {
			entry, ok := it.(map[string]any)
			if !ok {
				return nil
			}
			for pk := range entry {
				if pk != "target" && pk != "patch" && pk != "options" {
					return nil
				}
			}
			target, ok := entry["target"].(map[string]any)
			if !ok {
				return nil
			}
			kind, _ := target["kind"].(string)
			if !literalOtherKind(kind) || strings.EqualFold(kind, crdKind) {
				return nil
			}
		}
	}
	sort.Strings(refs)
	return refs
}

var comparableChartDepKeys = map[string]bool{
	"name":       true,
	"version":    true,
	"repository": true,
	"condition":  true,
	"tags":       true,
	"enabled":    true,
	"alias":      true,
}

// comparableChartRefs returns the complete, sorted external dependency
// references of a decoded single-document Chart.yaml when every dependency
// names a remote repository and uses only known dependency fields; nil
// otherwise.
func comparableChartRefs(obj map[string]any) []string {
	av, ok := obj["apiVersion"].(string)
	if !ok || av == "" || strings.HasPrefix(av, crdAPIGroupPrefix) {
		return nil
	}
	if raw, present := obj["kind"]; present {
		kind, ok := raw.(string)
		if !ok || (kind != "" && kind != "application" && kind != "library") {
			return nil
		}
	}
	deps, ok := obj["dependencies"].([]any)
	if !ok || len(deps) == 0 {
		return nil
	}
	refs := make([]string, 0, len(deps))
	for _, d := range deps {
		m, ok := d.(map[string]any)
		if !ok {
			return nil
		}
		for key := range m {
			if !comparableChartDepKeys[key] {
				return nil
			}
		}
		repo, ok := m["repository"].(string)
		if !ok || !remoteSource(repo) {
			return nil
		}
		name, ok := m["name"].(string)
		if !ok || name == "" {
			return nil
		}
		ver, ok := m["version"].(string)
		if !ok {
			return nil
		}
		parts := []string{"name=" + name, "version=" + ver, "repository=" + repo}
		if raw, has := m["alias"]; has {
			s, ok := raw.(string)
			if !ok {
				return nil
			}
			parts = append(parts, "alias="+s)
		}
		if raw, has := m["condition"]; has {
			s, ok := raw.(string)
			if !ok {
				return nil
			}
			parts = append(parts, "condition="+s)
		}
		if raw, has := m["enabled"]; has {
			b, ok := raw.(bool)
			if !ok {
				return nil
			}
			parts = append(parts, fmt.Sprintf("enabled=%t", b))
		}
		if raw, has := m["tags"]; has {
			items, ok := raw.([]any)
			if !ok {
				return nil
			}
			tags := make([]string, 0, len(items))
			for _, it := range items {
				s, ok := it.(string)
				if !ok {
					return nil
				}
				tags = append(tags, s)
			}
			sort.Strings(tags)
			parts = append(parts, "tags="+strings.Join(tags, ","))
		}
		refs = append(refs, "chart:"+strings.Join(parts, "\x00"))
	}
	sort.Strings(refs)
	return refs
}

func isKustomizationName(base string) bool {
	return base == "kustomization.yaml" || base == "kustomization.yml" || base == "Kustomization"
}

// definesNothing checks that a YAML or JSON file defines no
// CustomResourceDefinition and is no install surface ("" when it holds, the
// reason otherwise). It is a function of the bytes only. The file must be
// within the size bound, hold no template syntax and be strictly
// decodable; no document may be an apiextensions.k8s.io object or of the
// kind, a kustomization (kind Kustomization or Component, or a mapping with
// a kustomization field this scan reads) or a chart (a dependencies key);
// no mapping at any depth may name the kind as a value and have a spec;
// and no string may name the kind as a key's value in any form.
func definesNothing(data []byte) string {
	if len(data) > MaxFileBytes {
		return fmt.Sprintf("it is over the %d-byte bound", MaxFileBytes)
	}
	if bytes.Contains(data, []byte(templateMarker)) {
		return "it holds template syntax"
	}
	_, values, err := decodeStrict(data)
	if err != nil {
		return "it is not decodable within the strict YAML subset"
	}
	for i, v := range values {
		if obj, ok := v.(map[string]any); ok {
			kind, _ := obj["kind"].(string)
			apiVersion, _ := obj["apiVersion"].(string)
			_, deps := obj["dependencies"]
			switch {
			case kind == crdKind || strings.HasPrefix(apiVersion, crdAPIGroupPrefix):
				return fmt.Sprintf("document %d is an %s object or of kind %s", i+1, strings.TrimSuffix(crdAPIGroupPrefix, "/"), crdKind)
			case kind == "Kustomization" || kind == "Component" || !emptyKustomization(readKustomization(obj)):
				return fmt.Sprintf("document %d reads as a kustomization", i+1)
			case deps:
				return fmt.Sprintf("document %d names dependencies", i+1)
			}
		}
		if why := definitionInside(v); why != "" {
			return fmt.Sprintf("document %d: %s", i+1, why)
		}
	}
	return ""
}

// emptyKustomization reports a mapping read as a kustomization that names
// nothing the scan reads (nil: another kind).
func emptyKustomization(k *kustomization) bool {
	return k == nil || (len(k.configs) == 0 && k.configBad == "" && k.crdTargets == 0 && len(k.patchPaths) == 0 && k.inline == 0 &&
		k.inlineBad == "" && k.problem == "" && k.open == "" && len(k.remote) == 0 && len(k.local) == 0)
}

// definitionInside walks a decoded value, map keys in sorted order: a
// mapping that holds the kind as the value of any key and has a spec, or a
// string that holds a manifest line naming the kind ("" when none does).
func definitionInside(v any) string {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if _, spec := t["spec"]; spec {
			for _, k := range keys {
				if s, ok := t[k].(string); ok && s == crdKind {
					return fmt.Sprintf("a mapping with %s: %s has a spec", k, crdKind)
				}
			}
		}
		for _, k := range keys {
			if why := definitionInside(t[k]); why != "" {
				return why
			}
		}
	case []any:
		for _, c := range t {
			if why := definitionInside(c); why != "" {
				return why
			}
		}
	case string:
		if looseKindRE.MatchString(t) {
			return "a string holds a manifest that names " + crdKind
		}
	}
	return ""
}

// classify places a candidate file against the inventory of its tag and
// its location. found is false when the file holds nothing CRD-like and
// names no other repository. dirs are the declared definition kustomization
// directories of the tag.
//
// Under a reviewed exclusion that declares its files define nothing, a
// YAML or JSON file for which definesNothing holds is no-definition, found
// whatever it holds. Every other file there is classified as anywhere else
// and keeps its class (located "defines none: <entry>": it blocks
// attestation and never withholds a pair); one whose class would not block
// it, or that would not be found, is unread: the reviewer's claim does not
// hold for it.
func (x *Extractor) classify(r extract.PinnedReader, repo extract.RepoRef, commit string, f scanFile, info *blobInfo, inv *Inventory, dirs map[string]bool) (Finding, bool, error) {
	if !f.at.definesNone {
		return x.classifyFile(r, repo, commit, f, info, inv, dirs)
	}
	if f.kind == kindNoDef && info.noDef == "" {
		return Finding{Path: f.path, SHA256: info.sha256, Class: ClassNoDefinition, Reason: ReasonNoDefinition, Location: f.at.entry, Detail: "a YAML or JSON file that defines no CustomResourceDefinition: strictly decoded, no definition, no mapping that names the kind with a spec, no manifest in a string, not a kustomization or a chart"}, true, nil
	}
	fd, found, err := x.classifyFile(r, repo, commit, f, info, inv, dirs)
	// A copy is not a finding (the scan lists it under copies): here it
	// is a definition the reviewer said is not there.
	if err != nil || (found && fd.blocks() && fd.Class != ClassCopy) {
		return fd, found, err
	}
	why := info.noDef
	if f.kind != kindNoDef {
		why = "it is not a YAML or JSON data file the claim can be checked for (a kustomization, a chart, a template, Go source)"
	}
	return Finding{Path: f.path, SHA256: info.sha256, Class: ClassUnread, Reason: ReasonDefinesNoneRefused, Location: f.at.entry, Detail: "declared to define nothing, but " + why}, true, nil
}

// classifyFile classifies a file outside an entry that declares its files
// define nothing (see classify).
func (x *Extractor) classifyFile(r extract.PinnedReader, repo extract.RepoRef, commit string, f scanFile, info *blobInfo, inv *Inventory, dirs map[string]bool) (Finding, bool, error) {
	fd := Finding{Path: f.path, SHA256: info.sha256}
	if f.literal {
		return fd, false, nil
	}
	base := path.Base(f.path)
	isKust := isKustomizationName(base)
	isChart := base == "Chart.yaml"
	switch f.kind {
	case kindSource:
		if info.words == 0 {
			return fd, false, nil
		}
		if ok, err := readStaticHelper(r, repo, commit, f.path); err != nil {
			return fd, false, err
		} else if ok {
			fd.Class, fd.Reason, fd.Detail = ClassNoDefinition, ReasonNoDefinition, staticHelperProfile+": complete pinned chart checked; helper root and all definitions emit only whitespace or fail, without execution"
			return placed(fd, f.at), true, nil
		}
		fd.Class, fd.Reason, fd.Detail = ClassUnsupported, ReasonSourceTemplate, "a template, jsonnet or cue source that names the CustomResourceDefinition kind: it is not read"
		return placed(fd, f.at), true, nil
	case kindGo:
		switch g := info.gzip; {
		case inv != nil && inv.ConstructorProfile == kubevirtProfile && x.target.ConstructorProfile == kubevirtProfile && f.path == kvConstructors:
			fd.Class, fd.Reason, fd.Detail = ClassCopy, "constructor-same-serving", "reviewed pinned constructor source projected into the complete inventory"
		case info.goConstruct:
			fd.Class, fd.Reason, fd.Detail = ClassGoDefined, ReasonGoBuilt, "a CustomResourceDefinition built in Go code: its served versions are not read"
		case g == nil:
			return fd, false, nil
		case g.unread != "":
			fd.Class, fd.Reason, fd.Detail = ClassUnread, ReasonGzipUnread, g.unread
		case len(g.crds) > 0:
			// Definitions compressed into the source (velero install):
			// compared definition by definition like a YAML file.
			fd = compareDefinitions(fd, g.crds, inv, x.attribution(), false)
			fd = reasoned(fd, ReasonGzip, g.crds, x.attribution())
			fd.nested = g.kinds > len(g.crds)
		case g.kinds > 0:
			fd.Class, fd.Reason, fd.Detail = ClassReference, ReasonNoTopLevel, "gzip-compressed string literals hold the CustomResourceDefinition kind but define none at the top level"
		default:
			return fd, false, nil
		}
		return placed(fd, f.at), true, nil
	}
	if !info.decoded {
		return fd, false, nil
	}
	var external []string
	switch {
	case isChart:
		external = info.chartDeps
	case isKust && info.kust != nil:
		external = info.kust.remote
	}
	tpl := info.template
	viaInclude := false
	if info.unread != "" && info.include != nil {
		inc := f.inc
		if !f.incRead {
			var err error
			if inc, err = readSpecInclude(r, repo, commit, f.path, info.include); err != nil {
				return fd, false, err
			}
		}
		if inc != nil {
			tpl, viaInclude = &templateRead{crds: inc.CRDs}, true
		}
	}
	switch {
	case info.unread != "" && tpl != nil && tpl.unread == "" && len(tpl.crds) > 0:
		// A templated file whose definitions its literal lines determine:
		// read without its directives.
	case info.unread != "" && tpl != nil && tpl.unread != "" && (f.at.copies || info.kindLike || isChart || isKust || tpl.kindTemplated):
		// A declared copy that cannot be read is never accepted.
		fd.Class, fd.Reason, fd.Detail = ClassUnread, ReasonTemplateUnread, tpl.unread
		return placed(fd, f.at), true, nil
	case info.unread != "" && info.legacy != nil:
		// apiextensions.k8s.io/v1beta1 definitions, strictly read: they
		// are compared with the inventory below.
	case info.unread != "" && info.fragment != nil && info.fragment.problem == "":
		fd.Class, fd.Detail, fd.Reason = fragmentClass(f.path, info.fragment, inv, dirs, info.unread, x.otherSets)
		return placed(fd, f.at), true, nil
	case info.unread != "" && (info.kindLike || isChart || isKust):
		fd.Class, fd.Reason, fd.Detail = ClassUnread, ReasonUndecodable, info.unread
		switch {
		case info.legacyProblem != "":
			fd.Reason, fd.Detail = ReasonLegacyUnread, info.legacyProblem
		case info.fragment != nil:
			// Strictly decoded but not a patch document the scan accepts
			// (condition a): record it, and condition b too.
			fd.Reason = ReasonPatchNotStrict
			if underDefinitionDir(f.path, dirs) {
				fd.Detail += "; not a patch fragment the scan accepts: " + info.fragment.problem
			} else {
				fd.Reason += "+" + ReasonPatchNotUnderDir
			}
		}
		return placed(fd, f.at), true, nil
	case info.unread != "":
		return fd, false, nil
	case len(external) > 0:
		if isChart {
			fd.externalRefs = info.sealedChartRefs
		} else {
			fd.externalRefs = info.sealedKustRefs
		}
		if len(external) > maxExternalSources {
			external = append(external[:maxExternalSources:maxExternalSources], fmt.Sprintf("and %d more", len(external)-maxExternalSources))
		}
		what := "a Helm chart dependency"
		if !isChart {
			what = "a kustomize resource"
		}
		fd.Class, fd.Reason, fd.Detail = ClassExternal, ReasonExternalSource, fmt.Sprintf("%s from another repository, whose definitions are not read: %s", what, strings.Join(external, "; "))
		return placed(fd, f.at), true, nil
	}
	crds := info.crds
	fromTemplate := false
	switch {
	case info.legacy != nil:
		crds = info.legacy
	case info.unread != "":
		// Only a templated file read without its directives reaches here
		// undecoded.
		fromTemplate, crds = true, tpl.crds
	}
	if len(crds) > 0 {
		switch {
		case fromTemplate:
			fd.nested = info.mentions > len(crds)
		case info.legacy != nil:
			fd.nested = info.legacyNested
		default:
			fd.nested = info.embedded || info.kinds > len(crds)
		}
	}
	if isKust && info.kust != nil && info.kust.open != "" && !info.embedded && underDefinitionDir(f.path, dirs) {
		fd.Class, fd.Reason, fd.Detail = ClassReference, ReasonKustomizationOpen, info.kust.open
		return placed(fd, f.at), true, nil
	}
	if info.words == 0 {
		return fd, false, nil
	}
	if len(crds) == 0 {
		if info.kinds == 0 && !info.embedded {
			// The kind name only appears in text (a comment, a
			// description, a key).
			return fd, false, nil
		}
		if isKust && info.kust != nil && !info.embedded {
			why, err := x.checkKustomization(r, repo, commit, f.path, info, inv)
			if err != nil {
				return fd, false, err
			}
			if why == "" {
				fd.Class = ClassSchemaPatch
				return placed(fd, f.at), true, nil
			}
			fd.Class, fd.Reason, fd.Detail = ClassReference, ReasonKustomizationRefused, why
			return placed(fd, f.at), true, nil
		}
		fd.Class, fd.Reason, fd.Detail = ClassReference, ReasonNoTopLevel, "holds the CustomResourceDefinition kind but defines none at the top level"
		if info.embedded {
			fd.Reason = ReasonEmbedded
		}
		if !isKust && !info.embedded && underDefinitionDir(f.path, dirs) {
			// Every mapping of the kind in an accepted configuration is
			// one of its checked field specs: the reader refuses any other
			// key, entry or value.
			why := info.configProblem
			if why == "" {
				fd.Class, fd.Reason, fd.Detail = ClassKustomizeConfig, ReasonKustomizeConfig, "a kustomize transformer configuration whose field specs of the kind only reach conversion settings and metadata labels and annotations"
				return placed(fd, f.at), true, nil
			}
			fd.Reason = ReasonConfigRefused
			fd.Detail += "; not a transformer configuration the scan accepts: " + why
		}
		return placed(fd, f.at), true, nil
	}
	// Reserved namespaces apply only to plain v1 definitions read from a
	// decoded file under a default-excluded directory that is not void: not
	// a template, a legacy form, an include or a file that embeds a manifest.
	reservedOK := f.at.kind == locDefault && !f.at.void && !fromTemplate && !viaInclude && info.legacy == nil && !info.embedded && !f.at.copies && !info.commentRead
	fd = compareDefinitions(fd, crds, inv, x.attribution(), reservedOK)
	if fd.Class == ClassExtra && (f.at.kind == locTree || f.at.kind == locDefault) {
		// The rule for unattributed definitions is asked here, where the
		// place of the file is known and never in the cached summary of its
		// bytes (the same bytes may lie at many paths), and its outcome is
		// applied by the scan after the tree proof (attributeUnattributed).
		// A v1beta1 file is plain only when every version of it is stated:
		// one that gives spec.version alone is read with a served and a
		// storage flag the file does not have.
		plain := f.kind == kindData && !fromTemplate && !viaInclude && !isKust && !isChart && !fd.nested && !info.heldInString() && !info.commentRead
		fd.asked = true
		if info.legacy != nil && info.legacyImplied {
			fd.refusal = "its apiextensions.k8s.io/v1beta1 definition states spec.version alone, which the reader takes as served and stored; the file does not say"
		} else {
			fd.refusal = unattributedTerm(fd, inv, x.attribution(), f.at, plain)
		}
	}
	form := ReasonV1
	switch {
	case fromTemplate:
		form = ReasonTemplated
	case info.legacy != nil:
		form = ReasonLegacy
	}
	fd = reasoned(fd, form, crds, x.attribution())
	switch {
	case fromTemplate && f.at.copies:
		// A declared copy keeps its class: copy, or the conflict or extra
		// definition the reviewer's claim does not hold for.
	case fromTemplate && fd.Class == ClassCopy:
		detail := "with its template directives removed (a condition around the whole file, directives in metadata) and its expressions in metadata and spec.conversion read as placeholders, a copy of the listed paths"
		if viaInclude {
			detail = "joined with the spec file it includes, a copy of the listed paths"
		}
		fd = namedCopy(fd, ClassTemplatedCopy, crds, detail)
	case fromTemplate:
		// Nobody claims an unreviewed template is a copy: one that is not
		// is never taken for a conflict or an extra definition.
		what := "it defines a CustomResourceDefinition the listed paths do not hold"
		if fd.Class == ClassConflict {
			what = fd.Detail
		}
		fd.Class, fd.Reason, fd.Detail = ClassUnread, ReasonTemplateNotCopy, "with template directives removed, it is not a copy of the listed paths: "+what
	case info.legacy != nil && fd.Class == ClassCopy:
		// A legacy copy. A v1beta1 copy that differs from the listed v1
		// definitions of its names is not a competing definition: it is
		// carried like a copy, never a conflict, and keeps the line
		// attestation away; only its reason and detail differ from those of
		// an agreeing copy.
		fd.Class = ClassLegacyCopy
		if len(fd.superseded) > 0 {
			fd.Reason, fd.Detail = ReasonLegacySuperseded, "apiextensions.k8s.io/v1beta1 copy of listed v1 definitions, not a competing definition: "+strings.Join(fd.superseded, "; ")
		} else {
			fd.Detail = "apiextensions.k8s.io/v1beta1 definitions with the versions and served flags of the listed paths"
		}
	case info.legacy != nil && fd.Class == ClassConflict:
		fd.Detail = "apiextensions.k8s.io/v1beta1 copy: " + fd.Detail
	}
	if f.at.copies && fd.Class == ClassExtra {
		// The reviewer states these are copies: the claim is checked.
		fd.Detail = "a declared copy that defines a CustomResourceDefinition the listed paths do not hold"
	}
	return placed(fd, f.at), true, nil
}

// unattributedGroupRE is the closed text form a group must have before it is
// compared: lower case, two or more labels of [a-z0-9-], no empty label and
// no trailing dot. Any other spelling keeps the file extra.
var unattributedGroupRE = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)+$`)

// groupRelation says how two API groups are related, in any letter case: ""
// when they are not; else that they are equal, that their last two labels
// are equal, or that one is a dotted suffix of the other. There is no
// public-suffix list: an over-broad relation only keeps a file extra.
func groupRelation(group, other string) string {
	g, o := strings.ToLower(group), strings.ToLower(other)
	if g == "" || o == "" {
		return ""
	}
	if g == o {
		return "equals"
	}
	gl, ol := strings.Split(g, "."), strings.Split(o, ".")
	if len(gl) >= 2 && len(ol) >= 2 && gl[len(gl)-2] == ol[len(ol)-2] && gl[len(gl)-1] == ol[len(ol)-1] {
		return "shares its last two labels with"
	}
	if strings.HasSuffix(g, "."+o) {
		return "is a dotted suffix of"
	}
	if strings.HasSuffix(o, "."+g) {
		return "has as a dotted suffix"
	}
	return ""
}

// tableGroups are the groups the reviewed table lists under the project, for
// any kind: the group of every listing of Index.ListingsSharing (each a line
// "<group> <slug> <kinds>"), sorted and unique.
func tableGroups(ix customresources.Index, project string) []string {
	set := map[string]bool{}
	for _, line := range ix.ListingsSharing(project) {
		if g, _, _ := strings.Cut(line, " "); g != "" {
			set[g] = true
		}
	}
	return sortedPaths(set)
}

// unattributedTerm returns "" when every definition of a file of class extra
// may be recorded as unattributed, else the term that refuses the file. Any
// doubt refuses: the file stays extra and blocks. It is a function of the
// pinned tree, the target, the inventory of the release and the reviewed
// table only. The file must be plain (classifyFile; a v1beta1 definition
// with every version stated, which classifyFile judges before asking); hold
// no definition the table gives to another project and none left out as
// reserved (mixed evidence); lie in the open tree or under a
// default-excluded directory that is not void; and the inventory must be
// complete and define a group, and the table list a group for the target.
// Every definition left in it must have a group in the closed text form,
// related to none of the groups the release defines or the table lists for
// the target (any kind); a group no row lists under the target or under two
// projects; a kind no definition of the release has; and the name
// <plural>.<group> of its own spec.
func unattributedTerm(fd Finding, inv *Inventory, at attribution, p place, plain bool) string {
	switch {
	case !plain:
		return "it is not a plain decoded YAML or JSON data file (a template, a spec include, a chart or kustomization file, or a file holding a definition in a string or a nested mapping beside the ones read)"
	case len(fd.Foreign) > 0 || len(fd.Reserved) > 0:
		return "beside a definition of a group the reviewed table gives to another project or of a reserved namespace (a file of mixed evidence)"
	case p.kind == locDefault && p.void:
		return fmt.Sprintf("it lies under a reviewed exclusion that does not hold at this release (%s)", p.entry)
	case p.kind != locTree && p.kind != locDefault:
		return fmt.Sprintf("it lies under a reviewed exclusion (%s)", p.entry)
	case at.project == "":
		return "the target names no project"
	case inv == nil || !inv.Complete:
		return "the inventory of the release is not complete"
	}
	listed := targetGroups(inv)
	if len(listed) == 0 {
		return "the inventory of the release defines no group"
	}
	table := tableGroups(at.index, at.project)
	if len(table) == 0 {
		return "the reviewed table lists no group for the target"
	}
	kinds := map[string]bool{}
	for _, c := range inv.CRDs {
		kinds[c.Kind] = true
	}
	for _, ch := range inv.Channels {
		for _, c := range ch.CRDs {
			kinds[c.Kind] = true
		}
	}
	for _, c := range sortedDefinitions(fd.defined) {
		if !unattributedGroupRE.MatchString(c.Group) {
			return fmt.Sprintf("the group %q of %s is not in lower case with two or more labels", c.Group, c.Name)
		}
		for _, g := range listed {
			if rel := groupRelation(c.Group, g); rel != "" {
				return fmt.Sprintf("the group %s of %s %s the group %s the release defines", c.Group, c.Name, rel, g)
			}
		}
		for _, g := range table {
			if rel := groupRelation(c.Group, g); rel != "" {
				return fmt.Sprintf("the group %s of %s %s the group %s the reviewed table lists for the target", c.Group, c.Name, rel, g)
			}
		}
		switch owner, attr := at.index.Owner(c.Group); attr {
		case customresources.Ambiguous:
			return fmt.Sprintf("the group %s of %s is listed under two projects in the reviewed table", c.Group, c.Name)
		case customresources.Owned:
			if owner == at.project {
				return fmt.Sprintf("a row of the reviewed table lists the group %s of %s under the target", c.Group, c.Name)
			}
		}
		if kinds[c.Kind] {
			return fmt.Sprintf("the inventory holds a definition of kind %s, so %s may be a kind moved to another domain", c.Kind, c.Name)
		}
		if c.Plural == "" || c.Name != c.Plural+"."+c.Group {
			return fmt.Sprintf("%s is not named <plural>.<group> of its own spec", c.Name)
		}
	}
	return ""
}

// sortedDefinitions are the definitions of a file, by name.
func sortedDefinitions(crds []CRD) []CRD {
	out := append([]CRD{}, crds...)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// definitionList names each definition with its group, sorted by name, at
// most maxRecordedNames of them.
func definitionList(crds []CRD) string {
	parts := make([]string, 0, len(crds))
	for _, c := range sortedDefinitions(crds) {
		parts = append(parts, fmt.Sprintf("%s (group %s)", c.Name, c.Group))
	}
	if len(parts) > maxRecordedNames {
		rest := len(parts) - maxRecordedNames
		parts = append(parts[:maxRecordedNames:maxRecordedNames], fmt.Sprintf("and %d more", rest))
	}
	return strings.Join(parts, "; ")
}

// unattributedDetail is the detail of a file of class unattributed: what it
// defines, that no row of the reviewed table lists its groups, and the
// listed groups it was compared with, in a fixed order (those the release
// defines, then those the table lists for the target).
func unattributedDetail(crds []CRD, inv *Inventory, at attribution) string {
	seen := map[string]bool{}
	var compared []string
	for _, g := range append(targetGroups(inv), tableGroups(at.index, at.project)...) {
		if !seen[g] {
			seen[g] = true
			compared = append(compared, g)
		}
	}
	return fmt.Sprintf("a file outside the listed paths that defines what the inventory does not hold: %s; no row of the reviewed table lists their groups under the target or under two projects; compared with the listed groups %s: none shares its last two labels or is a dotted suffix; recorded and carried, not attributed: the record says nothing of whose definitions they are or whether they are installed", definitionList(crds), strings.Join(compared, ", "))
}

// extraDetail is the detail of an extra file the rule refused: what it
// defines and the term that refused it.
func extraDetail(crds []CRD, term string) string {
	return fmt.Sprintf("a file outside the listed paths that defines what the inventory does not hold: %s; not recorded as unattributed: %s", definitionList(crds), term)
}

// compareDefinitions classifies the definitions of one file against the
// inventory: copy, extra or conflict. A definition of a group and kind the reviewed
// table assigns to another project is not the project's: it is left out (a
// file of such definitions only is a copy), as the inventory leaves it out.
//
// A v1beta1 definition (SourceAPIVersion set) whose name the inventory
// holds as a v1 definition of the same group and kind is a superseded copy:
// it is never a conflict, and when it differs from the listed file one text
// is collected for the detail of a superseded copy (a legacy copy with the
// reason v1beta1-superseded). One whose listed definition is itself v1beta1,
// or has another group or kind, is compared as any other.
//
// With reserved set (the file lies under a default-excluded directory that is
// not void), a definition of a documentation name or Kubernetes-reserved
// namespace the target does not own is left out too (ReservedLeftOut).
func compareDefinitions(fd Finding, crds []CRD, inv *Inventory, at attribution, reserved bool) Finding {
	own := make([]CRD, 0, len(crds))
	for _, c := range crds {
		if at.foreign(c.Group, c.Kind) {
			fd.Foreign = append(fd.Foreign, c.Name)
		} else if reserved && ReservedLeftOut(at.index, at.project, inv, c.Group, c.Kind) {
			fd.Reserved = append(fd.Reserved, c.Name)
		} else {
			own = append(own, c)
		}
	}
	sort.Strings(fd.Foreign)
	sort.Strings(fd.Reserved)
	crds = own
	fd.defined = own
	byName := map[string]*CRD{}
	if inv != nil {
		for i := range inv.CRDs {
			byName[inv.CRDs[i].Name] = &inv.CRDs[i]
		}
	}
	fd.Class = ClassCopy
	fd.CRDs, fd.Served = definitionsOf(crds)
	for i := range crds {
		c := &crds[i]
		known, ok := byName[c.Name]
		switch {
		case !ok:
			if fd.Class == ClassCopy {
				fd.Class = ClassExtra
			}
		case !sameServing(known, c):
			if supersedes(known, c) {
				fd.superseded = append(fd.superseded, fmt.Sprintf("%s: versions %s here, %s in %s", c.Name, servingString(c), servingString(known), known.Path))
				continue
			}
			fd.Class = ClassConflict
			fd.Detail = fmt.Sprintf("%s: versions %s here, %s in %s", c.Name, servingString(c), servingString(known), known.Path)
		}
	}
	if fd.Class == ClassCopy {
		fd.CRDs, fd.Served = nil, nil
	}
	return fd
}

// supersedes reports whether the v1beta1 definition c is a copy of the
// listed v1 definition known: the inventory holds its name as a v1
// definition (SourceAPIVersion empty) of the same group and kind.
func supersedes(known, c *CRD) bool {
	return known != nil && known.SourceAPIVersion == "" && c.SourceAPIVersion != "" && known.Group == c.Group && known.Kind == c.Kind
}

// definitionsOf returns the names of definitions and the members they
// serve, sorted.
func definitionsOf(crds []CRD) (names, served []string) {
	for i := range crds {
		c := &crds[i]
		names = append(names, c.Name)
		for _, v := range c.Versions {
			if v.Served {
				served = append(served, member(c.Group, v.Name, c.Kind))
			}
		}
	}
	sort.Strings(names)
	sort.Strings(served)
	return names, served
}

// namedCopy records a copy read in another form than a v1 manifest: a
// finding of class that does not block, naming its definitions and the
// members they serve.
func namedCopy(fd Finding, class string, crds []CRD, detail string) Finding {
	fd.Class, fd.Detail = class, detail
	fd.CRDs, fd.Served = definitionsOf(crds)
	return fd
}

// sameServing reports equal group, kind and version list with equal served
// flags (order-insensitive).
func sameServing(a, b *CRD) bool {
	return a.Group == b.Group && a.Kind == b.Kind && servingString(a) == servingString(b)
}

func servingString(c *CRD) string {
	var parts []string
	for _, v := range c.Versions {
		s := v.Name + ":unserved"
		if v.Served {
			s = v.Name + ":served"
		}
		parts = append(parts, s)
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

// readKustomization reads a decoded mapping as a kustomization: its
// CustomResourceDefinition patch entries and its remote sources. It
// returns nil when the mapping is of another kind.
func readKustomization(obj map[string]any) *kustomization {
	if kind, _ := obj["kind"].(string); kind != "" && kind != "Kustomization" {
		return nil
	}
	k := &kustomization{}
	for _, field := range []string{"resources", "components", "bases"} {
		items, _ := obj[field].([]any)
		for _, it := range items {
			s, ok := it.(string)
			switch {
			case !ok:
			case remoteSource(s):
				k.remote = append(k.remote, s)
			case field != "components":
				k.local = append(k.local, s)
			}
		}
	}
	sort.Strings(k.remote)
	sort.Strings(k.local)
	if raw, present := obj["configurations"]; present {
		items, ok := raw.([]any)
		if !ok {
			k.configBad = "configurations is not a list"
		}
		for _, it := range items {
			if s, ok := it.(string); ok && s != "" && !remoteSource(s) {
				k.configs = append(k.configs, s)
			} else {
				k.configBad = "a configurations entry is not a local file"
			}
		}
		sort.Strings(k.configs)
	}
	for _, field := range []string{"patches", "patchesJson6902"} {
		raw, present := obj[field]
		if !present {
			continue
		}
		items, ok := raw.([]any)
		if !ok {
			k.problem = field + " is not a list"
			return k
		}
		for _, it := range items {
			entry, ok := it.(map[string]any)
			if !ok {
				k.problem = field + " entry is not a mapping"
				return k
			}
			if _, present := entry["target"]; !present {
				// A strategic merge fragment: checked through its file.
				continue
			}
			target, _ := entry["target"].(map[string]any)
			if kind, _ := target["kind"].(string); kind != crdKind {
				if !literalOtherKind(kind) && k.open == "" {
					k.open = fmt.Sprintf("a %s entry selects without naming a kind other than %s", field, crdKind)
				}
				continue
			}
			k.crdTargets++
			pp, _ := entry["path"].(string)
			_, hasPath := entry["path"]
			if raw, inline := entry["patch"]; inline {
				// An inline string is read like a patch file; one that is
				// not a JSON 6902 list (a strategic merge patch) is not
				// checked, nor is an inline mapping.
				text, ok := raw.(string)
				if !ok || hasPath {
					k.problem = "a CustomResourceDefinition patch is inline or names no file"
					return k
				}
				k.inline++
				if why := schemaOnlyPatch([]byte(text)); why != "" && k.inlineBad == "" {
					k.inlineBad = fmt.Sprintf("inline patch %d: %s", k.inline, why)
				}
				continue
			}
			if pp == "" {
				k.problem = "a CustomResourceDefinition patch is inline or names no file"
				return k
			}
			k.patchPaths = append(k.patchPaths, pp)
		}
	}
	if raw, present := obj["replacements"]; present && k.open == "" {
		items, ok := raw.([]any)
		if !ok {
			k.open = "replacements is not a list"
		}
		for _, it := range items {
			if why := replacementOpen(it); why != "" {
				k.open = why
				break
			}
		}
	}
	if _, smp := obj["patchesStrategicMerge"]; smp {
		k.problem = "strategic merge patches are not checked"
	}
	if len(k.patchPaths)+k.inline > maxKustomizePatches {
		k.problem = "too many patch files"
	}
	return k
}

// literalOtherKind reports a selector kind that, as an anchored regular
// expression, matches only one kind and not the definition kind.
func literalOtherKind(kind string) bool {
	return kind != "" && kind != crdKind && regexp.QuoteMeta(kind) == kind
}

// replacementOpen returns why a replacements entry (inline, or a file
// that is not read) could change a definition ("" when every target
// selects a literal kind other than the definition kind).
func replacementOpen(v any) string {
	e, ok := v.(map[string]any)
	if !ok {
		return "a replacements entry is not a mapping"
	}
	targets, ok := e["targets"].([]any)
	if !ok || len(targets) == 0 {
		return "a replacements entry without inline targets is not checked"
	}
	for _, t := range targets {
		tm, _ := t.(map[string]any)
		sel, _ := tm["select"].(map[string]any)
		if kind, _ := sel["kind"].(string); !literalOtherKind(kind) {
			return "a replacements target selects without naming a kind other than " + crdKind
		}
	}
	return ""
}

// checkKustomization returns "" when every CustomResourceDefinition
// reference of the file is a checked patch target and every patch only
// changes version schemas, conversion settings or metadata labels and
// annotations: a JSON 6902 list (in a file, or inline as a string), or a
// strategic merge patch fragment file of definitions the inventory holds.
func (x *Extractor) checkKustomization(r extract.PinnedReader, repo extract.RepoRef, commit, p string, info *blobInfo, inv *Inventory) (string, error) {
	k := info.kust
	switch {
	case k.open != "":
		return k.open, nil
	case k.problem != "":
		return k.problem, nil
	case k.crdTargets == 0 || k.crdTargets != info.kinds:
		return "names the CustomResourceDefinition kind outside patch targets", nil
	case k.inlineBad != "":
		return k.inlineBad, nil
	}
	dir := path.Dir(p)
	for _, rel := range k.patchPaths {
		full := path.Join(dir, rel)
		if !cleanRepoPath(full) || strings.HasPrefix(rel, "/") {
			return fmt.Sprintf("patch %s is outside the repository", rel), nil
		}
		data, err := r.Read(repo, commit, full)
		if err != nil {
			if isNotFound(err) {
				return fmt.Sprintf("patch %s does not exist", full), nil
			}
			return "", err
		}
		if why := schemaOnlyPatch(data); why != "" {
			if fragmentPatch(data, inv) {
				continue
			}
			return fmt.Sprintf("patch %s: %s", full, why), nil
		}
	}
	return "", nil
}

// fragmentPatch reports a strategic merge patch fragment (no template
// syntax, strictly decoded) of definitions the inventory holds.
func fragmentPatch(data []byte, inv *Inventory) bool {
	if len(data) > MaxFileBytes || strings.Contains(string(data), templateMarker) {
		return false
	}
	_, values, err := decodeStrict(data)
	if err != nil {
		return false
	}
	fr := readFragments(values)
	return fr.problem == "" && knownNames(fr.names, inv) == ""
}

// schemaOnlyPatch accepts a JSON 6902 patch whose every operation path
// (and from) lies under a version's schema, the conversion settings
// (spec/conversion, spec/preserveUnknownFields) or metadata
// labels/annotations.
func schemaOnlyPatch(data []byte) string {
	ops, why := patchOps(data)
	if why != "" {
		return why
	}
	for i, o := range ops {
		if why := schemaOnlyOp(i, o); why != "" {
			return why
		}
	}
	return ""
}

// patchOps decodes a JSON 6902 patch: a single strictly decodable document
// that is a list of operations, without template syntax.
func patchOps(data []byte) ([]any, string) {
	if strings.Contains(string(data), templateMarker) {
		return nil, "templated"
	}
	_, values, err := decodeStrict(data)
	if err != nil || len(values) != 1 {
		return nil, "not a single strictly decodable document"
	}
	ops, ok := values[0].([]any)
	if !ok || len(ops) == 0 {
		return nil, "not a JSON 6902 operation list"
	}
	return ops, ""
}

// schemaOnlyOp checks operation i of a JSON 6902 patch: a known op whose
// path (and from) lies under a version's schema, the conversion settings or
// metadata labels and annotations.
func schemaOnlyOp(i int, o any) string {
	op, ok := o.(map[string]any)
	if !ok {
		return fmt.Sprintf("operation %d is not a mapping", i)
	}
	name, _ := op["op"].(string)
	switch name {
	case "add", "remove", "replace", "test", "copy", "move":
	default:
		return fmt.Sprintf("operation %d has op %q", i, name)
	}
	for _, key := range sortedKeys(op) {
		switch key {
		case "op", "path", "value", "from":
		default:
			return fmt.Sprintf("operation %d has key %q", i, key)
		}
	}
	for _, key := range []string{"path", "from"} {
		v, present := op[key]
		if !present {
			if key == "path" {
				return fmt.Sprintf("operation %d has no path", i)
			}
			continue
		}
		s, _ := v.(string)
		if !patchPathRE.MatchString(s) {
			return fmt.Sprintf("operation %d %s %q is outside version schemas, conversion settings and metadata labels and annotations", i, key, s)
		}
	}
	return ""
}

// parallel runs fn(0..n-1) on at most x.concurrency goroutines.
func (x *Extractor) parallel(n int, fn func(int)) {
	workers := max(x.concurrency, 1)
	if workers == 1 || n < 2 {
		for i := 0; i < n; i++ {
			fn(i)
		}
		return
	}
	var wg sync.WaitGroup
	next := make(chan int)
	for w := 0; w < min(workers, n); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				fn(i)
			}
		}()
	}
	for i := 0; i < n; i++ {
		next <- i
	}
	close(next)
	wg.Wait()
}
