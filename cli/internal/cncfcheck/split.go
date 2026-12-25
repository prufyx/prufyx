// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/buildidentity"
)

// Per-project layout. The CNCF knowledge database is published as one TUF
// target per project plus one small index target. Every project target is a
// complete operator-cncf-knowledge envelope holding only that project's
// entries, so the 1 MiB external bundle cap applies to each target separately.
const (
	ExternalIndexSchema = "prufyx.io/cncf-knowledge-index/v1"
	// ExternalIndexSchemaRecords is the index of a layout in which at least
	// one project target is a records envelope. Its entries say which
	// (records: true). A binary that predates it refuses the index, and
	// with it the whole package.
	ExternalIndexSchemaRecords = "prufyx.io/cncf-knowledge-index/v2"
	// ExternalIndexSchemaCommunity is the index of a layout in which at
	// least one project target belongs to a community project (its entry
	// says catalog: "community"). A binary that predates it refuses the
	// index, and with it the whole package. A v1 or v2 index lists no
	// community project, so a store without community data is unchanged.
	ExternalIndexSchemaCommunity = "prufyx.io/cncf-knowledge-index/v3"
	ExternalIndexTargetPath      = "knowledge/cncf/index.v1.json"
	ExternalProjectTargetPrefix  = "knowledge/cncf/projects/"
	ExternalProjectTargetSuffix  = ".v1.json"
	// MaxExternalTargetBytes is the per-target cap for the index and for
	// every project target. It equals the single-envelope parser cap.
	MaxExternalTargetBytes = maxExternalBundleBytes
	// MaxExternalIndexProjects bounds the project targets one index may list: one per supported project, with headroom (the byte bounds of the
	// package, not this count, limit its size).
	MaxExternalIndexProjects = 1024
	// TargetSizeAlarmPercent is the share of MaxExternalTargetBytes at which
	// the maintainer size check fails.
	TargetSizeAlarmPercent = 80
)

var (
	externalProjectTargetRE   = regexp.MustCompile(`^knowledge/cncf/projects/([a-z0-9]+(?:-[a-z0-9]+)*)\.v1\.json$`)
	externalCommunityTargetRE = regexp.MustCompile(`^knowledge/community/projects/([a-z0-9]+(?:-[a-z0-9]+)*)\.v1\.json$`)
)

// ExternalIndexEntry binds one project target. Length and Digest must equal
// the TUF target identity; the remaining fields must equal the semantic
// admission of the project envelope.
type ExternalIndexEntry struct {
	Project           string `json:"project"`
	TargetPath        string `json:"targetPath"`
	Revision          string `json:"revision"`
	Length            int64  `json:"length"`
	Digest            string `json:"digest"`
	RuleDigest        string `json:"ruleDigest"`
	EvidenceExpiresAt string `json:"evidenceExpiresAt"`
	// Records is true when the project target is a records envelope. It is
	// absent from every entry of a v1 index.
	Records bool `json:"records,omitempty"`
	// NotesOnly is true when the target holds release notes records and
	// nothing else; its end date is then left out of the index's earliest
	// evidence expiry. It appears only in an index that names the release
	// notes client floor.
	NotesOnly bool `json:"notesOnly,omitempty"`
	// Catalog is "community" for the target of a community project and
	// absent for a project of the CNCF landscape.
	Catalog string `json:"catalog,omitempty"`
}

type externalIndexDocument struct {
	Schema                 string               `json:"schema"`
	Revision               string               `json:"revision"`
	Purpose                string               `json:"purpose"`
	EngineCapabilityDigest string               `json:"engineCapabilityDigest"`
	BaseCapabilityDigest   string               `json:"baseCapabilityDigest,omitempty"`
	Projects               []ExternalIndexEntry `json:"projects"`
	// MinClientVersion is the oldest prufyx that may read this package, as
	// vMAJOR.MINOR.PATCH[-pre.N]. Absent means every client that reads the
	// schema.
	MinClientVersion string `json:"minClientVersion,omitempty"`
}

// ExternalIndexMinClient reads only the minimum client version of an index
// target. It is deliberately lenient: it ignores every other field, so it
// works on an index of a schema this build cannot parse. The bool is false
// when the field is absent or the input is not a JSON object with a string
// value there. Callers must hash-verify raw first.
func ExternalIndexMinClient(raw []byte) (string, bool) {
	var probe struct {
		MinClientVersion string `json:"minClientVersion"`
	}
	if json.Unmarshal(raw, &probe) != nil || probe.MinClientVersion == "" {
		return "", false
	}
	return probe.MinClientVersion, true
}

// ExternalIndex is a parser-issued, sealed view of an index target.
type ExternalIndex struct {
	profile   *externalProfileDescriptor
	raw       []byte
	document  externalIndexDocument
	admission ExternalAdmission
	base      *bundle
	seal      *externalBundleSeal
	compat    bool
}

// ExternalTarget is one built target: its TUF path and exact bytes.
type ExternalTarget struct {
	Path  string
	Bytes []byte
}

// ProjectTargetPath returns the TUF target path of one project target: under
// ExternalCommunityTargetPrefix for a community project, under
// ExternalProjectTargetPrefix for any other slug.
func ProjectTargetPath(project string) string {
	if isCommunitySlug(project) {
		return ExternalCommunityTargetPrefix + project + ExternalProjectTargetSuffix
	}
	return ExternalProjectTargetPrefix + project + ExternalProjectTargetSuffix
}

// ValidExternalIndexProjectCount reports whether an index may list n project targets: at least one, at most MaxExternalIndexProjects.
func ValidExternalIndexProjectCount(n int) bool { return n >= 1 && n <= MaxExternalIndexProjects }

// ProjectFromTargetPath returns the project slug of a project target path.
// A path under the community prefix names a community project only, and a
// path under the CNCF prefix never names one.
func ProjectFromTargetPath(targetPath string) (string, bool) {
	if match := externalCommunityTargetRE.FindStringSubmatch(targetPath); match != nil {
		if len(match[1]) > 64 || !isCommunitySlug(match[1]) {
			return "", false
		}
		return match[1], true
	}
	match := externalProjectTargetRE.FindStringSubmatch(targetPath)
	if match == nil || len(match[1]) > 64 || isCommunitySlug(match[1]) {
		return "", false
	}
	return match[1], true
}

// ParseExternalIndex strictly admits an index target: canonical compact JSON,
// the compiled engine capability, sorted unique known projects, and bounded
// per-project identities. It performs no TUF or network operation.
func ParseExternalIndex(raw []byte) (ExternalIndex, error) {
	return parseExternalIndex(raw, nil)
}

func parseExternalIndex(raw []byte, base *bundle) (ExternalIndex, error) {
	if len(raw) == 0 || len(raw) > MaxExternalTargetBytes || scanExternalJSON(raw) != nil {
		return ExternalIndex{}, ErrInvalid
	}
	var document externalIndexDocument
	if strictJSON(raw, &document) != nil {
		return ExternalIndex{}, ErrInvalid
	}
	canonical, err := json.Marshal(document)
	if err != nil || !bytes.Equal(canonical, raw) {
		return ExternalIndex{}, ErrInvalid
	}
	if document.MinClientVersion != "" && !buildidentity.ValidVersion(document.MinClientVersion) {
		return ExternalIndex{}, ErrInvalid
	}
	if (document.Schema != ExternalIndexSchema && document.Schema != ExternalIndexSchemaRecords && document.Schema != ExternalIndexSchemaCommunity) || !validExternalRevision(document.Revision) || (document.Purpose != "operator_provided" && document.Purpose != "synthetic_test_only") || !ValidExternalIndexProjectCount(len(document.Projects)) {
		return ExternalIndex{}, ErrInvalid
	}
	if base == nil {
		loaded, err := load()
		if err != nil {
			return ExternalIndex{}, err
		}
		base = &loaded
	}
	profile, err := selectExternalProfile(*base, document.EngineCapabilityDigest)
	if err != nil {
		legacy, legacyErr := externalProfile(*base, false)
		if legacyErr != nil {
			return ExternalIndex{}, legacyErr
		}
		compat, admissionErr := admitIndexCapability(*base, document.EngineCapabilityDigest, document.BaseCapabilityDigest, legacy.capability)
		if admissionErr != nil || !compat {
			return ExternalIndex{}, err
		}
		profile = legacy
		profile.compat = true
		profile.remoteCapability = document.EngineCapabilityDigest
	} else if profile.canaryEntry != "" {
		if document.BaseCapabilityDigest != "" {
			return ExternalIndex{}, ErrIntegrity
		}
	} else if _, err := admitIndexCapability(*base, document.EngineCapabilityDigest, document.BaseCapabilityDigest, profile.capability); err != nil {
		return ExternalIndex{}, err
	}
	var earliest, earliestNotes time.Time
	withRecords, withCommunity := 0, 0
	for i, entry := range document.Projects {
		if entry.Records {
			withRecords++
		}
		if entry.Catalog != "" {
			withCommunity++
		}
		if i > 0 && document.Projects[i-1].Project >= entry.Project {
			return ExternalIndex{}, ErrInvalid
		}
		if !validExternalRevision(entry.Revision) || entry.Length < 1 || entry.Length > MaxExternalTargetBytes || !digestPattern.MatchString(entry.Digest) || !digestPattern.MatchString(entry.RuleDigest) {
			return ExternalIndex{}, ErrInvalid
		}
		if base.hasKnowledgeProject(entry.Project) {
			if entry.Catalog != base.catalogOf(entry.Project) || entry.TargetPath != ProjectTargetPath(entry.Project) {
				return ExternalIndex{}, ErrIntegrity
			}
			if _, ok := ProjectFromTargetPath(entry.TargetPath); !ok {
				return ExternalIndex{}, ErrInvalid
			}
		} else if !futureCommunityEntry(*base, entry) && (!profile.compat || !futureProjectEntryShape(entry)) {
			// A project this build does not know is listed only by the shape
			// of its entry: a community project in any capability mode
			// (communityfuture.go), a CNCF-prefix project in compat mode only.
			return ExternalIndex{}, ErrInvalid
		}
		expires, err := time.Parse(time.RFC3339, entry.EvidenceExpiresAt)
		if err != nil || expires.Location() != time.UTC || expires.Format(time.RFC3339) != entry.EvidenceExpiresAt {
			return ExternalIndex{}, ErrInvalid
		}
		if entry.NotesOnly {
			// An address-only target needs the Records level and a date, and
			// its end never lowers the end of the other targets.
			if !entry.Records {
				return ExternalIndex{}, ErrInvalid
			}
			// The mark is trusted only for a project this build knows, where
			// the target check compares it with the bytes. A project it does
			// not know is never read, so its mark proves nothing: its end
			// counts like that of any other target.
			if base.hasKnowledgeProject(entry.Project) {
				if earliestNotes.IsZero() || expires.Before(earliestNotes) {
					earliestNotes = expires
				}
				continue
			}
		}
		if earliest.IsZero() || expires.Before(earliest) {
			earliest = expires
		}
	}
	if earliest.IsZero() {
		// Only address-only targets: their own end stands.
		earliest = earliestNotes
	}
	// The schema is exactly the level the entries need: a v1 index lists
	// no records target and no community project, a v2 index at least one
	// records target, a v3 index at least one community project.
	wantSchema := ExternalIndexSchema
	if withRecords > 0 {
		wantSchema = ExternalIndexSchemaRecords
	}
	if withCommunity > 0 {
		wantSchema = ExternalIndexSchemaCommunity
	}
	if document.Schema != wantSchema {
		return ExternalIndex{}, ErrInvalid
	}
	type ruleBinding struct {
		Project    string `json:"project"`
		Revision   string `json:"revision"`
		RuleDigest string `json:"ruleDigest"`
		Records    bool   `json:"records,omitempty"`
		NotesOnly  bool   `json:"notesOnly,omitempty"`
		Catalog    string `json:"catalog,omitempty"`
	}
	bindings := make([]ruleBinding, 0, len(document.Projects))
	for _, entry := range document.Projects {
		bindings = append(bindings, ruleBinding{Project: entry.Project, Revision: entry.Revision, RuleDigest: entry.RuleDigest, Records: entry.Records, NotesOnly: entry.NotesOnly, Catalog: entry.Catalog})
	}
	admission := ExternalAdmission{Revision: document.Revision, Purpose: document.Purpose, EngineCapabilityDigest: document.EngineCapabilityDigest, HasRule: true, RuleDigest: externalDigestJSON(bindings), EvidenceExpiresAt: earliest.Format(time.RFC3339)}
	return ExternalIndex{profile: profile, raw: append([]byte(nil), raw...), document: document, admission: admission, base: base, seal: &externalBundleSeal{}, compat: profile.compat}, nil
}

// Admission returns the aggregate semantic identity of the index. RuleDigest
// binds every project's revision and rule digest; EvidenceExpiresAt is the
// earliest expiry over all project targets.
func (x ExternalIndex) Admission() (ExternalAdmission, error) {
	if x.seal == nil {
		return ExternalAdmission{}, ErrIntegrity
	}
	return x.admission, nil
}

// Entries returns a copy of the index entries in project order.
func (x ExternalIndex) Entries() []ExternalIndexEntry {
	if x.seal == nil {
		return nil
	}
	return append([]ExternalIndexEntry(nil), x.document.Projects...)
}

// Entry returns the entry for one project.
func (x ExternalIndex) Entry(project string) (ExternalIndexEntry, bool) {
	if x.seal == nil {
		return ExternalIndexEntry{}, false
	}
	for _, entry := range x.document.Projects {
		if entry.Project == project {
			return entry, true
		}
	}
	return ExternalIndexEntry{}, false
}

// ErrUnreadableTarget reports a length- and digest-matching project target
// whose envelope this build cannot parse. It is not an ErrIntegrity.
var ErrUnreadableTarget = errors.New("CNCF check project target not readable by this build")

// AdmitExternalProjectTarget admits one project target against its index
// entry: exact length and digest, envelope revision and purpose, every rule
// entry and every record owned by the project, whether the target is a
// records envelope, and the semantic content digest and expiry. Any mismatch
// is an integrity failure.
func AdmitExternalProjectTarget(index ExternalIndex, project string, raw []byte) (ExternalBundle, error) {
	entry, ok := index.Entry(project)
	if !ok || int64(len(raw)) != entry.Length || digest(raw) != entry.Digest {
		return ExternalBundle{}, ErrIntegrity
	}
	if index.seal == nil || index.profile == nil || index.base == nil || scanExternalTargetJSON(raw, !index.Compat()) != nil {
		return ExternalBundle{}, ErrIntegrity
	}
	var header externalBundleDocument
	if json.Unmarshal(raw, &header) != nil || header.EngineCapabilityDigest != index.document.EngineCapabilityDigest || header.Revision != entry.Revision || header.Purpose != index.document.Purpose {
		return ExternalBundle{}, ErrIntegrity
	}
	if header.Schema == "" {
		return ExternalBundle{}, ErrIntegrity
	}
	// A community project this build does not know: the signed length, hash,
	// bounded JSON and the envelope's own identity were checked above; its
	// data is never parsed or evaluated.
	if entry.Catalog == CatalogCommunity && futureCommunityEntry(*index.base, entry) {
		return ExternalBundle{}, ErrUnreadableTarget
	}
	if header.Schema != externalBundleSchema && header.Schema != externalBundleSchemaRecords {
		return ExternalBundle{}, ErrUnreadableTarget
	}
	validationRaw, extended, err := knownExternalEnvelope(raw, index.Compat())
	if err != nil {
		return ExternalBundle{}, ErrIntegrity
	}
	bundle, err := admitExternalKnownProjectContent(index, project, entry, header, validationRaw)
	if err != nil {
		return ExternalBundle{}, err
	}
	if extended {
		return ExternalBundle{}, ErrUnreadableTarget
	}
	return bundle, nil
}

func knownExternalOuterMember(name string) bool {
	switch name {
	case "schema", "revision", "purpose", "engineCapabilityDigest", "pack":
		return true
	}
	return false
}

// knownExternalEnvelope projects only exact known outer members for validation.
// Extended exact-profile envelopes never yield an admitted bundle.
func knownExternalEnvelope(raw []byte, compat bool) ([]byte, bool, error) {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil {
		return nil, false, ErrIntegrity
	}
	names := []string{"schema", "revision", "purpose", "engineCapabilityDigest", "pack"}
	known := make(map[string]json.RawMessage, len(names))
	extended := false
	for key, value := range object {
		matched := false
		for _, name := range names {
			if key == name {
				known[name] = value
				matched = true
				break
			}
			if strings.EqualFold(key, name) {
				return nil, false, ErrIntegrity
			}
		}
		if !matched {
			extended = true
		}
	}
	if len(known) != len(names) || (extended && compat) {
		return nil, false, ErrIntegrity
	}
	if !extended {
		return raw, false, nil
	}
	projected, err := json.Marshal(known)
	return projected, true, err
}

func admitExternalKnownProjectContent(index ExternalIndex, project string, entry ExternalIndexEntry, header externalBundleDocument, raw []byte) (ExternalBundle, error) {
	if validateExternalEnvelopeShape(raw) != nil {
		return ExternalBundle{}, ErrIntegrity
	}
	var pack rulePack
	if json.Unmarshal(header.Pack, &pack) != nil || validateReservedExternalEntries(index.profile, pack) != nil {
		return ExternalBundle{}, ErrIntegrity
	}
	if !index.Readable(project) {
		if !validPackSchema(pack) || pack.Revision != header.Revision || pack.PolicyID != index.base.pack.PolicyID || pack.PolicyDigest != index.base.pack.PolicyDigest {
			return ExternalBundle{}, ErrIntegrity
		}
		registry, err := structuralExternalRegistry(index.profile.registry, pack)
		if err != nil {
			return ExternalBundle{}, ErrIntegrity
		}
		structural := *index.base
		structural.registry = registry
		structural.pack = pack
		rules := make([]json.RawMessage, 0, len(pack.Entries))
		for _, e := range pack.Entries {
			rules = append(rules, e.Rule)
		}
		if _, err := structural.parseRulesCorpus(rules, nil); err != nil {
			return ExternalBundle{}, ErrIntegrity
		}
		return ExternalBundle{}, ErrUnreadableTarget
	}
	bundle, err := parseExternalBundleWithProfile(raw, index.base, index.profile)
	if err != nil {
		return ExternalBundle{}, ErrIntegrity
	}
	admission, err := bundle.Admission()
	if err != nil || admission.Revision != entry.Revision || admission.Purpose != index.document.Purpose || admission.EngineCapabilityDigest != index.document.EngineCapabilityDigest || !(admission.HasRule || admission.HasRecords) || admission.HasRecords != entry.Records || admission.NotesOnly != entry.NotesOnly || admission.RuleDigest != entry.RuleDigest || admission.EvidenceExpiresAt != entry.EvidenceExpiresAt {
		return ExternalBundle{}, ErrIntegrity
	}
	for _, item := range bundle.pack.Entries {
		if item.Project != project {
			return ExternalBundle{}, ErrIntegrity
		}
	}
	// A record of another project's scope never rides in this target: the
	// scan would read it as this project's knowledge.
	if !recordsOwnedBy(bundle.pack, project, index.base.knowledgeProjects()) {
		return ExternalBundle{}, ErrIntegrity
	}
	return bundle, nil
}

// EmptyExternalBundle returns a parsed envelope without rules. It represents
// a project that has no target in the selected index, so evaluation reports
// UNKNOWN. It is never published and grants no authority.
func EmptyExternalBundle(revision, purpose string) (ExternalBundle, error) {
	if !validExternalRevision(revision) || (purpose != "operator_provided" && purpose != "synthetic_test_only") {
		return ExternalBundle{}, ErrInvalid
	}
	base, err := load()
	if err != nil {
		return ExternalBundle{}, err
	}
	raw, err := encodeExternalEnvelope(base, revision, purpose, nil)
	if err != nil {
		return ExternalBundle{}, err
	}
	return ParseExternalBundle(raw)
}

// EmptyExternalBundle binds absent coverage to this sealed index's profile.
// It grants no rule and cannot substitute an embedded claim.
func (x ExternalIndex) EmptyExternalBundle() (ExternalBundle, error) {
	if x.seal == nil || x.profile == nil || x.base == nil || x.profile.remoteCapability != x.document.EngineCapabilityDigest {
		return ExternalBundle{}, ErrIntegrity
	}
	base := *x.base
	pack := rulePack{Schema: packSchema, Revision: x.document.Revision, PolicyID: base.pack.PolicyID, PolicyDigest: base.pack.PolicyDigest, LandscapeFileDigest: base.pack.LandscapeFileDigest, RegistryDigest: x.profile.registry.Digest(), Entries: []Entry{}}
	packRaw, err := json.Marshal(pack)
	if err != nil {
		return ExternalBundle{}, err
	}
	raw, err := json.Marshal(externalBundleDocument{Schema: externalBundleSchema, Revision: x.document.Revision, Purpose: x.document.Purpose, EngineCapabilityDigest: x.profile.remoteCapability, Pack: packRaw})
	if err != nil {
		return ExternalBundle{}, ErrIntegrity
	}
	return parseExternalBundleWithProfile(raw, x.base, x.profile)
}

// UnreadableExternalBundle retains exact signed raw identity and the selected
// local profile, but grants no rule or semantic identity to opaque content.
// Independently admitted embedded removal-crossing rules remain available.
func (x ExternalIndex) UnreadableExternalBundle(project string, raw []byte) (ExternalBundle, error) {
	if _, err := AdmitExternalProjectTarget(x, project, raw); !errors.Is(err, ErrUnreadableTarget) {
		return ExternalBundle{}, ErrIntegrity
	}
	b, err := x.EmptyExternalBundle()
	if err != nil {
		return ExternalBundle{}, err
	}
	var header externalBundleDocument
	if json.Unmarshal(raw, &header) != nil {
		return ExternalBundle{}, ErrIntegrity
	}
	b.unreadableProject = project
	b.raw = append([]byte(nil), raw...)
	b.bundleDigest = digest(raw)
	b.document = header
	b.documentDigest = externalDigestJSON(header)
	b.pack.Revision = header.Revision
	b.packDigest = externalDigestJSON(b.pack)
	b.admission.Revision = header.Revision
	b.admissionDigest = externalDigestJSON(b.admission)
	return b, nil
}

// BuildEmbeddedExternalTargets splits the embedded CNCF pack into one target
// per project plus the index, deterministically. Every project target gets
// revision unless projectRevisions names another revision for it.
func BuildEmbeddedExternalTargets(revision string, projectRevisions map[string]string) (ExternalTarget, []ExternalTarget, error) {
	return buildEmbeddedExternalTargets(revision, "operator_provided", func(project string, _ func(string) ([]byte, error)) (string, error) {
		if value, ok := projectRevisions[project]; ok {
			return value, nil
		}
		return revision, nil
	})
}

// BuildEmbeddedCompatibleExternalTargets explicitly selects the new legacy
// forward contract. The existing publisher/export functions remain byte-stable.
func BuildEmbeddedCompatibleExternalTargets(revision string, projectRevisions map[string]string) (ExternalTarget, []ExternalTarget, error) {
	index, targets, err := BuildEmbeddedExternalTargets(revision, projectRevisions)
	if err != nil {
		return index, targets, err
	}
	base, err := load()
	if err != nil {
		return ExternalTarget{}, nil, err
	}
	var document externalIndexDocument
	if json.Unmarshal(index.Bytes, &document) != nil {
		return ExternalTarget{}, nil, ErrIntegrity
	}
	if err := markBaseCapability(&document, base, baseCapabilityDigest); err != nil {
		return ExternalTarget{}, nil, err
	}
	index.Bytes, err = json.Marshal(document)
	if err != nil {
		return ExternalTarget{}, nil, ErrIntegrity
	}
	return index, targets, nil
}

// BuildEmbeddedExternalTargetsFrom builds the per-project layout at revision
// while keeping the previous revision of every project whose target bytes
// would be unchanged. The previous index must be admitted by this binary.
func BuildEmbeddedExternalTargetsFrom(revision string, previousIndex []byte) (ExternalTarget, []ExternalTarget, error) {
	previous, err := ParseExternalIndex(previousIndex)
	if err != nil {
		return ExternalTarget{}, nil, err
	}
	prior, err := strconvRevision(previous.document.Revision)
	if err != nil {
		return ExternalTarget{}, nil, err
	}
	next, err := strconvRevision(revision)
	if err != nil || next <= prior {
		return ExternalTarget{}, nil, ErrInvalid
	}
	return buildEmbeddedExternalTargets(revision, previous.document.Purpose, func(project string, encode func(string) ([]byte, error)) (string, error) {
		entry, ok := previous.Entry(project)
		if !ok {
			return revision, nil
		}
		raw, err := encode(entry.Revision)
		if err != nil {
			return "", err
		}
		if digest(raw) == entry.Digest {
			return entry.Revision, nil
		}
		return revision, nil
	})
}

func buildEmbeddedExternalTargets(revision, purpose string, revisionFor func(string, func(string) ([]byte, error)) (string, error)) (ExternalTarget, []ExternalTarget, error) {
	index, targets, _, err := buildEmbeddedPinned(revision, purpose, revisionFor, nil)
	return index, targets, err
}

func buildEmbeddedPinned(revision, purpose string, revisionFor func(string, func(string) ([]byte, error)) (string, error), listed *listedPolicy) (ExternalTarget, []ExternalTarget, int, error) {
	if !validExternalRevision(revision) {
		return ExternalTarget{}, nil, 0, ErrInvalid
	}
	base, err := load()
	if err != nil {
		return ExternalTarget{}, nil, 0, err
	}
	return buildExternalTargetsPinned(base, revision, purpose, revisionFor, listed)
}

// BuildEmbeddedExternalTargetsPinned is BuildEmbeddedExternalTargets and
// BuildEmbeddedExternalTargetsFrom (previousIndex nil starts a fresh layout)
// for a publication to clients no older than oldestClient: listed-family
// attestations are removed (ExcludeListedAttestations) before any target is
// encoded, and the count is returned. oldestClient empty means unknown and
// excludes; a value that is not a version is refused. A package that still
// carries the family names ListedFamilyFloor as its minClientVersion.
func BuildEmbeddedExternalTargetsPinned(revision string, previousIndex []byte, oldestClient string) (ExternalTarget, []ExternalTarget, int, error) {
	if !validExternalRevision(revision) {
		return ExternalTarget{}, nil, 0, ErrInvalid
	}
	base, err := load()
	if err != nil {
		return ExternalTarget{}, nil, 0, err
	}
	return buildPinnedFrom(base, revision, previousIndex, oldestClient)
}

func buildPinnedFrom(base bundle, revision string, previousIndex []byte, oldestClient string) (ExternalTarget, []ExternalTarget, int, error) {
	return buildPolicyFrom(base, revision, previousIndex, &listedPolicy{oldestClient: oldestClient})
}

// BuildEmbeddedExternalTargetsForClient is BuildEmbeddedExternalTargetsPinned
// for a publication, which also leaves out the target and the index entry of
// every community project that the oldest supported client does not know (a
// client below CommunityTargetFloor refuses the whole package that holds one).
// The exclusions name both families. When the embedded knowledge holds a
// community project, an oldestClient that is not a version, or that is below
// CommunityTargetFloor without a reviewed list, is refused
// (ErrCommunityClientUnknown). Without a community project the bytes are those
// of BuildEmbeddedExternalTargetsPinned.
func BuildEmbeddedExternalTargetsForClient(revision string, previousIndex []byte, oldestClient string) (ExternalTarget, []ExternalTarget, PublishExclusions, error) {
	if !validExternalRevision(revision) {
		return ExternalTarget{}, nil, PublishExclusions{}, ErrInvalid
	}
	base, err := load()
	if err != nil {
		return ExternalTarget{}, nil, PublishExclusions{}, err
	}
	return buildForClient(base, revision, previousIndex, &listedPolicy{oldestClient: oldestClient, forClient: true, minClient: PublicationMinClientVersion, minClientReason: PublicationMinClientReason})
}

func buildForClient(base bundle, revision string, previousIndex []byte, policy *listedPolicy) (ExternalTarget, []ExternalTarget, PublishExclusions, error) {
	index, targets, listed, err := buildPolicyFrom(base, revision, previousIndex, policy)
	if err != nil {
		return ExternalTarget{}, nil, PublishExclusions{}, err
	}
	return index, targets, PublishExclusions{ListedAttestations: listed, CommunityProjects: policy.communityLeftOut, ReleaseNotes: policy.notesLeftOut}, nil
}

func buildPolicyFrom(base bundle, revision string, previousIndex []byte, policy *listedPolicy) (ExternalTarget, []ExternalTarget, int, error) {
	if previousIndex == nil {
		return buildExternalTargetsPinned(base, revision, "operator_provided", func(string, func(string) ([]byte, error)) (string, error) { return revision, nil }, policy)
	}
	previous, err := parseExternalIndex(previousIndex, &base)
	if err != nil {
		return ExternalTarget{}, nil, 0, err
	}
	prior, err := strconvRevision(previous.document.Revision)
	if err != nil {
		return ExternalTarget{}, nil, 0, err
	}
	next, err := strconvRevision(revision)
	if err != nil || next <= prior {
		return ExternalTarget{}, nil, 0, ErrInvalid
	}
	return buildExternalTargetsPinned(base, revision, previous.document.Purpose, func(project string, encode func(string) ([]byte, error)) (string, error) {
		entry, ok := previous.Entry(project)
		if !ok {
			return revision, nil
		}
		raw, err := encode(entry.Revision)
		if err != nil {
			return "", err
		}
		if digest(raw) == entry.Digest {
			return entry.Revision, nil
		}
		return revision, nil
	}, policy)
}

// markBaseCapability sets the base capability digest of a publication's index.
// digestOf is baseCapabilityDigest; it is a parameter so a test can hand an
// empty digest, which refuses the build.
func markBaseCapability(index *externalIndexDocument, base bundle, digestOf func(bundle) string) error {
	mark := digestOf(base)
	if mark == "" {
		return ErrIntegrity
	}
	index.BaseCapabilityDigest = mark
	return nil
}

func floorOf(p *listedPolicy) string {
	if p == nil {
		return ListedFamilyFloor
	}
	return p.floorValue()
}

// listedPolicy carries the oldest supported client into the target builders.
// nil means no policy: nothing is excluded (the builders that predate it).
type listedPolicy struct {
	oldestClient string
	floor        string // empty means ListedFamilyFloor; tests set another

	notesFloor string // empty means ReleaseNotesFloor; tests set another

	// forClient also applies the community rule (communityfloor.go): only a
	// publication sets it.
	forClient bool
	// minClient and minClientReason state a minimum client version for the
	// publication that has nothing to do with the listed family (minclient.go).
	// Both empty means none.
	minClient       string
	minClientReason string

	publicationFloor string              // empty means PublicationClientFloor; tests set another
	communityFloor   string              // empty means CommunityTargetFloor; tests set another
	communityTable   map[string][]string // nil means communityKnownByClient; tests set another
	// Set by the build: the decision taken and the projects left out.
	community        communityDecision
	communityLeftOut []string
	// notesLeftOut is the number of release notes records left out because
	// the oldest supported client is below the notes floor, not counting the
	// records of a project the community rule already left out.
	notesLeftOut int
}

func (p *listedPolicy) notesFloorValue() string {
	if p.notesFloor != "" {
		return p.notesFloor
	}
	return ReleaseNotesFloor
}

func notesFloorOf(p *listedPolicy) string {
	if p == nil {
		return ReleaseNotesFloor
	}
	return p.notesFloorValue()
}

func (p *listedPolicy) floorValue() string {
	if p.floor != "" {
		return p.floor
	}
	return ListedFamilyFloor
}

// ErrDistributionsNotPublishable is joined with ErrIntegrity when a source
// pack holds distribution records: they are not scoped to one project, no
// target carries them yet, and the pack is refused rather than published
// without them.
var ErrDistributionsNotPublishable = errors.New("distribution records have no knowledge target yet")

// ErrPublicationClientInvalid is joined with ErrIntegrity when a publication is
// built for an oldest supported client that is empty or not a version: the
// index of a publication always names that client as its minClientVersion, so
// without a value there is nothing to name.
var ErrPublicationClientInvalid = errors.New("a publication needs the oldest supported client as a version")

// ErrRecordWithoutOwner is joined with ErrIntegrity when a record names a
// component that is not the subject of exactly one catalog project.
var ErrRecordWithoutOwner = errors.New("a record names no single catalog project")

// buildExternalTargets splits base's pack into project targets. Every rule
// entry goes to its project's target, every record (line attestation,
// upgrade-path policy, served-API list) to the target of the project whose
// subject component it names; a project with records and no rules still
// gets a target. A target with records is a records envelope and the index
// is then a v2 index. A source pack holding distribution records is refused
// rather than published without them.
func buildExternalTargets(base bundle, revision, purpose string, revisionFor func(string, func(string) ([]byte, error)) (string, error)) (ExternalTarget, []ExternalTarget, error) {
	index, targets, _, err := buildExternalTargetsWithExclusions(base, revision, purpose, revisionFor)
	return index, targets, err
}

// buildExternalTargetsWithExclusions is buildExternalTargets that names what a
// build with no policy left out: no client is known, so the release notes
// records are, and they are counted as the publication path counts them.
func buildExternalTargetsWithExclusions(base bundle, revision, purpose string, revisionFor func(string, func(string) ([]byte, error)) (string, error)) (ExternalTarget, []ExternalTarget, PublishExclusions, error) {
	var notes int
	index, targets, _, err := buildExternalTargetsCounted(base, revision, purpose, revisionFor, nil, &notes)
	if err != nil {
		return ExternalTarget{}, nil, PublishExclusions{}, err
	}
	return index, targets, PublishExclusions{ReleaseNotes: notes}, nil
}

// BuildExternalTargetsFromPackPinned is BuildExternalTargetsFromPack for a
// publication to clients no older than oldestClient (see
// BuildEmbeddedExternalTargetsPinned). Like BuildExternalTargetsFromPack it is
// not a publication path.
func BuildExternalTargetsFromPackPinned(packRaw []byte, revision, oldestClient string) (ExternalTarget, []ExternalTarget, int, error) {
	if !validExternalRevision(revision) {
		return ExternalTarget{}, nil, 0, ErrInvalid
	}
	base, err := admitPack(packRaw)
	if err != nil {
		return ExternalTarget{}, nil, 0, err
	}
	return buildExternalTargetsPinned(base, revision, "operator_provided", func(string, func(string) ([]byte, error)) (string, error) {
		return revision, nil
	}, &listedPolicy{oldestClient: oldestClient})
}

// BuildExternalTargetsFromPackPinnedFrom is BuildExternalTargetsFromPackPinned
// that keeps the revision of every project whose target bytes are unchanged
// since previousIndex (nil starts a fresh layout). Like its siblings it is not
// a publication path.
func BuildExternalTargetsFromPackPinnedFrom(packRaw []byte, revision string, previousIndex []byte, oldestClient string) (ExternalTarget, []ExternalTarget, int, error) {
	if !validExternalRevision(revision) {
		return ExternalTarget{}, nil, 0, ErrInvalid
	}
	base, err := admitPack(packRaw)
	if err != nil {
		return ExternalTarget{}, nil, 0, err
	}
	return buildPinnedFrom(base, revision, previousIndex, oldestClient)
}

func buildExternalTargetsPinned(base bundle, revision, purpose string, revisionFor func(string, func(string) ([]byte, error)) (string, error), listed *listedPolicy) (ExternalTarget, []ExternalTarget, int, error) {
	index, targets, excluded, err := buildExternalTargetsPolicy(base, revision, purpose, revisionFor, listed)
	return index, targets, excluded, err
}

func buildExternalTargetsPolicy(base bundle, revision, purpose string, revisionFor func(string, func(string) ([]byte, error)) (string, error), listed *listedPolicy) (ExternalTarget, []ExternalTarget, int, error) {
	return buildExternalTargetsCounted(base, revision, purpose, revisionFor, listed, nil)
}

// buildExternalTargetsCounted is buildExternalTargetsPolicy that also reports,
// in *notesLeftOut when it is not nil, the release notes records left out. With
// a policy the same number is in listed.notesLeftOut; a build with no policy has
// no other place for it.
func buildExternalTargetsCounted(base bundle, revision, purpose string, revisionFor func(string, func(string) ([]byte, error)) (string, error), listed *listedPolicy, notesLeftOut *int) (ExternalTarget, []ExternalTarget, int, error) {
	if len(base.pack.Distributions) > 0 {
		return ExternalTarget{}, nil, 0, errors.Join(ErrIntegrity, ErrDistributionsNotPublishable)
	}
	capability, err := externalCapabilityDigest(base)
	if err != nil {
		return ExternalTarget{}, nil, 0, ErrIntegrity
	}
	// Listed-family exclusion runs first, on the pack's own section, so every
	// target, index and digest below is computed from the shipped content.
	excluded := 0
	if listed != nil {
		kept, n, err := excludeListed(base.pack.LineAttestations, listed.oldestClient, listed.floorValue())
		if err != nil {
			return ExternalTarget{}, nil, 0, err
		}
		base.pack.LineAttestations, excluded = kept, n
		// The release notes section follows the same rule with its own floor.
		// It is applied below by dropReleaseNotes, after the community rule, so
		// that a project the community rule leaves out is left out once and
		// counted once. That function refuses a bad client version and an
		// unreadable section itself, before anything is signed.
	}
	// byProject holds every embedded rule: a project whose rules are all
	// crossing rules keeps its target, and encodeExternalEnvelopeWithRecords
	// leaves the crossing rules out of it.
	byProject := map[string][]Entry{}
	for _, entry := range base.pack.Entries {
		byProject[entry.Project] = append(byProject[entry.Project], entry)
	}
	records, err := splitRecords(base.pack, base.knowledgeProjects())
	if err != nil {
		return ExternalTarget{}, nil, 0, errors.Join(ErrIntegrity, ErrRecordWithoutOwner)
	}
	for project := range records {
		if _, ok := byProject[project]; !ok {
			byProject[project] = nil
		}
	}
	// Community exclusion runs before any target is encoded, so every target,
	// index entry and digest below is computed from the shipped content.
	if listed != nil && listed.forClient {
		left, err := listed.applyCommunity(base, byProject, records)
		if err != nil {
			return ExternalTarget{}, nil, 0, err
		}
		listed.communityLeftOut = left
	}
	// No policy means the oldest client is not known: the notes are left out
	// there too, never shipped by exception. A caller that needs them names
	// the client (a policy with an oldestClient at the floor).
	notesOldest, notesFloor := "", ReleaseNotesFloor
	if listed != nil {
		notesOldest, notesFloor = listed.oldestClient, listed.notesFloorValue()
	}
	notesLeft, err := dropReleaseNotes(&base, byProject, records, notesOldest, notesFloor)
	if err != nil {
		return ExternalTarget{}, nil, 0, err
	}
	if listed != nil {
		listed.notesLeftOut = notesLeft
	}
	if notesLeftOut != nil {
		*notesLeftOut = notesLeft
	}
	projects := make([]string, 0, len(byProject))
	for project := range byProject {
		projects = append(projects, project)
	}
	sort.Strings(projects)
	if !ValidExternalIndexProjectCount(len(projects)) {
		return ExternalTarget{}, nil, 0, ErrIntegrity
	}
	index := externalIndexDocument{Schema: ExternalIndexSchema, Revision: revision, Purpose: purpose, EngineCapabilityDigest: capability}
	// A publication carries the base capability (forward-compat, see
	// forwardcompat.go): a client whose engine capability differs from this
	// tree's still reads the package when its own base capability equals it.
	// An empty digest is never published without the mark. The index built
	// here is the legacy profile, never the canary, so the mark is allowed.
	if listed != nil && listed.forClient {
		if err := markBaseCapability(&index, base, baseCapabilityDigest); err != nil {
			return ExternalTarget{}, nil, 0, err
		}
	}
	// A publication names its oldest supported client: an older client reports
	// the package as too new (exit 15) before it reads any target. Without a
	// version to name, nothing is published.
	if listed != nil && listed.forClient {
		if err := listed.checkPublicationClient(); err != nil {
			return ExternalTarget{}, nil, 0, err
		}
		index.MinClientVersion = listed.oldestClient
	}
	// A package that carries the listed family names the floor, unless the
	// publication already names a client (never below the floor: the family
	// is left out below it).
	for _, sections := range records {
		if SectionCarriesListedFamily(sections.LineAttestations) {
			if !buildidentity.ValidVersion(floorOf(listed)) {
				return ExternalTarget{}, nil, 0, errors.Join(ErrIntegrity, ErrListedFloorInvalid)
			}
			if index.MinClientVersion == "" {
				index.MinClientVersion = floorOf(listed)
			}
			break
		}
	}
	// A package that carries release notes records names the notes floor, and
	// the higher floor wins when both families are in.
	for _, sections := range records {
		if len(sections.ReleaseNotes) > 0 {
			notesFloor := notesFloorOf(listed)
			if !buildidentity.ValidVersion(notesFloor) {
				return ExternalTarget{}, nil, 0, errors.Join(ErrIntegrity, ErrNotesFloorInvalid)
			}
			if index.MinClientVersion == "" || !buildidentity.AtLeast(index.MinClientVersion, notesFloor) {
				index.MinClientVersion = notesFloor
			}
			break
		}
	}
	// A publication may state a higher minimum for another reason
	// (minclient.go). It never lowers the floor above.
	if listed != nil && listed.forClient {
		if err := raiseMinClient(&index, listed.minClient, listed.minClientReason); err != nil {
			return ExternalTarget{}, nil, 0, err
		}
	}
	if len(records) > 0 {
		index.Schema = ExternalIndexSchemaRecords
	}
	for _, project := range projects {
		if base.isCommunity(project) {
			index.Schema = ExternalIndexSchemaCommunity
		}
	}
	targets := make([]ExternalTarget, 0, len(projects))
	for _, project := range projects {
		entries := byProject[project]
		sections := records[project]
		encode := func(projectRevision string) ([]byte, error) {
			return encodeExternalEnvelopeWithRecords(base, projectRevision, purpose, entries, sections)
		}
		projectRevision, err := revisionFor(project, encode)
		if err != nil {
			return ExternalTarget{}, nil, 0, err
		}
		if !validExternalRevision(projectRevision) {
			return ExternalTarget{}, nil, 0, ErrInvalid
		}
		raw, err := encode(projectRevision)
		if err != nil {
			return ExternalTarget{}, nil, 0, err
		}
		bundle, err := parseExternalBundle(raw, &base)
		if err != nil {
			return ExternalTarget{}, nil, 0, err
		}
		admission, err := bundle.Admission()
		if err != nil {
			return ExternalTarget{}, nil, 0, ErrIntegrity
		}
		index.Projects = append(index.Projects, ExternalIndexEntry{Project: project, TargetPath: ProjectTargetPath(project), Revision: projectRevision, Length: int64(len(raw)), Digest: digest(raw), RuleDigest: admission.RuleDigest, EvidenceExpiresAt: admission.EvidenceExpiresAt, Records: admission.HasRecords, NotesOnly: admission.NotesOnly, Catalog: base.catalogOf(project)})
		targets = append(targets, ExternalTarget{Path: ProjectTargetPath(project), Bytes: raw})
	}
	if listed != nil && listed.forClient {
		if err := listed.checkCommunityShipped(base, index.Projects); err != nil {
			return ExternalTarget{}, nil, 0, err
		}
	}
	indexRaw, err := json.Marshal(index)
	if err != nil {
		return ExternalTarget{}, nil, 0, ErrIntegrity
	}
	parsed, err := parseExternalIndex(indexRaw, &base)
	if err != nil {
		return ExternalTarget{}, nil, 0, err
	}
	for _, target := range targets {
		project, _ := ProjectFromTargetPath(target.Path)
		if _, err := AdmitExternalProjectTarget(parsed, project, target.Bytes); err != nil {
			return ExternalTarget{}, nil, 0, err
		}
	}
	return ExternalTarget{Path: ExternalIndexTargetPath, Bytes: indexRaw}, targets, excluded, nil
}

// encodeExternalEnvelope writes one compact envelope over entries. The pack
// schema follows the entries exactly as validPackSchema requires.
func encodeExternalEnvelope(base bundle, revision, purpose string, entries []Entry) ([]byte, error) {
	return encodeExternalEnvelopeWithRecords(base, revision, purpose, entries, recordSections{})
}

// encodeExternalEnvelopeWithRecords is encodeExternalEnvelope with record
// sections: the envelope is a records envelope exactly when it carries one.
func encodeExternalEnvelopeWithRecords(base bundle, revision, purpose string, entries []Entry, records recordSections) ([]byte, error) {
	capability, err := externalCapabilityDigest(base)
	if err != nil {
		return nil, ErrIntegrity
	}
	if entries, err = externalEntries(entries); err != nil {
		return nil, err
	}
	if entries == nil {
		entries = []Entry{}
	}
	pack := rulePack{Revision: revision, PolicyID: base.pack.PolicyID, PolicyDigest: base.pack.PolicyDigest, LandscapeFileDigest: base.pack.LandscapeFileDigest, RegistryDigest: base.pack.RegistryDigest, Entries: entries,
		LineAttestations: records.LineAttestations, PathPolicies: records.PathPolicies, ServedAPIs: records.ServedAPIs, ReleaseNotes: records.ReleaseNotes}
	pack.Schema, err = requiredPackSchema(pack)
	if err != nil {
		return nil, ErrIntegrity
	}
	raw, err := json.Marshal(struct {
		Schema                 string   `json:"schema"`
		Revision               string   `json:"revision"`
		Purpose                string   `json:"purpose"`
		EngineCapabilityDigest string   `json:"engineCapabilityDigest"`
		Pack                   rulePack `json:"pack"`
	}{envelopeSchemaFor(pack), revision, purpose, capability, pack})
	if err != nil {
		return nil, ErrIntegrity
	}
	return raw, nil
}

func strconvRevision(value string) (uint64, error) {
	if !validExternalRevision(value) {
		return 0, ErrInvalid
	}
	var n uint64
	for _, c := range value {
		n = n*10 + uint64(c-'0')
	}
	return n, nil
}

// TargetSizeAlarmBytes is the smallest target size that fails the size check.
func TargetSizeAlarmBytes() int64 {
	limit := int64(MaxExternalTargetBytes) * TargetSizeAlarmPercent
	return (limit + 99) / 100
}
