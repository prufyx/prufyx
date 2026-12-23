// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/cncfknowledge"
	"github.com/prufyx/prufyx/cli/internal/knowledge"
	"github.com/prufyx/prufyx/cli/internal/knowledgeage"
	"github.com/prufyx/prufyx/cli/internal/knowledgeauto"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/relnotes"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
	"github.com/prufyx/prufyx/cli/internal/upgradepath"
)

// StoreInfo describes a verified knowledge database a scan reads.
type StoreInfo struct {
	// Provenance identifies the database, the selected target and the
	// opened project targets in the report.
	Provenance scanreport.KnowledgeStore
	// EvaluatedAt is the verifier's clock: the only instant the selection
	// may be evaluated at.
	EvaluatedAt time.Time
	// Absent lists the opened projects the selected index has no target
	// for; nothing about them can be checked.
	Absent map[string]bool
	// Deferred counts, per opened project, the rules of its target this
	// build cannot evaluate (a feed from a later release). A gap remains
	// alongside independently evaluable findings.
	Deferred   map[string]int
	Unreadable map[string]bool
}

// Store is knowledge selected from a verified local knowledge database.
// Every rule, line review and path policy comes from the database; nothing
// comes from the embedded knowledge.
type Store struct {
	snapshot *cncfcheck.ScanKnowledge
	// digests holds, per opened project, the digest of the envelope that
	// holds its rules.
	digests  map[string]string
	revision string
	digest   string
	root     string
	info     StoreInfo
	// bundles holds, per opened project, the verified envelope.
	bundles map[string]cncfcheck.ExternalBundle
	// verifyOnly marks a store opened only to verify the database, for a scan
	// in which every component was set aside (withoutProject).
	verifyOnly bool
}

// StoreError is a knowledge database that could not be opened or verified.
// Reason is catalog text naming the class of failure; it never names the
// path.
type StoreError struct {
	Reason string
	// Auto marks a database found in the default store location, not named
	// with --knowledge-db: the error then says how to force embedded.
	Auto bool
	// Fallback is the reason (knowledgeauto.FallbackReason) when the failure
	// is one an automatic selection answers with the embedded knowledge
	// instead of refusing; empty otherwise.
	Fallback string
	// FallbackMin is the minimum prufyx version the unreadable knowledge
	// names (Fallback "store-too-new"), when it names one.
	FallbackMin string
}

func (e *StoreError) Error() string {
	if e.TooNew() {
		reason := e.Reason
		if e.FallbackMin != "" {
			reason += ", min version " + e.FallbackMin
		}
		return scanreport.Text(scanreport.UsageKnowledgeDBTooNew, reason)
	}
	if e.Auto {
		return (&knowledgeauto.Refused{Reason: e.Reason}).Error()
	}
	return scanreport.Text(scanreport.UsageKnowledgeDBFailed, e.Reason)
}

// TooNew reports a database the pinned root signed but this build cannot
// read: not tampering, so the exit code differs from an integrity failure.
func (e *StoreError) TooNew() bool { return e.Reason == scanreport.KnowledgeDBTooNew }

// Unwrap makes a StoreError an integrity failure.
func (e *StoreError) Unwrap() error { return ErrIntegrity }

// OpenStore opens and verifies the current selection of the knowledge
// database at path for the named catalog projects, with the verification
// every check with --knowledge-db uses. Any failure is a *StoreError.
func OpenStore(path string, projects []string) (*Store, error) {
	if reason := precheckStore(path); reason != "" {
		return nil, &StoreError{Reason: reason}
	}
	selection, err := cncfknowledge.OpenScan(path, projects)
	if err != nil {
		return nil, openFailure(err)
	}
	bundles := map[string]cncfcheck.ExternalBundle{}
	digests := map[string]string{}
	info := StoreInfo{
		EvaluatedAt: selection.EvaluatedAt, Absent: map[string]bool{}, Deferred: map[string]int{}, Unreadable: map[string]bool{},
		Provenance: scanreport.KnowledgeStore{
			Path: filepath.Clean(path), Layout: selection.Layout, TargetPath: selection.TargetPath,
			TrustReceiptDigest: selection.TrustReceiptDigest, Purpose: selection.Purpose, ImportedVerifiedAt: selection.ImportedVerifiedAt,
			Compat: selection.Compat, UnreadableProjects: selection.UnreadableProjects,
		},
	}
	for _, project := range selection.Projects {
		bundles[project.Project] = project.Bundle
		digests[project.Project] = project.Bundle.BundleDigest()
		if project.Target == nil {
			continue
		}
		target := *project.Target
		info.Provenance.Projects = append(info.Provenance.Projects, scanreport.KnowledgeStoreProject{
			Project: target.Project, Status: target.Status, TargetPath: target.TargetPath, Revision: target.Revision, Digest: target.Digest,
		})
		if target.Status == "unreadable_target" {
			info.Unreadable[project.Project] = true
		} else if target.Status != "present" {
			info.Absent[project.Project] = true
		}
	}
	snapshot, err := cncfcheck.NewStoreScanKnowledge(bundles)
	if err != nil {
		return nil, &StoreError{Reason: scanreport.KnowledgeDBIntegrity}
	}
	for project := range bundles {
		if n := snapshot.DeferredRules(project); n > 0 {
			info.Deferred[project] = n
		}
	}
	return &Store{snapshot: snapshot, digests: digests, revision: selection.Revision, digest: selection.BundleDigest, root: selection.InitialRootDigest, info: info, bundles: bundles}, nil
}

// withoutProject returns the store as a scan that evaluates nothing uses it:
// opened (and so verified) for project, which the call did not ask for, but
// with nothing of it left to read. The project leaves the opened-project
// list, the unreadable list and the absent, unreadable and deferred sets, so
// it brings no gap and no provenance entry; it has no envelope digest, so an
// evaluation for it is an integrity failure; and the store lists no rule end
// dates, so no knowledge age note comes from it.
func (k *Store) withoutProject(project string) *Store {
	if k == nil {
		return nil
	}
	moved := *k
	moved.verifyOnly = true
	moved.digests = map[string]string{}
	for slug, digest := range k.digests {
		if slug != project {
			moved.digests[slug] = digest
		}
	}
	info := k.info
	info.Provenance.Projects = nil
	for _, held := range k.info.Provenance.Projects {
		if held.Project != project {
			info.Provenance.Projects = append(info.Provenance.Projects, held)
		}
	}
	info.Provenance.UnreadableProjects = nil
	for _, slug := range k.info.Provenance.UnreadableProjects {
		if slug != project {
			info.Provenance.UnreadableProjects = append(info.Provenance.UnreadableProjects, slug)
		}
	}
	info.Absent, info.Deferred, info.Unreadable = map[string]bool{}, map[string]int{}, map[string]bool{}
	for slug, v := range k.info.Absent {
		if slug != project {
			info.Absent[slug] = v
		}
	}
	for slug, v := range k.info.Deferred {
		if slug != project {
			info.Deferred[slug] = v
		}
	}
	for slug, v := range k.info.Unreadable {
		if slug != project {
			info.Unreadable[slug] = v
		}
	}
	moved.info = info
	return &moved
}

// storeMarkers are the files of which an existing knowledge database holds
// at least one: the profile marker, the selection, or a pending import that
// needs recovery.
var storeMarkers = []string{"profile.json", "selection.json", "import-pending.json"}

// precheckStore refuses, without writing anything, a path that is not an
// existing knowledge database: scan is read-only, and the database opener
// takes a lock (creating its lock file) and creates a missing directory. The
// path must be a directory, not a symbolic link, private to its owner (mode
// 0700, as the database requires), holding a profile, selection or pending
// import file. It returns the failure class, or "" when the opener may run;
// the opener still verifies everything, without following symbolic links.
func precheckStore(path string) string {
	info, err := os.Lstat(path)
	switch {
	case err != nil:
		return scanreport.KnowledgeDBMissing
	case info.Mode()&os.ModeSymlink != 0:
		return scanreport.KnowledgeDBNotPrivate
	case !info.IsDir():
		return scanreport.KnowledgeDBMissing
	case info.Mode().Perm() != 0o700:
		return scanreport.KnowledgeDBNotPrivate
	}
	for _, name := range storeMarkers {
		if marker, err := os.Lstat(filepath.Join(path, name)); err == nil && marker.Mode().IsRegular() {
			return ""
		}
	}
	return scanreport.KnowledgeDBNotAStore
}

// storeFailure names the class of a database failure.
func storeFailure(err error) string {
	switch {
	case errors.Is(err, knowledge.ErrNoSelection):
		return scanreport.KnowledgeDBNoSelection
	case errors.Is(err, knowledge.ErrLayout):
		return scanreport.KnowledgeDBLayout
	case errors.Is(err, knowledge.ErrRollback):
		return scanreport.KnowledgeDBRollback
	case errors.Is(err, knowledge.ErrExpired):
		return scanreport.KnowledgeDBExpired
	case errors.Is(err, knowledge.ErrTrustAdvanced):
		return scanreport.KnowledgeDBTrustAdvanced
	case errors.Is(err, knowledge.ErrRecoveryRequired):
		return scanreport.KnowledgeDBRecovery
	case errors.Is(err, knowledge.ErrIntegrity), errors.Is(err, cncfknowledge.ErrIntegrity), errors.Is(err, cncfcheck.ErrIntegrity):
		return scanreport.KnowledgeDBIntegrity
	case errors.Is(err, knowledge.ErrInvalid), errors.Is(err, cncfknowledge.ErrInvalid), errors.Is(err, cncfcheck.ErrInvalid):
		return scanreport.KnowledgeDBInvalid
	case errors.Is(err, knowledge.ErrUnsupportedKnowledge):
		// Last: an integrity, rollback, layout or similar failure joined with
		// it has been named above, so only a pure too-new store gets here.
		return scanreport.KnowledgeDBTooNew
	}
	return scanreport.KnowledgeDBIntegrity
}

// InitialRootDigest is the digest of the database's initial trust root.
func (k *Store) InitialRootDigest() string { return k.root }

// Origin is "external_signed_local".
func (k *Store) Origin() string { return k.snapshot.Origin() }

// Revision is the selected revision (the index revision of a per-project
// database).
func (k *Store) Revision() string { return k.revision }

// PackDigest is the digest of the selected target (the index of a
// per-project database).
func (k *Store) PackDigest() string { return k.digest }

// Projects lists every catalog project slug in order.
func (k *Store) Projects() []string { return k.snapshot.Projects() }

// NewestServedLine is the newest line with a current reviewed served-API
// list in the database's targets.
func (k *Store) NewestServedLine(component string, now time.Time) (string, bool) {
	return k.snapshot.NewestServedLine(component, now)
}

// Component returns the subject component of a catalog project.
func (k *Store) Component(slug string) (string, bool) { return k.snapshot.Component(slug) }

// Catalog is the catalog of a project the database holds: "community" for a
// community project with data, "" for any other.
func (k *Store) Catalog(slug string) string { return k.snapshot.Catalog(slug) }

// Rules lists the project's rules from the database in rule-id order.
func (k *Store) Rules(project string) []cncfcheck.ScanRule { return k.snapshot.Rules(project) }

// Evaluate evaluates over the project's envelope from the database only.
func (k *Store) Evaluate(policy cncfcheck.TrustPolicy, project string, facts []string, inputRaw []byte, now time.Time) (Evaluation, error) {
	digest, ok := k.digests[project]
	if !ok {
		return Evaluation{}, ErrIntegrity
	}
	return evaluateSnapshot(k.snapshot, "external_declared", digest, policy, project, facts, inputRaw, now)
}

// AttestationsFor returns the database's line reviews.
func (k *Store) AttestationsFor(component, line, family string, now time.Time) []lineattest.Status {
	return k.snapshot.AttestationsFor(component, line, family, now)
}

// PathPolicyFor returns the database's upgrade-path policy record.
func (k *Store) PathPolicyFor(component string, now time.Time) upgradepath.Status {
	return k.snapshot.PathPolicyFor(component, now)
}

// ServedAPIs returns the database's served-API list for the component and
// line: only the opened target of the component's project may hold one. A
// database without one yields no list, so every Kubernetes API group
// document is a named gap, as with the embedded knowledge.
func (k *Store) ServedAPIs(component, line string, now time.Time) ServedStatus {
	return servedStatus(k.snapshot, component, line, now)
}

// HoldsAttestation reports whether the database holds a record of the
// component in any of the families.
func (k *Store) HoldsAttestation(component string, families ...string) bool {
	return k.snapshot.HoldsAttestation(component, families...)
}

// ReleaseNotesFor returns the database's release notes address record for the
// component: only the opened target of the component's project may hold one.
func (k *Store) ReleaseNotesFor(component string) (relnotes.Record, bool) {
	return k.snapshot.ReleaseNotesFor(component)
}

// KnowledgeAge is the end dates of the active rules of the opened targets.
func (k *Store) KnowledgeAge() []knowledgeage.Source {
	if k.verifyOnly {
		return nil
	}
	return k.snapshot.KnowledgeAge()
}

// Store describes the database.
func (k *Store) Store() *StoreInfo {
	info := k.info
	return &info
}

// openFailure is the StoreError of a failed open, with the embedded fallback
// the error warrants (and the minimum version an unreadable one names).
func openFailure(err error) *StoreError {
	return &StoreError{Reason: storeFailure(err), Fallback: fallbackOf(err), FallbackMin: knowledge.UnsupportedMinVersion(err)}
}

func fallbackOf(err error) string {
	reason, _ := knowledgeauto.FallbackReason(err)
	return reason
}
