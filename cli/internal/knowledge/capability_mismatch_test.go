// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
)

// An index of another engine capability is unsupported knowledge with its own
// sentinel: it is never an integrity failure and never says which side is newer.
func TestCapabilityMismatchIsUnsupportedNotIntegrity(t *testing.T) {
	base := projectsTargets(t, "5", nil)
	foreign := regexp.MustCompile(`"engineCapabilityDigest":"sha256:[0-9a-f]{64}"`)
	index := foreign.ReplaceAll(base[ConstraintsProjectsIndexTargetPath], []byte(`"engineCapabilityDigest":"sha256:`+strings.Repeat("cd", 32)+`"`))
	if string(index) == string(base[ConstraintsProjectsIndexTargetPath]) {
		t.Fatal("capability digest not found in the index")
	}
	// Another engine, not only another registry: the base marker moves too.
	index = regexp.MustCompile(`"baseCapabilityDigest":"sha256:[0-9a-f]{64}"`).ReplaceAll(index, []byte(`"baseCapabilityDigest":"sha256:`+strings.Repeat("ef", 32)+`"`))
	base[ConstraintsProjectsIndexTargetPath] = index
	f := newProjectsFixture(t)
	_, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: base}))
	if err == nil || !errors.Is(err, ErrUnsupportedKnowledge) || !errors.Is(err, ErrCapabilityMismatch) || errors.Is(err, ErrIntegrity) {
		t.Fatalf("err=%v", err)
	}
	if got := UnsupportedMinVersion(err); got != "" {
		t.Fatalf("a capability mismatch names no minimum version: %q", got)
	}
}

// A package of this build's engine capability but another base capability (the
// admission text or policy changed, nothing else) is a capability mismatch too:
// unsupported, with the mismatch sentinel, never an integrity failure. The
// publish run goes on from exactly this answer. A released client (v0.1.0-beta.1,
// v0.1.0-beta.2) cannot give it, so it reports the generic "too new" answer, which
// is also exit 15.
func TestAnotherBaseCapabilityWithEqualEngineCapabilityIsAMismatch(t *testing.T) {
	base := projectsTargets(t, "5", nil)
	// The fixture index carries no mark: add one after the engine capability,
	// where the index writes it, and leave the engine capability as it is.
	engine := regexp.MustCompile(`("engineCapabilityDigest":"sha256:[0-9a-f]{64}")`)
	index := engine.ReplaceAll(base[ConstraintsProjectsIndexTargetPath], []byte(`$1,"baseCapabilityDigest":"sha256:`+strings.Repeat("ef", 32)+`"`))
	if string(index) == string(base[ConstraintsProjectsIndexTargetPath]) || strings.Count(string(index), "baseCapabilityDigest") != 1 {
		t.Fatal("engine capability digest not found in the index, or the index already carries a mark")
	}
	base[ConstraintsProjectsIndexTargetPath] = index
	f := newProjectsFixture(t)
	_, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: base}))
	if err == nil || !errors.Is(err, ErrUnsupportedKnowledge) || !errors.Is(err, ErrCapabilityMismatch) || errors.Is(err, ErrIntegrity) {
		t.Fatalf("err=%v", err)
	}
	if got := UnsupportedMinVersion(err); got != "" {
		t.Fatalf("a capability mismatch names no minimum version: %q", got)
	}
}

// Other unsupported reasons are not capability mismatches.
func TestTooNewIsNotCapabilityMismatch(t *testing.T) {
	err := unsupportedFailure("v0.2.0", "the package requires prufyx %s or newer", "v0.2.0")
	if !errors.Is(err, ErrUnsupportedKnowledge) || errors.Is(err, ErrCapabilityMismatch) {
		t.Fatalf("err=%v", err)
	}
}

// compatibleIndexBy holds the index BuildEmbeddedCompatibleExternalTargets
// builds, once per key for the whole run. The key is the one of the pack the
// build reads (projectsTargetsKey): the revision and the digest of the rule
// pack. RULE: nothing built here is handed to a test; every call returns a
// copy of the bytes, so a caller that changes them cannot change what another
// caller reads. The mutex is held through the build, so one key is built once,
// also when callers ask at the same time. A failed build is not kept.
var (
	compatibleIndexMu sync.Mutex
	compatibleIndexBy = map[string][]byte{}
)

// compatibleIndex is the index of the compatible build of the embedded pack
// for revision, as a copy a caller may change.
func compatibleIndex(t *testing.T, revision string) []byte {
	t.Helper()
	key, err := projectsTargetsKey(revision, nil)
	if err != nil {
		t.Fatal(err)
	}
	compatibleIndexMu.Lock()
	defer compatibleIndexMu.Unlock()
	built, ok := compatibleIndexBy[key]
	if !ok {
		compatible, _, err := cncfcheck.BuildEmbeddedCompatibleExternalTargets(revision, nil)
		if err != nil {
			t.Fatal(err)
		}
		// The index is kept only under the rule pack it read.
		after, err := projectsTargetsKey(revision, nil)
		if err != nil {
			t.Fatal(err)
		}
		if after != key {
			t.Fatal("the embedded rule pack changed while the compatible build was built")
		}
		built = compatible.Bytes
		compatibleIndexBy[key] = built
	}
	return append([]byte(nil), built...)
}

// futureProjectsTargets turns the embedded per-project feed into a feed of a
// later release: another engine capability (a wider fact registry and
// project table) with this build's base capability, and one project this
// build does not know.
func futureProjectsTargets(t *testing.T, revision string) map[string][]byte {
	t.Helper()
	targets := projectsTargets(t, revision, nil)
	// The project targets come from the publisher path below the listed-family
	// floor (projectsTargets); only the base capability digest is taken from
	// the compatible build, which is not floor-aware and is built once per
	// revision (compatibleIndex).
	var base struct {
		BaseCapabilityDigest string `json:"baseCapabilityDigest"`
	}
	if err := json.Unmarshal(compatibleIndex(t, revision), &base); err != nil {
		t.Fatal(err)
	}
	var pinned map[string]json.RawMessage
	if err := json.Unmarshal(targets[ConstraintsProjectsIndexTargetPath], &pinned); err != nil {
		t.Fatal(err)
	}
	marked, err := json.Marshal(base.BaseCapabilityDigest)
	if err != nil {
		t.Fatal(err)
	}
	pinned["baseCapabilityDigest"] = marked
	if targets[ConstraintsProjectsIndexTargetPath], err = json.Marshal(pinned); err != nil {
		t.Fatal(err)
	}
	var index struct {
		Schema                 string                         `json:"schema"`
		Revision               string                         `json:"revision"`
		Purpose                string                         `json:"purpose"`
		EngineCapabilityDigest string                         `json:"engineCapabilityDigest"`
		BaseCapabilityDigest   string                         `json:"baseCapabilityDigest,omitempty"`
		Projects               []cncfcheck.ExternalIndexEntry `json:"projects"`
		MinClientVersion       string                         `json:"minClientVersion,omitempty"`
	}
	if err := json.Unmarshal(targets[ConstraintsProjectsIndexTargetPath], &index); err != nil {
		t.Fatal(err)
	}
	if index.BaseCapabilityDigest == "" {
		t.Fatal("the publisher wrote no base capability")
	}
	old := index.EngineCapabilityDigest
	index.EngineCapabilityDigest = "sha256:" + strings.Repeat("ab", 32)
	for i, entry := range index.Projects {
		raw := bytes.ReplaceAll(targets[entry.TargetPath], []byte(old), []byte(index.EngineCapabilityDigest))
		targets[entry.TargetPath] = raw
		index.Projects[i].Length, index.Projects[i].Digest = int64(len(raw)), cncfcheck.TargetDigest(raw)
	}
	var sample map[string]json.RawMessage
	if err := json.Unmarshal(targets[index.Projects[0].TargetPath], &sample); err != nil {
		t.Fatal(err)
	}
	var pack map[string]json.RawMessage
	if err := json.Unmarshal(sample["pack"], &pack); err != nil {
		t.Fatal(err)
	}
	pack["entries"] = json.RawMessage(`[]`)
	delete(pack, "lineAttestations")
	delete(pack, "pathPolicies")
	delete(pack, "servedAPIs")
	pack["schema"] = json.RawMessage(`"prufyx.io/cncf-source-rule-pack/v1alpha1"`)
	sample["schema"] = json.RawMessage(`"prufyx.io/operator-cncf-knowledge/v1alpha1"`)
	sample["pack"], err = json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := json.Marshal(sample)
	if err != nil {
		t.Fatal(err)
	}
	path := cncfcheck.ProjectTargetPath("zz-future-project")
	targets[path] = unknown
	index.Projects = append(index.Projects, cncfcheck.ExternalIndexEntry{Project: "zz-future-project", TargetPath: path, Revision: revision, Length: int64(len(unknown)), Digest: cncfcheck.TargetDigest(unknown), RuleDigest: cncfcheck.TargetDigest([]byte("r")), EvidenceExpiresAt: "2027-01-01T00:00:00Z"})
	raw, err := json.Marshal(index)
	if err != nil {
		t.Fatal(err)
	}
	targets[ConstraintsProjectsIndexTargetPath] = raw
	return targets
}

// A signed feed of a later release is imported, not refused: the project it
// adds is verified as an index entry and kept out of the store.
func TestFutureFeedImportsInCompatMode(t *testing.T) {
	f := newProjectsFixture(t)
	receipt, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: futureProjectsTargets(t, "5")}))
	if err != nil {
		t.Fatalf("future feed: %v", err)
	}
	listed := false
	for _, project := range receipt.ProjectTargets {
		listed = listed || project.Project == "zz-future-project"
	}
	if !listed {
		t.Fatal("the receipt does not list the project of the later release")
	}
	if !receipt.Compat || len(receipt.UnreadableProjects) != 1 || receipt.UnreadableProjects[0] != "zz-future-project" {
		t.Fatalf("compat mode not visible in the receipt: %+v %v", receipt.Compat, receipt.UnreadableProjects)
	}
	// Kept as verified bytes, never parsed: the stored package must re-verify
	// when it is read again later (status, then open for a known project).
	status, err := InspectConstraintsProjects(f.store)
	if err != nil || status.State != "READY" || !status.Compat || len(status.UnreadableProjects) != 1 {
		t.Fatalf("status of a store holding a future feed: %+v %v", status, err)
	}
	var known string
	for _, project := range receipt.ProjectTargets {
		if project.Project != "zz-future-project" {
			known = project.Project
			break
		}
	}
	opened, err := OpenSelectedCNCF(SelectionRequest{StoreRoot: f.store}, []string{known, "zz-future-project"})
	if err != nil {
		t.Fatalf("reopen a store holding a future feed: %v", err)
	}
	if _, ok := opened.ProjectTarget(known); !ok {
		t.Fatal("known project target missing after reopen")
	}
	if _, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: futureProjectsTargets(t, "6")})); err != nil {
		t.Fatalf("second future feed: %v", err)
	}
}

// A compat index whose targets do not carry the index capability is not a
// feed of a later release but a mismatch, and it is an integrity failure.
func TestFutureIndexWithForeignTargetsIsRefused(t *testing.T) {
	targets := futureProjectsTargets(t, "5")
	plain := projectsTargets(t, "5", nil)
	swapped := false
	for path, raw := range plain {
		if !swapped && path != ConstraintsProjectsIndexTargetPath {
			targets[path], swapped = raw, true
		}
	}
	f := newProjectsFixture(t)
	if _, err := f.importPackage(f.write(t, knowledgefixture.ProjectsPackage{Targets: targets})); err == nil {
		t.Fatal("imported a feed whose index and targets disagree")
	}
}
