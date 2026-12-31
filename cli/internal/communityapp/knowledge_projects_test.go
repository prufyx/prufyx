// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/knowledge"
	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
)

func perProjectPackage(t *testing.T, repo *knowledgefixture.ProjectsRepository, version int64, revision string) []byte {
	t.Helper()
	index, projects, err := buildEmbeddedForOldClient(revision)
	if err != nil {
		t.Fatal(err)
	}
	targets := map[string][]byte{index.Path: index.Bytes}
	for _, project := range projects {
		targets[project.Path] = project.Bytes
	}
	raw, err := repo.Package(knowledgefixture.ProjectsPackage{Version: version, Targets: targets})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestKnowledgeUpdatePerProjectProfileUsesPerProjectTransport(t *testing.T) {
	// The fixture root is not the official root: drop the pin for this test.
	// The pin is a package variable, so this test cannot run in parallel.
	oldPin := pinnedRootDigest
	pinnedRootDigest = func(string) string { return "" }
	t.Cleanup(func() { pinnedRootDigest = oldPin })
	repo, err := knowledgefixture.NewProjectsRepository(time.Now().UTC().Truncate(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	raw := perProjectPackage(t, repo, 1, "4")
	root := writeCNCFFile(t, "root.json", repo.Root, 0o600)
	store := filepath.Join(t.TempDir(), "store")
	args, _ := updateCLIArgs(t, store, "retained.tar")
	args = append(args, "--bootstrap-root", root, "--bootstrap-root-digest", repo.RootDigest)
	for i := range args {
		if args[i] == "cncf" {
			args[i] = "cncf-projects"
		}
	}
	var stdout, stderr bytes.Buffer
	r := runtime{stdout: &stdout, stderr: &stderr}
	single := func(context.Context, string) ([]byte, error) {
		t.Fatal("single-target transport used")
		return nil, nil
	}
	perProject := func(context.Context, string) ([]byte, error) { return raw, nil }
	code := r.databaseUpdateWithFetches(context.Background(), args, single, perProject)
	var output knowledgeUpdateOutput
	if err := json.Unmarshal(stdout.Bytes(), &output); err != nil || code != ExitOK || output.Status != "IMPORTED" || output.ImportReceipt == nil || len(output.ImportReceipt.ProjectTargets) == 0 || output.ImportReceipt.TrustReceipt.TargetPath != knowledge.ConstraintsProjectsIndexTargetPath {
		t.Fatalf("code=%d output=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	if code := r.databaseStatus([]string{"--db-root", store, "--profile", "cncf-projects"}); code != ExitOK || !strings.Contains(stdout.String(), "knowledge profile: cncf-projects") || !strings.Contains(stdout.String(), "knowledge database state: READY") {
		t.Fatalf("status code=%d output=%s", code, stdout.String())
	}
}

func TestKnowledgeUpdateSingleTargetProfileRejectsPerProjectPackageClearly(t *testing.T) {
	t.Parallel()
	artifacts, err := knowledgefixture.GenerateConstraints(time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	var manifest knowledgefixture.Manifest
	if err := json.Unmarshal(artifacts.Manifest, &manifest); err != nil {
		t.Fatal(err)
	}
	root := writeCNCFFile(t, "root.json", artifacts.Root, 0o600)
	store := filepath.Join(t.TempDir(), "store")
	args, _ := updateCLIArgs(t, store, "first.tar")
	args = append(args, "--bootstrap-root", root, "--bootstrap-root-digest", manifest.BootstrapRoot.Digest)
	if code, output, stderr := runKnowledgeUpdate(t, artifacts.Revision1, nil, args...); code != ExitOK || output.Status != "IMPORTED" {
		t.Fatalf("seed import code=%d output=%+v stderr=%s", code, output, stderr)
	}
	before, err := knowledge.InspectConstraints(store)
	if err != nil || before.State != "READY" {
		t.Fatalf("seed status=%+v err=%v", before, err)
	}

	repo, err := knowledgefixture.NewProjectsRepository(time.Now().UTC().Truncate(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	args, _ = updateCLIArgs(t, store, "per-project.tar")
	code, output, _ := runKnowledgeUpdate(t, perProjectPackage(t, repo, 1, "4"), nil, args...)
	if code != ExitUsage || output.Status != "REJECTED" || output.ReasonCode != "KNOWLEDGE_LAYOUT_MISMATCH" || !output.PackageRetained || !strings.Contains(output.NextAction, "--profile cncf-projects") {
		t.Fatalf("code=%d output=%+v", code, output)
	}
	after, err := knowledge.InspectConstraints(store)
	if err != nil || after.State != "READY" || after.SelectedRevision != before.SelectedRevision || after.SelectedBundleDigest != before.SelectedBundleDigest || after.TrustStateDigest != before.TrustStateDigest {
		t.Fatalf("store changed: before=%+v after=%+v err=%v", before, after, err)
	}
}

// oldClientFloor is below cncfcheck.ListedFamilyFloor: the oldest supported
// client the publisher is pinned to while the listed family is not shipped.
const oldClientFloor = "v0.1.0-beta.0"

// embeddedPack is one built per-project layout: the index and the project targets.
type embeddedPack struct {
	index    cncfcheck.ExternalTarget
	projects []cncfcheck.ExternalTarget
}

// embeddedPacksBy holds the layouts built by buildEmbeddedForOldClient, once
// per key for the whole run. The key is the revision and the digest of the rule
// pack the build reads: the shipped pack, or the one of the current synthetic
// generation under the synthetic tag. RULE: nothing built here is handed to a
// test; every call returns its own copy (new project slice, new bytes), so a
// caller that changes its part cannot change what another caller reads. The
// mutex is held through the build, so one key is built once, also when
// parallel tests ask at the same time.
var (
	embeddedPacksMu sync.Mutex
	embeddedPacksBy = map[string]embeddedPack{}
)

// embeddedPackKey names what one build reads: the revision and the rule pack
// of this process.
func embeddedPackKey(revision string) (string, error) {
	raw, err := cncfcheck.EmbeddedRulePack()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return revision + "|" + hex.EncodeToString(sum[:]), nil
}

// buildEmbeddedForOldClient builds the per-project layout the way the
// publisher does while the oldest supported client is below the listed-family
// floor: the real exclusion runs, so the package names no listed-family
// minClientVersion. The layout is built once per revision and rule pack
// (embeddedPacksBy); a failed build is not kept.
func buildEmbeddedForOldClient(revision string) (cncfcheck.ExternalTarget, []cncfcheck.ExternalTarget, error) {
	key, err := embeddedPackKey(revision)
	if err != nil {
		return cncfcheck.ExternalTarget{}, nil, err
	}
	embeddedPacksMu.Lock()
	defer embeddedPacksMu.Unlock()
	built, ok := embeddedPacksBy[key]
	if !ok {
		index, projects, _, err := cncfcheck.BuildEmbeddedExternalTargetsPinned(revision, nil, oldClientFloor)
		if err != nil {
			return cncfcheck.ExternalTarget{}, nil, err
		}
		// The layout is kept only under the rule pack it read.
		after, err := embeddedPackKey(revision)
		if err != nil {
			return cncfcheck.ExternalTarget{}, nil, err
		}
		if after != key {
			return cncfcheck.ExternalTarget{}, nil, errors.New("the embedded rule pack changed while the per-project layout was built")
		}
		built = embeddedPack{index: index, projects: projects}
		embeddedPacksBy[key] = built
	}
	index, projects := copyEmbeddedPack(built)
	return index, projects, nil
}

// copyEmbeddedPack returns a copy of built that shares no slice with it: the
// index bytes, the project slice and the bytes of every project are new; the
// paths are strings and are shared as they are.
func copyEmbeddedPack(built embeddedPack) (cncfcheck.ExternalTarget, []cncfcheck.ExternalTarget) {
	index := cncfcheck.ExternalTarget{Path: built.index.Path, Bytes: append([]byte(nil), built.index.Bytes...)}
	projects := make([]cncfcheck.ExternalTarget, len(built.projects))
	for i, project := range built.projects {
		projects[i] = cncfcheck.ExternalTarget{Path: project.Path, Bytes: append([]byte(nil), project.Bytes...)}
	}
	return index, projects
}

// TestBuildEmbeddedForOldClientHandsOutCopies: the layout is built once per
// revision and rule pack and every caller gets its own copy, so a caller that
// changes its part cannot change what another caller reads, also when callers
// ask at the same time.
func TestBuildEmbeddedForOldClientHandsOutCopies(t *testing.T) {
	const revision = "77"
	// Callers asking at the same time see one layout, and each changes its own.
	seen := make([]string, 8)
	var wg sync.WaitGroup
	for i := range seen {
		wg.Add(1)
		go func(slot int) {
			defer wg.Done()
			index, projects, err := buildEmbeddedForOldClient(revision)
			if err != nil || len(projects) == 0 || len(index.Bytes) == 0 || len(projects[0].Bytes) == 0 {
				t.Errorf("layout: %v", err)
				return
			}
			seen[slot] = cncfcheck.TargetDigest(index.Bytes) + cncfcheck.TargetDigest(projects[0].Bytes)
			index.Bytes[0] ^= 1
			projects[0].Bytes[0] ^= 1
			projects[0] = cncfcheck.ExternalTarget{}
		}(i)
	}
	wg.Wait()
	// A caller after them sees the whole layout, as every one of them saw it.
	index, projects, err := buildEmbeddedForOldClient(revision)
	if err != nil || len(projects) == 0 {
		t.Fatalf("layout: %v", err)
	}
	want := cncfcheck.TargetDigest(index.Bytes) + cncfcheck.TargetDigest(projects[0].Bytes)
	for _, got := range seen {
		if got != want {
			t.Fatal("a caller saw a changed layout")
		}
	}
	// The change on this copy is not seen by the next caller.
	index.Bytes[0] ^= 1
	projects[0].Bytes[0] ^= 1
	projects[0] = cncfcheck.ExternalTarget{}
	got, targets, err := buildEmbeddedForOldClient(revision)
	if err != nil || len(targets) == 0 {
		t.Fatalf("layout again: %v", err)
	}
	if again := cncfcheck.TargetDigest(got.Bytes) + cncfcheck.TargetDigest(targets[0].Bytes); again != want {
		t.Fatal("the layout changed")
	}
}
