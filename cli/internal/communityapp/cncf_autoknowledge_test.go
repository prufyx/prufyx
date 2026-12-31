// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/knowledge"
	"github.com/prufyx/prufyx/cli/internal/knowledgeauto"
	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
	"github.com/prufyx/prufyx/cli/internal/testclock"
)

// autoFixedNow is the fixed clock of the automatic evaluations: one hour after
// the newest review of the shipped rules, so it moves with a rule renewal.
var autoFixedNow = testclock.Newest().Format(time.RFC3339)

type autoStoreFixture struct {
	root       string // default store root
	rootDigest string
	repo       *knowledgefixture.ProjectsRepository
	// template is the built store that root is a copy of.
	template *autoStoreTemplate
}

// useDefaultStoreHome points the default store location at a new directory
// and fixes the clock of automatic embedded evaluations.
func useDefaultStoreHome(t *testing.T) {
	t.Helper()
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	old := autoClock
	autoClock = testclock.Newest
	t.Cleanup(func() { autoClock = old })
}

func pinProjects(t *testing.T, digest string) {
	t.Helper()
	old := pinnedRootDigest
	pinnedRootDigest = func(profile string) string {
		if profile == knowledgeauto.Profile {
			return digest
		}
		return ""
	}
	t.Cleanup(func() { pinnedRootDigest = old })
}

// A store that many tests start from is built once for the whole run as a
// template (stagedAutoStore) and copied into the default store location of
// each test (installDefaultStore): one import of the whole pack takes about
// twenty seconds under the race detector.

// autoStoreTemplate is a verified per-project database built once for the
// whole run, in a folder of the template root that TestMain removes, with the
// repository that signed it (its keys are never cleared, since a test may sign
// with them).
type autoStoreTemplate struct {
	store      string
	rootDigest string
	repo       *knowledgefixture.ProjectsRepository
}

var (
	autoTemplatesMu sync.Mutex
	autoTemplates   = map[string]*autoStoreTemplate{}
	autoRootOnce    sync.Once
	autoRoot        string
	autoRootErr     error
)

// autoTemplateRoot is the folder of the built stores; TestMain removes it.
func autoTemplateRoot() (string, error) {
	autoRootOnce.Do(func() {
		autoRoot, autoRootErr = os.MkdirTemp("", "prufyx-autoknowledge-")
	})
	return autoRoot, autoRootErr
}

// stagedAutoStore returns the template named key, built by build at its first
// use for the whole run in a new folder of the template root. The mutex is
// held through the build, so one key is built once, also when tests ask at the
// same time; a failed build is not kept.
func stagedAutoStore(t *testing.T, key string, build func(t *testing.T, dir string) *autoStoreTemplate) *autoStoreTemplate {
	t.Helper()
	autoTemplatesMu.Lock()
	defer autoTemplatesMu.Unlock()
	if got, ok := autoTemplates[key]; ok {
		return got
	}
	root, err := autoTemplateRoot()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(root, key+"-")
	if err != nil {
		t.Fatal(err)
	}
	built := build(t, dir)
	autoTemplates[key] = built
	return built
}

// newAutoStoreTemplate imports the whole per-project pack at revision, signed
// by a repository of its own, into a new store in dir.
func newAutoStoreTemplate(t *testing.T, dir, revision string) *autoStoreTemplate {
	t.Helper()
	repo, err := knowledgefixture.NewProjectsRepository(time.Now().UTC().Truncate(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(dir, "store")
	rootFile := writeCNCFFile(t, "root.json", repo.Root, 0o600)
	pkg := writeCNCFFile(t, "package.tar", perProjectPackage(t, repo, 1, revision), 0o600)
	if _, err := knowledge.ImportConstraintsProjects(knowledge.ImportRequest{PackagePath: pkg, StoreRoot: store, BootstrapRootPath: rootFile, BootstrapRootDigest: repo.RootDigest}); err != nil {
		t.Fatal(err)
	}
	return &autoStoreTemplate{store: store, rootDigest: repo.RootDigest, repo: repo}
}

// defaultStoreTemplate is the verified per-project database at revision 5
// that installDefaultStore installs, built once per rule pack for the whole
// run: the key names the revision and the digest of the pack the store is
// built from (embeddedPackKey, as for the packs), so two generations of the
// synthetic pack never share a store.
func defaultStoreTemplate(t *testing.T) *autoStoreTemplate {
	t.Helper()
	key, err := embeddedPackKey("5")
	if err != nil {
		t.Fatal(err)
	}
	return stagedAutoStore(t, "default|"+key, func(t *testing.T, dir string) *autoStoreTemplate {
		tpl := newAutoStoreTemplate(t, dir, "5")
		// The store is kept only under the rule pack it was built from.
		after, err := embeddedPackKey("5")
		if err != nil {
			t.Fatal(err)
		}
		if after != key {
			t.Fatal("the embedded rule pack changed while the default store was built")
		}
		return tpl
	})
}

// copyAutoStore puts a copy of a template store into root (the default store
// location of a test): every file and directory with the modes the store
// writes, no file shared with the template or with another copy.
func copyAutoStore(t *testing.T, from, root string) {
	t.Helper()
	err := filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		target := filepath.Join(root, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, raw, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// installDefaultStore installs a verified per-project database (revision 5)
// in the default store location, as db update would: a copy of the store
// defaultStoreTemplate built once for the whole run.
func installDefaultStore(t *testing.T) autoStoreFixture {
	t.Helper()
	tpl := defaultStoreTemplate(t)
	root, err := knowledgeauto.EnsureRoot()
	if err != nil {
		t.Fatal(err)
	}
	copyAutoStore(t, tpl.store, root)
	pinProjects(t, tpl.rootDigest)
	return autoStoreFixture{root: root, rootDigest: tpl.rootDigest, repo: tpl.repo, template: tpl}
}

// autoTreeDigest names the content of every file under root by its path.
func autoTreeDigest(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		out[rel] = cncfDigest(raw)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// requireSameAutoTree fails unless after names the same files with the same
// content as before.
func requireSameAutoTree(t *testing.T, before, after map[string]string) {
	t.Helper()
	if len(before) != len(after) {
		t.Fatalf("the store has %d files, had %d", len(after), len(before))
	}
	for name, sum := range before {
		if after[name] != sum {
			t.Fatalf("the store changed: %s", name)
		}
	}
}

// TestAutoStoreCopiesShareNoFile: installDefaultStore hands out a copy of one
// template. Two copies: a file of the first is changed and another deleted;
// the second copy, the template and a third copy taken afterwards keep the
// bytes and the digests they had.
func TestAutoStoreCopiesShareNoFile(t *testing.T) {
	tpl := defaultStoreTemplate(t)
	want := autoTreeDigest(t, tpl.store)
	useDefaultStoreHome(t)
	first := installDefaultStore(t)
	useDefaultStoreHome(t)
	second := installDefaultStore(t)
	requireSameAutoTree(t, want, autoTreeDigest(t, second.root))
	selection := filepath.Join(first.root, "selection.json")
	raw, err := os.ReadFile(selection)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)/2] ^= 1
	if err := os.Chmod(selection, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(selection, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(first.root, "clock-floor.json")); err != nil {
		t.Fatal(err)
	}
	after := autoTreeDigest(t, first.root)
	if after["selection.json"] == want["selection.json"] || len(after) != len(want)-1 {
		t.Fatal("the first copy did not change")
	}
	requireSameAutoTree(t, want, autoTreeDigest(t, second.root))
	requireSameAutoTree(t, want, autoTreeDigest(t, tpl.store))
	useDefaultStoreHome(t)
	third := installDefaultStore(t)
	requireSameAutoTree(t, want, autoTreeDigest(t, third.root))
}

// forceComparison fixes the store/embedded comparison of automatic check and
// scan: the store holds evidence of storeAt, the embedded knowledge of
// embeddedAt, and identical says whether their content is the same.
func forceComparison(t *testing.T, storeAt, embeddedAt string, identical bool) {
	t.Helper()
	parse := func(v string) time.Time {
		at, err := time.Parse(time.RFC3339, v)
		if err != nil {
			t.Fatal(err)
		}
		return at
	}
	cmp := cncfcheck.EmbeddedComparison{StoreEvidenceAt: parse(storeAt), EmbeddedEvidenceAt: parse(embeddedAt), Identical: identical}
	oldCheck, oldScan := autoCompare, scanCompareEmbedded
	autoCompare = func(knowledge.VerifiedRevision, []string) (cncfcheck.EmbeddedComparison, error) { return cmp, nil }
	scanCompareEmbedded = func(map[string]cncfcheck.ExternalBundle) (cncfcheck.EmbeddedComparison, error) { return cmp, nil }
	t.Cleanup(func() { autoCompare, scanCompareEmbedded = oldCheck, oldScan })
}

// forceStale fixes a comparison in which the store is older for one project.
func forceStale(t *testing.T, storeAt, embeddedAt, project string) {
	t.Helper()
	forceComparison(t, storeAt, embeddedAt, false)
	oldCheck, oldScan := autoCompare, scanCompareEmbedded
	autoCompare = func(knowledge.VerifiedRevision, []string) (cncfcheck.EmbeddedComparison, error) {
		cmp, err := oldCheck(knowledge.VerifiedRevision{}, nil)
		cmp.StaleProject = project
		return cmp, err
	}
	scanCompareEmbedded = func(b map[string]cncfcheck.ExternalBundle) (cncfcheck.EmbeddedComparison, error) {
		cmp, err := oldScan(b)
		cmp.StaleProject = project
		return cmp, err
	}
	t.Cleanup(func() { autoCompare, scanCompareEmbedded = oldCheck, oldScan })
}

func autoCheckArgs(t *testing.T, extra ...string) []string {
	t.Helper()
	input := writeCNCFFile(t, "input.json", []byte(opaInputPass), 0o600)
	return append([]string{"check", "cncf", "--project", "opa", "--input", input}, extra...)
}

type autoKnowledgeJSON struct {
	Knowledge struct {
		Origin       string `json:"origin"`
		Revision     string `json:"revision"`
		BundleDigest string `json:"bundleDigest"`
	} `json:"knowledge"`
	KnowledgeOrigin string `json:"knowledgeOrigin"`
}

func decodeAutoJSON(t *testing.T, raw string) autoKnowledgeJSON {
	t.Helper()
	var out autoKnowledgeJSON
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("json: %v\n%s", err, raw)
	}
	return out
}

func TestAutoKnowledgeUsesInstalledLocalDB(t *testing.T) {
	useDefaultStoreHome(t)
	installDefaultStore(t)
	forceComparison(t, "2026-11-05T00:00:00Z", "2026-10-29T00:00:00Z", false)
	code, stdout, stderr := runCNCFCLI(t, autoCheckArgs(t, "--format", "json")...)
	report := decodeAutoJSON(t, stdout)
	if report.Knowledge.Origin == "" || report.Knowledge.Revision != "5" || report.Knowledge.BundleDigest == "" {
		t.Fatalf("not the local database: %d\n%s\n%s", code, stdout, stderr)
	}
	if want := "prufyx: knowledge source: local-db, revision 5, bundle digest " + report.Knowledge.BundleDigest; !strings.Contains(stderr, want) || !strings.Contains(stderr, "newer than embedded: evidence 2026-11-05 vs 2026-10-29") {
		t.Fatalf("source line: %q", stderr)
	}
	// The same verdict as an explicit --knowledge-db of the same store.
	explicitCode, explicitOut, explicitErr := runCNCFCLI(t, autoCheckArgs(t, "--format", "json", "--knowledge-db", os.Getenv("XDG_DATA_HOME")+"/prufyx/knowledge/cncf-projects")...)
	if explicitCode != code || explicitErr != "" || decodeAutoJSON(t, explicitOut).Knowledge.BundleDigest != report.Knowledge.BundleDigest {
		t.Fatalf("explicit differs: %d %q\n%s", explicitCode, explicitErr, explicitOut)
	}
	// Human output states the source too.
	_, human, _ := runCNCFCLI(t, autoCheckArgs(t)...)
	if !strings.Contains(human, "knowledge source: local-db (revision 5, bundle digest sha256:") {
		t.Fatalf("human: %s", human)
	}
}

func TestAutoKnowledgeEmbeddedWhenNoStoreOrForcedOrNow(t *testing.T) {
	useDefaultStoreHome(t)
	// --now is the replayable embedded form and is never changed.
	nowCode, nowOut, nowErr := runCNCFCLI(t, autoCheckArgs(t, "--format", "json", "--now", autoFixedNow)...)
	if nowErr != "" || decodeAutoJSON(t, nowOut).KnowledgeOrigin != "embedded" {
		t.Fatalf("--now: %d %q\n%s", nowCode, nowErr, nowOut)
	}
	// No store: embedded at the (fixed) clock, byte-identical to --now.
	code, out, stderr := runCNCFCLI(t, autoCheckArgs(t, "--format", "json")...)
	if code != nowCode || out != nowOut || !strings.Contains(stderr, "knowledge source: embedded, no local knowledge database installed") {
		t.Fatalf("no store: %d %q\n%s", code, stderr, out)
	}
	// An empty default directory is no store.
	if _, err := knowledgeauto.EnsureRoot(); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runCNCFCLI(t, autoCheckArgs(t, "--format", "json")...); code != nowCode || out != nowOut {
		t.Fatalf("empty dir: %d\n%s", code, out)
	}
	// With a store installed: --now and --knowledge=embedded stay embedded.
	installDefaultStore(t)
	if code, out, stderr := runCNCFCLI(t, autoCheckArgs(t, "--format", "json", "--now", autoFixedNow)...); code != nowCode || out != nowOut || stderr != "" {
		t.Fatalf("--now with store: %d %q\n%s", code, stderr, out)
	}
	code, out, stderr = runCNCFCLI(t, autoCheckArgs(t, "--format", "json", "--knowledge=embedded")...)
	if code != nowCode || out != nowOut || !strings.Contains(stderr, "knowledge source: embedded, forced by --knowledge=embedded") {
		t.Fatalf("forced: %d %q\n%s", code, stderr, out)
	}
	// Conflicts are usage errors.
	if code, out, _ := runCNCFCLI(t, autoCheckArgs(t, "--knowledge=embedded", "--knowledge-db", "/x")...); code != ExitUsage || out != "" {
		t.Fatalf("embedded+db: %d", code)
	}
	if code, _, _ := runCNCFCLI(t, autoCheckArgs(t, "--knowledge=bogus")...); code != ExitUsage {
		t.Fatalf("bogus: %d", code)
	}
}

func TestAutoKnowledgeExplicitDBWins(t *testing.T) {
	useDefaultStoreHome(t)
	installDefaultStore(t)
	other := makeExternalCLIFixture(t)
	input := writeCNCFFile(t, "empty-input.json", []byte(opaInputPass), 0o600)
	args := []string{"check", "cncf", "--project", "opa", "--input", input, "--knowledge-db", other.store, "--format", "json"}
	code, out, stderr := runCNCFCLI(t, args...)
	report := decodeAutoJSON(t, out)
	if stderr != "" || report.Knowledge.Revision != "1" {
		t.Fatalf("explicit store not used: %d %q\n%s", code, stderr, out)
	}
}

func TestAutoKnowledgePresentButUnusableIsRefused(t *testing.T) {
	assertRefused := func(t *testing.T, name string, wantReason string) {
		t.Helper()
		for _, format := range []string{"human", "json"} {
			code, stdout, stderr := runCNCFCLI(t, autoCheckArgs(t, "--format", format)...)
			if code != ExitIntegrity || stdout != "" || !strings.Contains(stderr, "KNOWLEDGE INTEGRITY FAILURE") ||
				!strings.Contains(stderr, "embedded knowledge was not used") || !strings.Contains(stderr, "--knowledge=embedded") || !strings.Contains(stderr, wantReason) {
				t.Fatalf("%s %s: %d %q %q", name, format, code, stdout, stderr)
			}
		}
		// The documented way out works.
		if code, out, _ := runCNCFCLI(t, autoCheckArgs(t, "--format", "json", "--knowledge=embedded")...); decodeAutoJSON(t, out).KnowledgeOrigin != "embedded" {
			t.Fatalf("%s: forced embedded: %d\n%s", name, code, out)
		}
	}
	t.Run("corrupted target", func(t *testing.T) {
		useDefaultStoreHome(t)
		fixture := installDefaultStore(t)
		targets, err := filepath.Glob(filepath.Join(fixture.root, "admissions", "*", "*", "projects", "opa.json"))
		if err != nil || len(targets) != 1 {
			t.Fatalf("targets %v %v", targets, err)
		}
		raw, _ := os.ReadFile(targets[0])
		raw[len(raw)/2] ^= 1
		os.Chmod(targets[0], 0o600)
		if err := os.WriteFile(targets[0], raw, 0o600); err != nil {
			t.Fatal(err)
		}
		assertRefused(t, "corrupted", "verification failed")
	})
	t.Run("wrong mode", func(t *testing.T) {
		useDefaultStoreHome(t)
		fixture := installDefaultStore(t)
		if err := os.Chmod(fixture.root, 0o755); err != nil {
			t.Fatal(err)
		}
		assertRefused(t, "mode", "mode 0700")
	})
	t.Run("not a store", func(t *testing.T) {
		useDefaultStoreHome(t)
		root, _ := knowledgeauto.EnsureRoot()
		os.WriteFile(filepath.Join(root, "stray"), []byte("x"), 0o600)
		assertRefused(t, "stray", "not a knowledge database")
	})
	t.Run("different trust root than the pin", func(t *testing.T) {
		useDefaultStoreHome(t)
		installDefaultStore(t)
		pinProjects(t, "sha256:"+strings.Repeat("ab", 32))
		assertRefused(t, "pin", "pinned in this build")
	})
	t.Run("expired", func(t *testing.T) {
		useDefaultStoreHome(t)
		installDefaultStore(t)
		old := autoOpenStore
		autoOpenStore = func(knowledge.SelectionRequest, []string) (knowledge.VerifiedRevision, error) {
			return knowledge.VerifiedRevision{}, errors.Join(knowledge.ErrExpired, knowledge.ErrIntegrity)
		}
		t.Cleanup(func() { autoOpenStore = old })
		assertRefused(t, "expired", "expired")
	})
}

func TestAutoKnowledgeEmbeddedOnlyRoutesKeepRequiringNow(t *testing.T) {
	useDefaultStoreHome(t)
	installDefaultStore(t)
	cm := writeCNCFFile(t, "cm.json", []byte("{}"), 0o600)
	code, out, _ := runCNCFCLI(t, "check", "cncf", "--project", "argo-cd", "--config-map", cm, "--from", "2.14.0", "--to", "3.0.0")
	if code != ExitUsage || out != "" {
		t.Fatalf("embedded-only route without --now: %d %q", code, out)
	}
}

func TestDBUpdateDefaultRootOnlyForOfficialProfile(t *testing.T) {
	useDefaultStoreHome(t)
	out := filepath.Join(t.TempDir(), "pkg.tar")
	var stdout, stderr bytes.Buffer
	code := Run(t.Context(), floorNowArgs([]string{"db", "update", "--source", "https://example.invalid/p.tar", "--profile", "cert-manager", "--package-out", out}), &stdout, &stderr, "test")
	if code != ExitUsage || !strings.Contains(stderr.String(), "--db-root is required") {
		t.Fatalf("%d %q", code, stderr.String())
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("XDG_DATA_HOME"), "prufyx")); err == nil {
		t.Fatal("default location created for a refused update")
	}
}

// forceExpired makes the default store report expired signed metadata; the
// store's real trust root is read as for a real expired store.
func forceExpired(t *testing.T) {
	t.Helper()
	old := autoOpenStore
	autoOpenStore = func(knowledge.SelectionRequest, []string) (knowledge.VerifiedRevision, error) {
		return knowledge.VerifiedRevision{}, errors.Join(knowledge.ErrExpired)
	}
	t.Cleanup(func() { autoOpenStore = old })
}

func TestAutoKnowledgeNewerWins(t *testing.T) {
	useDefaultStoreHome(t)
	installDefaultStore(t)
	_, nowOut, _ := runCNCFCLI(t, autoCheckArgs(t, "--format", "json", "--now", autoFixedNow)...)

	// A store with the same content (the real comparison: the store is the
	// export of the embedded pack) is a tie and the embedded knowledge is used.
	code, out, stderr := runCNCFCLI(t, autoCheckArgs(t, "--format", "json")...)
	if decodeAutoJSON(t, out).KnowledgeOrigin != "embedded" || out != nowOut || !strings.Contains(stderr, "knowledge source: embedded, local database identical to embedded") {
		t.Fatalf("tie: %d %q\n%s", code, stderr, out)
	}

	// Older store: embedded, store not bound, --now set automatically.
	forceComparison(t, "2026-10-17T00:00:00Z", "2026-10-29T00:00:00Z", false)
	code, out, stderr = runCNCFCLI(t, autoCheckArgs(t, "--format", "json")...)
	if code == ExitIntegrity || out != nowOut ||
		!strings.Contains(stderr, "knowledge source: embedded, local database is older (evidence 2026-10-17 vs 2026-10-29); run `prufyx db update`") {
		t.Fatalf("older: %d %q\n%s", code, stderr, out)
	}

	// Newer on one asked project but older on another: embedded, the stale
	// project is named (the dates are that project's).
	forceStale(t, "2026-10-17T00:00:00Z", "2026-10-29T00:00:00Z", "argo-cd")
	code, out, stderr = runCNCFCLI(t, autoCheckArgs(t, "--format", "json")...)
	if code == ExitIntegrity || out != nowOut ||
		!strings.Contains(stderr, "knowledge source: embedded, local database is older for argo-cd (evidence 2026-10-17 vs 2026-10-29)") {
		t.Fatalf("stale project: %d %q\n%s", code, stderr, out)
	}

	// Same date, different content: a correction, the store is used.
	forceComparison(t, "2026-10-29T00:00:00Z", "2026-10-29T00:00:00Z", false)
	_, out, stderr = runCNCFCLI(t, autoCheckArgs(t, "--format", "json")...)
	if decodeAutoJSON(t, out).Knowledge.Revision != "5" || !strings.Contains(stderr, "a later correction") {
		t.Fatalf("correction: %q\n%s", stderr, out)
	}

	// Newer store, human output.
	forceComparison(t, "2026-11-05T00:00:00Z", "2026-10-29T00:00:00Z", false)
	_, human, _ := runCNCFCLI(t, autoCheckArgs(t)...)
	if !strings.Contains(human, "knowledge source: local-db (revision 5") {
		t.Fatalf("human: %s", human)
	}
}

func TestAutoKnowledgeExpiredStoreFallsBackToEmbedded(t *testing.T) {
	useDefaultStoreHome(t)
	installDefaultStore(t)
	_, nowOut, _ := runCNCFCLI(t, autoCheckArgs(t, "--format", "json", "--now", autoFixedNow)...)
	forceExpired(t)
	code, out, stderr := runCNCFCLI(t, autoCheckArgs(t, "--format", "json")...)
	if out != nowOut || code == ExitIntegrity || !strings.Contains(stderr, "prufyx: warning: knowledge source: embedded, the local database's signed metadata has expired; run `prufyx db update`") {
		t.Fatalf("expired: %d %q\n%s", code, stderr, out)
	}
}

// TestAutoKnowledgeFallbackFailuresStayRefused: only an expired store falls
// back; an expired store of another root, a rollback, a failed root read (for
// instance a concurrent `db update` holding the lock) and a failed comparison
// all exit 3 with a clean message and no report.
func TestAutoKnowledgeFallbackFailuresStayRefused(t *testing.T) {
	refused := func(t *testing.T, want string) {
		t.Helper()
		for _, format := range []string{"human", "json"} {
			code, stdout, stderr := runCNCFCLI(t, autoCheckArgs(t, "--format", format)...)
			if code != ExitIntegrity || stdout != "" || !strings.Contains(stderr, "KNOWLEDGE INTEGRITY FAILURE") || !strings.Contains(stderr, want) || strings.Contains(stderr, "goroutine") {
				t.Fatalf("%s: %d %q %q", format, code, stdout, stderr)
			}
		}
	}
	t.Run("expired and pin mismatch", func(t *testing.T) {
		useDefaultStoreHome(t)
		installDefaultStore(t)
		pinProjects(t, "sha256:"+strings.Repeat("ab", 32))
		forceExpired(t)
		refused(t, "pinned in this build")
	})
	t.Run("rollback", func(t *testing.T) {
		useDefaultStoreHome(t)
		installDefaultStore(t)
		old := autoOpenStore
		autoOpenStore = func(knowledge.SelectionRequest, []string) (knowledge.VerifiedRevision, error) {
			return knowledge.VerifiedRevision{}, knowledge.ErrRollback
		}
		t.Cleanup(func() { autoOpenStore = old })
		refused(t, "rollback")
	})
	t.Run("expired root unreadable or locked", func(t *testing.T) {
		useDefaultStoreHome(t)
		installDefaultStore(t)
		forceExpired(t)
		old := autoExpiredRoot
		autoExpiredRoot = func(string) (string, error) { return "", errors.New("lock timeout") }
		t.Cleanup(func() { autoExpiredRoot = old })
		refused(t, "verification failed")
	})
	t.Run("comparison fails", func(t *testing.T) {
		useDefaultStoreHome(t)
		installDefaultStore(t)
		old := autoCompare
		autoCompare = func(knowledge.VerifiedRevision, []string) (cncfcheck.EmbeddedComparison, error) {
			return cncfcheck.EmbeddedComparison{}, errors.New("compare")
		}
		t.Cleanup(func() { autoCompare = old })
		refused(t, "verification failed")
	})
}
