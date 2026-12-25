// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/buildidentity"
	"github.com/prufyx/prufyx/cli/internal/knowledge"
	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
	"github.com/prufyx/prufyx/cli/internal/testclock"
)

// What a refusal of a package this build cannot read says about the local
// database must be true in the state the database is in. These tests build each
// state, run the command, and check the words against what scan does there.

const (
	wordsSame        = "nothing was installed, so scan and check use what they used before"
	wordsRefused     = "scan and check that use it are refused (exit 3)"
	wordsUnread      = "this command installed nothing in the local database"
	wordsNoDatabase  = "this command used no local database"
	wordsStatusPoint = "prufyx db status"
)

// unsupportedPackage is a package the pinned root signed that this build cannot
// read: too new (a minimum client version above this build), or built for
// another engine capability.
func unsupportedPackage(t *testing.T, env defaultUpdateEnv, capability bool) []byte {
	t.Helper()
	index, projects, err := buildEmbeddedForOldClient("6")
	if err != nil {
		t.Fatal(err)
	}
	indexRaw := index.Bytes
	if capability {
		foreign := regexp.MustCompile(`"engineCapabilityDigest":"sha256:[0-9a-f]{64}"`)
		indexRaw = foreign.ReplaceAll(indexRaw, []byte(`"engineCapabilityDigest":"sha256:`+strings.Repeat("ab", 32)+`"`))
		indexRaw = regexp.MustCompile(`"baseCapabilityDigest":"sha256:[0-9a-f]{64}"`).ReplaceAll(indexRaw, []byte(`"baseCapabilityDigest":"sha256:`+strings.Repeat("cd", 32)+`"`))
		if bytes.Equal(indexRaw, index.Bytes) {
			t.Fatal("capability digest not found in the index")
		}
	} else {
		indexRaw = append(append([]byte(nil), index.Bytes[:len(index.Bytes)-1]...), []byte(`,"minClientVersion":"v0.3.0"}`)...)
	}
	targets := map[string][]byte{index.Path: indexRaw}
	for _, project := range projects {
		targets[project.Path] = project.Bytes
	}
	raw, err := env.repo.Package(knowledgefixture.ProjectsPackage{Version: 3, Targets: targets})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// storeSnapshot is every file of the store with the digest of its content.
func storeSnapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if d.IsDir() {
			out[rel] = "dir"
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		out[rel] = hex.EncodeToString(sum[:])
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// changedFiles names what differs between two snapshots.
func changedFiles(before, after map[string]string) []string {
	var diff []string
	for k, v := range after {
		if before[k] != v {
			diff = append(diff, k)
		}
	}
	for k := range before {
		if _, ok := after[k]; !ok {
			diff = append(diff, k)
		}
	}
	return diff
}

func pendingMark(t *testing.T, env defaultUpdateEnv, priorState string) string {
	t.Helper()
	root := env.repo.RootDigest
	if !strings.HasPrefix(root, "sha256:") {
		root = "sha256:" + root
	}
	mark := `{"apiVersion":"prufyx.io/knowledge-import-pending/v1",`
	if priorState != "" {
		mark += `"priorTrustStateDigest":"` + priorState + `",`
	}
	mark += `"initialRootDigest":"` + root + `","packageDigest":"sha256:` + strings.Repeat("ab", 32) + `","startedAt":"2026-01-01T00:00:00Z"}` + "\n"
	return mark
}

// buildState brings the default store of env into the named state.
func buildState(t *testing.T, env defaultUpdateEnv, state string) {
	t.Helper()
	if state == "no store" {
		return
	}
	if code, _, stderr := runDefaultUpdate(t, perProjectPackage(t, env.repo, 1, "4")); code != ExitOK {
		t.Fatal(code, stderr)
	}
	switch state {
	case "good":
	case "waiting for a newer package":
		index, projects, err := buildEmbeddedForOldClient("5")
		if err != nil {
			t.Fatal(err)
		}
		targets := map[string][]byte{index.Path: index.Bytes}
		for _, project := range projects {
			targets[project.Path] = project.Bytes
		}
		expired, err := env.repo.Package(knowledgefixture.ProjectsPackage{Version: 2, Targets: targets, Expired: []string{"targets"}})
		if err != nil {
			t.Fatal(err)
		}
		if code, out, _ := runDefaultUpdate(t, expired); code != ExitIntegrity {
			t.Fatalf("expired package: %d %+v", code, out)
		}
		if st, err := knowledge.InspectConstraintsProjects(env.store); err != nil || st.State != "TRUST_ADVANCED" {
			t.Fatalf("state: %+v %v", st, err)
		}
	case "stopped update over a good store":
		st, err := knowledge.InspectConstraintsProjects(env.store)
		if err != nil {
			t.Fatal(err)
		}
		mark := pendingMark(t, env, st.TrustStateDigest)
		if err := os.WriteFile(filepath.Join(env.store, "import-pending.json"), []byte(mark), 0o600); err != nil {
			t.Fatal(err)
		}
		if st, err := knowledge.InspectConstraintsProjects(env.store); err != nil || st.State != "RECOVERY_REQUIRED" || st.TrustSource == "none" {
			t.Fatalf("state: %+v %v", st, err)
		}
	case "stopped first import":
		profile, err := os.ReadFile(filepath.Join(env.store, "profile.json"))
		if err != nil {
			t.Fatal(err)
		}
		floor, err := os.ReadFile(filepath.Join(env.store, "clock-floor.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(env.store); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(env.store, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(env.store, "trust"), 0o700); err != nil {
			t.Fatal(err)
		}
		for name, raw := range map[string][]byte{"profile.json": profile, "clock-floor.json": floor, "import-pending.json": []byte(pendingMark(t, env, ""))} {
			if err := os.WriteFile(filepath.Join(env.store, name), raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if st, err := knowledge.InspectConstraintsProjects(env.store); err != nil || st.State != "RECOVERY_REQUIRED" || st.TrustSource != "none" {
			t.Fatalf("state: %+v %v", st, err)
		}
	default:
		t.Fatal("unknown state", state)
	}
}

func scanOfDefaultStore(t *testing.T) (int, string, string) {
	t.Helper()
	old := autoClock
	autoClock = testclock.Newest
	t.Cleanup(func() { autoClock = old })
	input := filepath.Join(t.TempDir(), "applyset.yaml")
	if err := os.WriteFile(input, []byte(scanCronJob), 0o600); err != nil {
		t.Fatal(err)
	}
	return runScan(t, input, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3", "--distribution", "official_upstream", "--resource-scope-complete", "--target-api-apply-required", "--format", "json")
}

// `db update` of a package this build cannot read, in each state of the default
// database: the words say what is true there, and scan does what they say.
func TestUnsupportedUpdateWordsAreTrueInEveryState(t *testing.T) {
	old := buildidentity.Version
	buildidentity.Version = "v0.1.0-beta.0"
	t.Cleanup(func() { buildidentity.Version = old })
	for _, capability := range []bool{false, true} {
		kind := "too new"
		if capability {
			kind = "capability mismatch"
		}
		for _, state := range []string{"no store", "good", "waiting for a newer package", "stopped update over a good store", "stopped first import"} {
			t.Run(kind+"/"+state, func(t *testing.T) {
				buildidentity.Version = "v0.1.0-beta.0"
				env := newDefaultUpdateEnv(t)
				buildState(t, env, state)
				var before map[string]string
				if state != "no store" {
					before = storeSnapshot(t, env.store)
				}
				code, out, stderr := runDefaultUpdate(t, unsupportedPackage(t, env, capability))
				// Scan runs as the build it is, not as the old one the update imitated.
				buildidentity.Version = old
				if code != ExitKnowledgeTooNew || out.Rejection == nil || out.Rejection.TrustStateAdvanced {
					t.Fatalf("code=%d out=%+v stderr=%s", code, out, stderr)
				}
				got := out.NextAction
				if strings.Contains(got, "stay in use") || strings.Contains(got, "stays in use") {
					t.Fatalf("a false claim about the database: %q", got)
				}
				if !strings.Contains(got, "upgrade prufyx") {
					t.Fatalf("no next step: %q", got)
				}
				refused := state == "stopped update over a good store" || state == "stopped first import"
				if refused {
					want := "this database holds a stopped update"
					if state == "stopped first import" {
						want = "this database holds an unfinished first import"
					}
					for _, w := range []string{want, wordsRefused, "`prufyx db status` says how", "--knowledge=embedded"} {
						if !strings.Contains(got, w) {
							t.Fatalf("missing %q in %q", w, got)
						}
					}
					if strings.Contains(got, wordsSame) {
						t.Fatalf("says scan is unaffected: %q", got)
					}
				} else if !strings.Contains(got, wordsSame) || strings.Contains(got, "refused") {
					t.Fatalf("missing %q in %q", wordsSame, got)
				}
				// Nothing was installed: the store is as it was, except that its
				// clock floor, which only moves forward, may have moved.
				if before != nil {
					for _, name := range changedFiles(before, storeSnapshot(t, env.store)) {
						if name != "clock-floor.json" {
							t.Fatalf("the refusal changed %s", name)
						}
					}
				}
				// What the words say about scan is what scan does.
				scanCode, stdout, scanErr := scanOfDefaultStore(t)
				switch {
				case refused:
					if scanCode != ExitIntegrity || stdout != "" || !strings.Contains(scanErr, "an interrupted import needs recovery") {
						t.Fatalf("scan: %d %q %q", scanCode, stdout, scanErr)
					}
				case state == "no store":
					if !strings.Contains(scanErr, "embedded, no local knowledge database installed") {
						t.Fatalf("scan: %d %q %q (store: %v)", scanCode, stdout, scanErr, storeSnapshot(t, env.store))
					}
				case state == "waiting for a newer package":
					if scanCode == ExitIntegrity || !strings.Contains(scanErr, "knowledge source: embedded") {
						t.Fatalf("scan: %d %q", scanCode, scanErr)
					}
				default:
					if scanCode == ExitIntegrity || !strings.Contains(scanErr, "knowledge source:") {
						t.Fatalf("scan: %d %q", scanCode, scanErr)
					}
				}
			})
		}
	}
}

func runDB(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), args, &stdout, &stderr, "test")
	return code, stdout.String(), stderr.String()
}

// `db verify` and `db import` do not read the default database: they claim
// nothing about it, say what they changed, and point to `db status`.
func TestUnsupportedVerifyAndImportClaimNothingAboutTheDatabase(t *testing.T) {
	old := buildidentity.Version
	buildidentity.Version = "v0.1.0-beta.0"
	t.Cleanup(func() { buildidentity.Version = old })
	for _, capability := range []bool{false, true} {
		kind := "too new"
		if capability {
			kind = "capability mismatch"
		}
		t.Run(kind, func(t *testing.T) {
			env := newDefaultUpdateEnv(t)
			pkg := writeCNCFFile(t, "package.tar", unsupportedPackage(t, env, capability), 0o600)
			root := writeCNCFFile(t, "root.json", env.repo.Root, 0o600)
			code, stdout, stderr := runDB(t, "db", "verify", pkg, "--profile", "cncf-projects", "--bootstrap-root", root, "--bootstrap-root-digest", env.repo.RootDigest)
			text := stdout + stderr
			if code != ExitKnowledgeTooNew || strings.Contains(text, "stay in use") || strings.Contains(text, "current local database") || !strings.Contains(text, wordsNoDatabase) {
				t.Fatalf("verify: %d %q", code, text)
			}
			store := filepath.Join(t.TempDir(), "store")
			code, stdout, stderr = runDB(t, "db", "import", pkg, "--db-root", store, "--profile", "cncf-projects", "--bootstrap-root", root, "--bootstrap-root-digest", env.repo.RootDigest)
			text = stdout + stderr
			if code != ExitKnowledgeTooNew || strings.Contains(text, "stay in use") || strings.Contains(text, "current local database") || !strings.Contains(text, wordsUnread) || !strings.Contains(text, wordsStatusPoint) {
				t.Fatalf("import: %d %q", code, text)
			}
			// "Installed nothing" is true: no revision, trust state or mark.
			for _, name := range []string{"selection.json", "import-pending.json", "trust/current.json"} {
				if _, err := os.Lstat(filepath.Join(store, name)); !os.IsNotExist(err) {
					t.Fatalf("import left %s: %v", name, storeSnapshot(t, store))
				}
			}
			if strings.Contains(text, wordsSame) || strings.Contains(text, "refused (exit 3)") {
				t.Fatalf("import claims something about the database it did not read: %q", text)
			}
		})
	}
}

// The generic error text claims nothing about a database either.
func TestKnowledgeErrorOfAnUnsupportedPackageClaimsNothingAboutTheDatabase(t *testing.T) {
	for name, err := range map[string]error{
		"too new":             knowledge.ErrUnsupportedKnowledge,
		"capability mismatch": errors.Join(knowledge.ErrUnsupportedKnowledge, knowledge.ErrCapabilityMismatch),
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			r := runtime{stdout: &stdout, stderr: &stderr}
			if code := r.knowledgeError("knowledge database status failed", err); code != ExitKnowledgeTooNew {
				t.Fatal(code)
			}
			text := stdout.String() + stderr.String()
			if strings.Contains(text, "stay in use") || strings.Contains(text, "current local database") || !strings.Contains(text, wordsUnread) || !strings.Contains(text, wordsStatusPoint) {
				t.Fatalf("%q", text)
			}
		})
	}
}

// `db status` of a store with a stopped update or first import says that scan
// and check refuse it, and scan does.
func TestStatusOfAStoppedImportSaysScanAndCheckRefuseIt(t *testing.T) {
	for _, state := range []string{"stopped update over a good store", "stopped first import"} {
		t.Run(state, func(t *testing.T) {
			env := newDefaultUpdateEnv(t)
			buildState(t, env, state)
			code, stdout, stderr := runDB(t, "db", "status", "--profile", "cncf-projects")
			if code != ExitUnknown || !strings.Contains(stdout, "knowledge database state: RECOVERY_REQUIRED") {
				t.Fatalf("status: %d %q %q", code, stdout, stderr)
			}
			if !strings.Contains(stdout, "scan and check that use this database are refused") || !strings.Contains(stdout, "--knowledge=embedded") {
				t.Fatalf("status words: %q", stdout)
			}
			if scanCode, _, scanErr := scanOfDefaultStore(t); scanCode != ExitIntegrity || !strings.Contains(scanErr, "an interrupted import needs recovery") {
				t.Fatalf("scan: %d %q", scanCode, scanErr)
			}
		})
	}
}
