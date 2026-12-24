// SPDX-License-Identifier: AGPL-3.0-only

package knowledgerelease

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgepublish"
)

// pinnedClientSourceEnv names a directory that holds the source tree of the
// oldest supported client (the commit in cli/knowledge/oldest-supported-client.txt,
// for example from `git archive`). The test builds that client with the release
// version stamp and runs it against signed packages; it is an integration test
// (it compiles three programs) and is skipped when the variable is unset. The
// tree is only read: the control helper is built in a temporary copy.
const pinnedClientSourceEnv = "PRUFYX_PINNED_CLIENT_SRC"

// evidenceHorizon is where shiftEvidence puts the earliest evidence end of a
// fixture pack: after the test clock by more than any lifetime a release or
// a verify applies, inside the 90 day review window both engines enforce.
const evidenceHorizon = 30 * 24 * time.Hour

var evidenceTimeRE = regexp.MustCompile(`"(reviewedAt|validUntil|derivedAt)":(\s*)"([^"]*)"`)

func evidenceTime(t *testing.T, raw []byte) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339, string(raw))
	if err != nil || at.Location() != time.UTC || at.Format(time.RFC3339) != string(raw) {
		t.Fatalf("evidence time %q is not canonical UTC RFC 3339: %v", raw, err)
	}
	return at
}

// shiftEvidence moves every evidence time of a rule pack (reviewedAt,
// validUntil, derivedAt) by one offset, so that the earliest validUntil is
// now+evidenceHorizon. One offset keeps every window length and the order of
// all times, so every check on review windows holds as before; the bytes
// outside the times are unchanged. The fixture then never expires with the
// wall clock: its windows follow the test clock.
func shiftEvidence(t *testing.T, pack []byte, now time.Time) []byte {
	t.Helper()
	var earliest time.Time
	for _, m := range evidenceTimeRE.FindAllSubmatch(pack, -1) {
		if at := evidenceTime(t, m[3]); string(m[1]) == "validUntil" && (earliest.IsZero() || at.Before(earliest)) {
			earliest = at
		}
	}
	if earliest.IsZero() {
		t.Fatal("the pack has no validUntil: the shift would be vacuous")
	}
	offset := now.UTC().Truncate(time.Second).Add(evidenceHorizon).Sub(earliest)
	return evidenceTimeRE.ReplaceAllFunc(pack, func(match []byte) []byte {
		m := evidenceTimeRE.FindSubmatch(match)
		return []byte(`"` + string(m[1]) + `":` + string(m[2]) + `"` + evidenceTime(t, m[3]).Add(offset).Format(time.RFC3339) + `"`)
	})
}

// withListedPackAt is withListedPack over listedPack with its evidence times
// shifted to the test clock now.
func withListedPackAt(t *testing.T, now time.Time, edit func(index cncfcheck.ExternalTarget) cncfcheck.ExternalTarget) {
	t.Helper()
	pack := shiftEvidence(t, listedPack(t), now)
	original := buildPinned
	t.Cleanup(func() { buildPinned = original })
	buildPinned = func(revision string, _ []byte, oldest string) (cncfcheck.ExternalTarget, []cncfcheck.ExternalTarget, cncfcheck.PublishExclusions, error) {
		index, targets, n, err := cncfcheck.BuildExternalTargetsFromPackPinned(pack, revision, oldest)
		if err == nil && edit != nil {
			index = edit(index)
		}
		return index, targets, cncfcheck.PublishExclusions{ListedAttestations: n}, err
	}
}

// pinnedControlMain is written into a temporary copy of the pinned source
// tree as cmd/pinned-control, inside the pinned module, so it may import the
// pinned internal packages. It runs the pinned tree's own release code
// (knowledgerelease.Run, which builds the targets with cncfcheck and signs
// them with knowledgesign and knowledgepublish) at an injected clock: the
// pinned release command reads the wall clock and has no clock option.
const pinnedControlMain = `// SPDX-License-Identifier: AGPL-3.0-only

// Command pinned-control is a test helper. It signs this tree's embedded
// knowledge as a first cncf-projects release at the clock it is given.
package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgerelease"
)

func main() {
	var o knowledgerelease.Options
	now := flag.String("now", "", "release clock, UTC RFC 3339")
	flag.StringVar(&o.Revision, "revision", "", "knowledge revision")
	flag.StringVar(&o.Root, "root", "", "signed root")
	flag.StringVar(&o.RootDigest, "root-digest", "", "root digest")
	flag.StringVar(&o.TargetsKey, "targets-key", "", "targets role key")
	flag.StringVar(&o.SnapshotKey, "snapshot-key", "", "snapshot role key")
	flag.StringVar(&o.TimestampKey, "timestamp-key", "", "timestamp role key")
	flag.StringVar(&o.PassphraseFile, "passphrase-file", "", "key passphrase file")
	flag.StringVar(&o.OutputDir, "output-dir", "", "new output directory")
	flag.Parse()
	at, err := time.Parse(time.RFC3339, *now)
	if err != nil || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "pinned-control: bad arguments")
		os.Exit(2)
	}
	o.Profile, o.FirstRelease, o.Version, o.Now = knowledgerelease.ProfileCNCFProjects, true, 1, at
	if _, err := knowledgerelease.Run(o); err != nil {
		fmt.Fprintln(os.Stderr, "pinned-control:", err)
		os.Exit(1)
	}
}
`

// buildPinnedControl copies the pinned cli module into a temporary
// directory, shifts its embedded rule pack to the test clock now, adds the
// control helper and builds it. The pinned source tree is never written.
func buildPinnedControl(t *testing.T, pinCLI, version, out string, now time.Time) string {
	t.Helper()
	copyCLI := filepath.Join(t.TempDir(), "cli")
	if err := os.CopyFS(copyCLI, os.DirFS(pinCLI)); err != nil {
		t.Fatalf("copy the pinned source: %v", err)
	}
	rules := filepath.Join("internal", "cncfcheck", "data", "rules.json")
	raw, err := os.ReadFile(filepath.Join(pinCLI, rules))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(copyCLI, rules), shiftEvidence(t, raw, now), 0o644); err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(copyCLI, "cmd", "pinned-control")
	if err := os.Mkdir(helper, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(helper, "main.go"), []byte(pinnedControlMain), 0o644); err != nil {
		t.Fatal(err)
	}
	buildClient(t, copyCLI, "pinned-control", version, out)
	return copyCLI
}

func pinFileVersion(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "knowledge", "oldest-supported-client.txt"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[1], "version=") {
		t.Fatalf("pin file %q", raw)
	}
	return strings.TrimPrefix(lines[1], "version=")
}

// buildClient builds program of the Go module whose cli directory is cliDir,
// stamped with version, the way the release and the oldest-client gate stamp it.
func buildClient(t *testing.T, cliDir, program, version, out string) {
	t.Helper()
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false",
		"-ldflags", "-X github.com/prufyx/prufyx/cli/internal/buildidentity.Version="+version, "-o", out, "./cmd/"+program)
	cmd.Dir = cliDir
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build %s %s in %s: %v\n%s", program, version, cliDir, err, output)
	}
}

type clientRun struct {
	code           int
	stdout, stderr string
}

func runVerify(t *testing.T, client, tarPath string, o Options, revision string) clientRun {
	t.Helper()
	raw, err := os.ReadFile(tarPath)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	cmd := exec.Command(client, "db", "verify", tarPath, "--profile", "cncf-projects",
		"--bootstrap-root", o.Root, "--bootstrap-root-digest", o.RootDigest,
		"--expected-package-digest", "sha256:"+hex.EncodeToString(sum[:]), "--expected-revision", revision, "--format", "json")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	run := clientRun{stdout: stdout.String(), stderr: stderr.String()}
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		run.code = exit.ExitCode()
	default:
		t.Fatal(err)
	}
	return run
}

// TestOldestClientRefusesListedFamilyTooNew builds the pinned oldest supported
// client with its release stamp and runs `db verify` on packages signed with
// the same root:
//   - a package that carries the listed family and names the floor: exit 15,
//     "too new", never an integrity failure (exit 3);
//   - the control, a package without the family built and signed by the
//     pinned engine's own release code: exit 0 with VERIFIED;
//   - the same family package read by a client at the floor: exit 0.
//
// The control proves the harness (root, keys, revision and digest
// assertions, package layout) is one the pinned client accepts, so its exit
// 15 on the family package is caused by that package's content. It is built
// by the pinned release code, not this tree's, so that the control does not
// depend on this tree's publisher (a package of this tree is read by the
// pinned client through the base capability mark in its index; the test
// TestOldestClientRefusesListedFamilyTooNewCommunityTargets proves that). It no longer runs the pinned release command: that command packs
// the pinned embedded knowledge as it is and reads the wall clock, so it
// fails for good once that knowledge's evidence has expired. Instead a helper
// built in a temporary copy of the pinned tree runs the same release code
// over the pinned knowledge with every evidence time moved by one offset to
// the test clock (shiftEvidence). The family packages get the same shift, so
// no package of this test expires with this tree's or the pinned data.
//
// It also records what the pinned client does with a family package that does
// not name the floor (the defect the floor closes): a refusal for another cause (engine capability) at best.
func TestOldestClientRefusesListedFamilyTooNew(t *testing.T) {
	src := os.Getenv(pinnedClientSourceEnv)
	if src == "" {
		t.Skipf("integration test: set %s to the source tree of the oldest supported client", pinnedClientSourceEnv)
	}
	pinCLI := filepath.Join(src, "cli")
	if _, err := os.Stat(filepath.Join(pinCLI, "go.mod")); err != nil {
		t.Fatalf("%s=%s holds no cli/go.mod: %v", pinnedClientSourceEnv, src, err)
	}
	pinVersion := pinFileVersion(t)
	// The pinned client checks role expiry against the wall clock, so the
	// test clock is the wall clock; every evidence window follows it.
	now := time.Now().UTC().Truncate(time.Second)
	bin := t.TempDir()
	pinned, pinnedControl, floorClient := filepath.Join(bin, "pinned"), filepath.Join(bin, "pinned-control"), filepath.Join(bin, "at-floor")
	buildClient(t, pinCLI, "prufyx-community", pinVersion, pinned)
	buildPinnedControl(t, pinCLI, pinVersion, pinnedControl, now)
	buildClient(t, filepath.Join("..", "..", ".."), "prufyx-community", cncfcheck.ListedFamilyFloor, floorClient)

	// The family package: signed by this tree's release with the pin at the floor.
	withListedPackAt(t, now, nil)
	o := projectsFixture(t)
	o.Now = now
	o.OldestClient = cncfcheck.ListedFamilyFloor
	if _, err := Run(o); err != nil {
		t.Fatal(err)
	}
	familyTar := filepath.Join(o.OutputDir, "cncf-projects-"+o.Revision+".tar")

	// The control: the pinned engine's own release code over the pinned
	// knowledge shifted to the test clock, same revision, keys and root.
	control := filepath.Join(filepath.Dir(o.OutputDir), "control")
	cmd := exec.Command(pinnedControl, "-now", now.Format(time.RFC3339),
		"-revision", o.Revision, "-root", o.Root, "-root-digest", o.RootDigest,
		"-targets-key", o.TargetsKey, "-snapshot-key", o.SnapshotKey, "-timestamp-key", o.TimestampKey,
		"-passphrase-file", o.PassphraseFile, "-output-dir", control)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the pinned release code: %v\n%s", err, output)
	}
	controlTar := filepath.Join(control, "cncf-projects-"+o.Revision+".tar")

	got := runVerify(t, pinned, familyTar, o, o.Revision)
	t.Logf("pinned %s, family package with the floor: exit %d stderr=%q", pinVersion, got.code, strings.TrimSpace(got.stderr))
	if got.code != 15 || !strings.Contains(got.stderr, "too new") || !strings.Contains(got.stderr, "upgrade prufyx to >= "+cncfcheck.ListedFamilyFloor) {
		t.Fatalf("pinned client on the family package: exit %d, want 15 with too new and the floor; stdout=%q stderr=%q", got.code, got.stdout, got.stderr)
	}
	got = runVerify(t, pinned, controlTar, o, o.Revision)
	t.Logf("pinned %s, control package: exit %d", pinVersion, got.code)
	if got.code != 0 || !json.Valid([]byte(got.stdout)) || !strings.Contains(got.stdout, "VERIFIED") {
		t.Fatalf("pinned client on the control package: exit %d stdout=%q stderr=%q", got.code, got.stdout, got.stderr)
	}
	got = runVerify(t, floorClient, familyTar, o, o.Revision)
	t.Logf("client at the floor %s, family package: exit %d", cncfcheck.ListedFamilyFloor, got.code)
	if got.code != 0 || !strings.Contains(got.stdout, "VERIFIED") {
		t.Fatalf("client at the floor on the family package: exit %d stdout=%q stderr=%q", got.code, got.stdout, got.stderr)
	}

	// The defect: the same family package without the floor. The publish guard
	// refuses to write it, so the guard is lifted for this one build only.
	member := []byte(`,"minClientVersion":"` + cncfcheck.ListedFamilyFloor + `"`)
	dropFloor := func(index cncfcheck.ExternalTarget) cncfcheck.ExternalTarget {
		if !bytes.Contains(index.Bytes, member) {
			t.Fatal("the index does not carry the floor")
		}
		index.Bytes = bytes.Replace(index.Bytes, member, nil, 1)
		return index
	}
	withListedPackAt(t, now, dropFloor)
	bare := projectsFixture(t)
	bare.Now = o.Now
	bare.OldestClient = cncfcheck.ListedFamilyFloor
	// Lifted for this one build only, to record what the pinned client does.
	bare.listedCheck = func([]byte, [][]byte, string) error { return nil }
	restoreFloor := knowledgepublish.SetListedFloorCheckForTest(func([]byte, [][]byte) error { return nil })
	bare.Root, bare.RootDigest, bare.TargetsKey, bare.SnapshotKey, bare.TimestampKey, bare.PassphraseFile = o.Root, o.RootDigest, o.TargetsKey, o.SnapshotKey, o.TimestampKey, o.PassphraseFile
	_, buildErr := Run(bare)
	restoreFloor()
	if buildErr != nil {
		t.Fatalf("build of the package without the floor: %v", buildErr)
	}
	got = runVerify(t, pinned, filepath.Join(bare.OutputDir, "cncf-projects-"+bare.Revision+".tar"), bare, bare.Revision)
	t.Logf("pinned %s, family package WITHOUT the floor: exit %d stderr=%q", pinVersion, got.code, strings.TrimSpace(got.stderr))
	// This package comes from the pack fixture and carries no base capability
	// mark, so the pinned client refuses it on the engine capability (exit 15,
	// a different cause): without the floor the refusal never names the
	// minimum client, and it is never a pass.
	if got.code == 0 || strings.Contains(got.stderr, "upgrade prufyx to >=") {
		t.Fatalf("without the floor the pinned client exited %d with %q", got.code, got.stderr)
	}
}
