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

	"github.com/prufyx/prufyx/cli/internal/buildidentity"
	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgepublish"
)

// pinnedClientSourceEnv names a directory that holds the source tree of the
// oldest supported client (the commit in cli/knowledge/oldest-supported-client.txt,
// for example from `git archive`). The tests build that client with the release
// version stamp and run it against signed packages; they are integration tests
// (they compile several programs) and are skipped when the variable is unset.
// The CI step "Pinned client refuses the listed family as too new" sets it and
// runs them with -v, so a skip shows. The tree is only read: the control
// helper is built in a temporary copy.
const pinnedClientSourceEnv = "PRUFYX_PINNED_CLIENT_SRC"

// releasedClient is a release below the oldest supported client: its commit is
// the one its tag names. The tests read its tree out of the repository history,
// never from the network.
type releasedClient struct{ version, commit string }

// releasedClientsBelowThePin are the releases that no longer count as
// supported: every publication names the oldest supported client as its
// minimum, so these refuse the package, as too new, or before the minimum
// (exit 3) when the table of the release lacks a project of the community
// the package holds. v0.1.0-beta.1 is the one release that predates the
// listed family.
var releasedClientsBelowThePin = []releasedClient{
	{"v0.1.0-beta.1", "6703b7bf4ae53d16a608bf737a1b55c2d5eaf76a"},
	{"v0.1.0-beta.2", "aba49d835a1c25c10a42befd9ec38a033de415b7"},
}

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
	flag.StringVar(&o.OldestClient, "oldest-client", "", "oldest supported client, empty for none")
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

// releasedClientSource extracts the tree of a released client out of the
// history of this checkout into a new private directory and returns it (the
// directory that holds cli/, like PRUFYX_PINNED_CLIENT_SRC). It never skips: a
// history that lacks the commit is a failure with the reason, because the proof
// that an old client refuses a publication would otherwise vanish unseen. The
// CI step checks out the full history with its tags (fetch-depth 0). When the
// tag of the release exists it must name the commit written here.
func releasedClientSource(t *testing.T, c releasedClient) string {
	t.Helper()
	git := func(args ...string) ([]byte, error) { return exec.Command("git", args...).Output() }
	top, err := git("rev-parse", "--show-toplevel")
	if err != nil {
		t.Fatalf("the tree of %s is read from the git history and git is not usable here: %v", c.version, err)
	}
	root := strings.TrimSpace(string(top))
	if _, err := git("-C", root, "cat-file", "-e", c.commit+"^{commit}"); err != nil {
		t.Fatalf("the history of this checkout lacks %s (%s): fetch it in full, with tags (fetch-depth 0): %v", c.version, c.commit, err)
	}
	if out, err := git("-C", root, "rev-parse", "--verify", "--quiet", "refs/tags/"+c.version+"^{commit}"); err == nil && strings.TrimSpace(string(out)) != c.commit {
		t.Fatalf("the tag %s names %s, the test expects %s", c.version, strings.TrimSpace(string(out)), c.commit)
	}
	work := t.TempDir()
	archive := filepath.Join(work, "release.tar")
	if out, err := exec.Command("git", "-C", root, "archive", "--format=tar", "-o", archive, c.commit).CombinedOutput(); err != nil {
		t.Fatalf("git archive %s: %v\n%s", c.commit, err, out)
	}
	dest := filepath.Join(work, "src")
	if err := os.Mkdir(dest, 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("tar", "-x", "-C", dest, "-f", archive).CombinedOutput(); err != nil {
		t.Fatalf("extract %s: %v\n%s", c.version, err, out)
	}
	if _, err := os.Stat(filepath.Join(dest, "cli", "go.mod")); err != nil {
		t.Fatalf("the tree of %s holds no cli/go.mod: %v", c.version, err)
	}
	return dest
}

// communityTableOfTree reads the table of custom resources of a source tree
// (the directory that holds cli/, as releasedClientSource returns) and
// returns, for every slug the table holds, whether it holds it as a project
// of the community. A slug it does not hold reads false. The gate of a
// released client on the keys of the targets role admits the community path
// of a project only when its own table does, so this is what decides whether
// the client reads a package or refuses it before the minimum.
func communityTableOfTree(t *testing.T, src string) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(src, "cli", "internal", "customresources", "table.json"))
	if err != nil {
		t.Fatalf("%s holds no custom-resource table: %v", src, err)
	}
	var table struct {
		Projects []struct {
			Slug    string `json:"slug"`
			Catalog string `json:"catalog"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	held := map[string]bool{}
	for _, p := range table.Projects {
		held[p.Slug] = p.Catalog == cncfcheck.CatalogCommunity
	}
	return held
}

// builtClient is a released client with the package its own release code signs
// (the control: a package that client accepts, so that its refusal of another
// package is caused by that package and not by the harness).
type builtClient struct {
	client     string // the prufyx-community program
	controlTar string
}

// buildReleasedClient builds the client of the source tree src (the directory
// that holds cli/) stamped version, and the tar of the package its own release
// code signs over its own knowledge, shifted to the test clock, with the keys,
// root and revision of o.
func buildReleasedClient(t *testing.T, src, version string, now time.Time, o Options) builtClient {
	t.Helper()
	cli := filepath.Join(src, "cli")
	if _, err := os.Stat(filepath.Join(cli, "go.mod")); err != nil {
		t.Fatalf("%s holds no cli/go.mod: %v", src, err)
	}
	bin := t.TempDir()
	client, helper := filepath.Join(bin, "client"), filepath.Join(bin, "pinned-control")
	buildClient(t, cli, "prufyx-community", version, client)
	buildPinnedControl(t, cli, version, helper, now)
	out := filepath.Join(filepath.Dir(o.OutputDir), "control-"+version)
	args := []string{"-now", now.Format(time.RFC3339),
		"-revision", o.Revision, "-root", o.Root, "-root-digest", o.RootDigest,
		"-targets-key", o.TargetsKey, "-snapshot-key", o.SnapshotKey, "-timestamp-key", o.TimestampKey,
		"-passphrase-file", o.PassphraseFile, "-output-dir", out}
	// A release from the community floor on refuses a release without an oldest
	// client, as the publisher of this tree does; the releases below it do not
	// need one and are run as they were, with none.
	if buildidentity.AtLeast(version, cncfcheck.CommunityTargetFloor) {
		args = append(args, "-oldest-client", version)
	}
	cmd := exec.Command(helper, args...)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the release code of %s: %v\n%s", version, err, output)
	}
	return builtClient{client: client, controlTar: filepath.Join(out, "cncf-projects-"+o.Revision+".tar")}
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

// publicationBaseMark is the base capability member the real publisher writes
// into the index of a publication for version, read from its own output over
// the embedded knowledge.
func publicationBaseMark(t *testing.T, version string) []byte {
	t.Helper()
	index, _, _, err := cncfcheck.BuildEmbeddedExternalTargetsForClient("1", nil, version)
	if err != nil {
		t.Fatalf("the publisher builds no index for %s: %v", version, err)
	}
	mark := regexp.MustCompile(`,"baseCapabilityDigest":"sha256:[0-9a-f]{64}"`).Find(index.Bytes)
	if mark == nil {
		t.Fatal("the publisher's index carries no base capability mark")
	}
	return mark
}

// asPublication gives the index of the family package fixture what every
// publication has and the fixture builder, which is not a publication, does
// not: the base capability mark after the engine capability, and the oldest
// supported client as the minimum in place of the family floor. A client of
// another engine capability reads the package through the mark.
func asPublication(t *testing.T, version string) func(cncfcheck.ExternalTarget) cncfcheck.ExternalTarget {
	t.Helper()
	mark := publicationBaseMark(t, version)
	return func(index cncfcheck.ExternalTarget) cncfcheck.ExternalTarget {
		was := []byte(`,"minClientVersion":"` + cncfcheck.ListedFamilyFloor + `"`)
		entries := []byte(`,"projects":`)
		if !bytes.Contains(index.Bytes, was) || !bytes.Contains(index.Bytes, entries) || bytes.Contains(index.Bytes, []byte(`"baseCapabilityDigest"`)) {
			t.Error("the fixture index is not the expected one: the family floor, a project list and no mark")
			return index
		}
		index.Bytes = bytes.Replace(index.Bytes, entries, append(bytes.Clone(mark), entries...), 1)
		index.Bytes = bytes.Replace(index.Bytes, was, []byte(`,"minClientVersion":"`+version+`"`), 1)
		return index
	}
}

// TestOldestClientRefusesListedFamilyTooNew proves, with real programs, what
// the knowledge feed does to the clients on both sides of the pin. The pin is
// the oldest supported client (cli/knowledge/oldest-supported-client.txt),
// built from PRUFYX_PINNED_CLIENT_SRC; the releases below it are built from
// their own commits out of the history of the checkout. A package of this tree
// carries the listed family and, like every publication, carries the base
// capability mark and names the oldest supported client as its minimum:
//   - the pinned client reads it: exit 0 with VERIFIED (a pinned client that
//     turns the publication away would stop the feed for every supported
//     client);
//   - a client of this tree at the pin version reads it too;
//   - every release below the pin (v0.1.0-beta.1 and v0.1.0-beta.2) refuses
//     it, never with exit 0. The package carries the project of every rule of
//     the pack: when the table of a release holds every project of the
//     community the package holds, it refuses it as too new, exit 15 with
//     "upgrade prufyx to >= <pin>"; when its table lacks one, it refuses it
//     before the minimum, exit 3, and the test logs the names;
//   - the control, the package a client's own release code signs, is accepted
//     by that client (exit 0 with VERIFIED), so the refusals above are caused by
//     the content of the package and not by the root, the keys, the revision
//     or the layout of the harness. It is built by that client's own code and
//     not this tree's. A package of this tree is read by a released client of
//     another engine capability through the base capability mark in its index
//     (TestOldestClientRefusesListedFamilyTooNewCommunityTargets proves the
//     same for the publisher's own package).
//
// The controls and the family packages use evidence times moved to the test
// clock (shiftEvidence), so none of them expires with the wall clock.
//
// It also records what v0.1.0-beta.1, the release that predates the family,
// does with a family package that names no minimum at all (the defect the
// floor closes): a refusal for another cause (engine capability) at best.
//
// Where the old trees come from: git archive of the commits above, out of the
// history that the CI step checks out in full. A missing commit fails the
// test; it never skips. Without PRUFYX_PINNED_CLIENT_SRC the whole test is
// skipped, as before: the step sets it and runs this test with -v.
func TestOldestClientRefusesListedFamilyTooNew(t *testing.T) {
	src := os.Getenv(pinnedClientSourceEnv)
	if src == "" {
		t.Skipf("integration test: set %s to the source tree of the oldest supported client", pinnedClientSourceEnv)
	}
	pinVersion := pinFileVersion(t)
	if !buildidentity.AtLeast(pinVersion, cncfcheck.PublicationClientFloor) {
		t.Fatalf("the oldest supported client %s is below the publication floor %s", pinVersion, cncfcheck.PublicationClientFloor)
	}
	for _, c := range releasedClientsBelowThePin {
		if buildidentity.AtLeast(c.version, pinVersion) {
			t.Fatalf("%s is not below the oldest supported client %s", c.version, pinVersion)
		}
	}
	// The pinned client checks role expiry against the wall clock, so the
	// test clock is the wall clock; every evidence window follows it.
	now := time.Now().UTC().Truncate(time.Second)

	// The family package: signed by this tree's release for the pin, marked
	// and naming the pin as its minimum client, as a publication is.
	withListedPackAt(t, now, asPublication(t, pinVersion))
	o := projectsFixture(t)
	o.Now = now
	o.OldestClient = pinVersion
	if _, err := Run(o); err != nil {
		t.Fatal(err)
	}
	familyTar := filepath.Join(o.OutputDir, "cncf-projects-"+o.Revision+".tar")
	// The projects of the community the family package holds, read from its
	// signed index (the keys of its targets under the community prefix): a
	// released client refuses the package before the check of the minimum when
	// its own table lacks one of them.
	familyIndex, err := cncfcheck.ParseExternalIndex(writtenIndex(t, o))
	if err != nil {
		t.Fatal(err)
	}
	var familyCommunity []string
	for _, entry := range familyIndex.Entries() {
		if entry.Catalog == cncfcheck.CatalogCommunity {
			familyCommunity = append(familyCommunity, entry.Project)
		}
	}

	t.Run("the pinned client accepts the publication", func(t *testing.T) {
		pinned := buildReleasedClient(t, src, pinVersion, now, o)
		got := runVerify(t, pinned.client, familyTar, o, o.Revision)
		t.Logf("pinned %s, family package naming the pin: exit %d stderr=%q", pinVersion, got.code, strings.TrimSpace(got.stderr))
		if got.code != 0 || !json.Valid([]byte(got.stdout)) || !strings.Contains(got.stdout, "VERIFIED") {
			t.Fatalf("pinned client on the family package: exit %d, want 0 with VERIFIED; stdout=%q stderr=%q", got.code, got.stdout, got.stderr)
		}
		got = runVerify(t, pinned.client, pinned.controlTar, o, o.Revision)
		t.Logf("pinned %s, control package: exit %d", pinVersion, got.code)
		if got.code != 0 || !json.Valid([]byte(got.stdout)) || !strings.Contains(got.stdout, "VERIFIED") {
			t.Fatalf("pinned client on the control package: exit %d stdout=%q stderr=%q", got.code, got.stdout, got.stderr)
		}
	})

	t.Run("a client of this tree at the pin version accepts it", func(t *testing.T) {
		atPin := filepath.Join(t.TempDir(), "at-pin")
		buildClient(t, filepath.Join("..", "..", ".."), "prufyx-community", pinVersion, atPin)
		got := runVerify(t, atPin, familyTar, o, o.Revision)
		t.Logf("client of this tree at %s, family package: exit %d", pinVersion, got.code)
		if got.code != 0 || !strings.Contains(got.stdout, "VERIFIED") {
			t.Fatalf("client of this tree at the pin version on the family package: exit %d stdout=%q stderr=%q", got.code, got.stdout, got.stderr)
		}
	})

	for _, released := range releasedClientsBelowThePin {
		released := released
		t.Run("the release below the pin refuses it: "+released.version, func(t *testing.T) {
			tree := releasedClientSource(t, released)
			// The projects of the community the package holds that the table of
			// this release does not hold: its gate on the keys of the targets
			// role fails the package as an integrity failure before the check
			// of the minimum, which stands after every target is downloaded.
			held := communityTableOfTree(t, tree)
			var lacks []string
			for _, project := range familyCommunity {
				if !held[project] {
					lacks = append(lacks, project)
				}
			}
			old := buildReleasedClient(t, tree, released.version, now, o)
			got := runVerify(t, old.client, familyTar, o, o.Revision)
			t.Logf("%s, family package naming %s: exit %d stderr=%q", released.version, pinVersion, got.code, strings.TrimSpace(got.stderr))
			if len(lacks) > 0 {
				t.Logf("%s: the family package holds %v, projects of the community its own table does not hold as such: such a package is refused before the minimum", released.version, lacks)
				// Exit 3 is the refusal before the minimum: it names no minimum.
				// Exit 15 must be the refusal as too new, with the minimum named:
				// any other exit 15 (the capability mismatch, another unsupported
				// reason) is not it. Exit 0 is a fault of the client: it read a
				// project its own table does not hold as such.
				if got.code == 0 {
					t.Fatalf("%s ACCEPTED the family package although its own table lacks %v: exit 0 is a fault of the client, want a refusal; stdout=%q stderr=%q", released.version, lacks, got.stdout, got.stderr)
				}
				if got.code == 3 && strings.Contains(got.stderr, "upgrade prufyx to >=") {
					t.Fatalf("%s on the family package exited 3 and names a minimum: the refusal before the minimum names none; stderr=%q", released.version, got.stderr)
				}
				tooNew := got.code == 15 && strings.Contains(got.stderr, "too new") &&
					strings.Contains(got.stderr, "upgrade prufyx to >= "+pinVersion)
				if got.code != 3 && !tooNew {
					t.Fatalf("%s on the family package, which holds %v that its table lacks: exit %d, want 3 (refused before the minimum, no minimum named) or 15 with too new and the minimum %s; stdout=%q stderr=%q", released.version, lacks, got.code, pinVersion, got.stdout, got.stderr)
				}
			} else if got.code != 15 || !strings.Contains(got.stderr, "too new") || !strings.Contains(got.stderr, "upgrade prufyx to >= "+pinVersion) {
				t.Fatalf("%s on the family package: exit %d, want 15 with too new and the minimum %s; stdout=%q stderr=%q", released.version, got.code, pinVersion, got.stdout, got.stderr)
			}
			got = runVerify(t, old.client, old.controlTar, o, o.Revision)
			t.Logf("%s, control package: exit %d", released.version, got.code)
			if got.code != 0 || !json.Valid([]byte(got.stdout)) || !strings.Contains(got.stdout, "VERIFIED") {
				t.Fatalf("%s on its own control package: exit %d stdout=%q stderr=%q", released.version, got.code, got.stdout, got.stderr)
			}
			if released.version != "v0.1.0-beta.1" {
				return
			}

			// The defect: the same family package without any minimum, read by
			// the release that predates the family. The publish guard refuses to
			// write it, so the guard is lifted for this one build only.
			member := []byte(`,"minClientVersion":"` + cncfcheck.ListedFamilyFloor + `"`)
			dropFloor := func(index cncfcheck.ExternalTarget) cncfcheck.ExternalTarget {
				if !bytes.Contains(index.Bytes, member) {
					t.Error("the index does not carry the floor")
					return index
				}
				index.Bytes = bytes.Replace(index.Bytes, member, nil, 1)
				return index
			}
			withListedPackAt(t, now, dropFloor)
			bare := projectsFixture(t)
			bare.Now = o.Now
			bare.OldestClient = cncfcheck.ListedFamilyFloor
			// Lifted for this one build only, to record what the old client does.
			bare.listedCheck = func([]byte, [][]byte, string) error { return nil }
			restoreFloor := knowledgepublish.SetListedFloorCheckForTest(func([]byte, [][]byte) error { return nil })
			bare.Root, bare.RootDigest, bare.TargetsKey, bare.SnapshotKey, bare.TimestampKey, bare.PassphraseFile = o.Root, o.RootDigest, o.TargetsKey, o.SnapshotKey, o.TimestampKey, o.PassphraseFile
			_, buildErr := Run(bare)
			restoreFloor()
			if buildErr != nil {
				t.Fatalf("build of the package without the minimum: %v", buildErr)
			}
			got = runVerify(t, old.client, filepath.Join(bare.OutputDir, "cncf-projects-"+bare.Revision+".tar"), bare, bare.Revision)
			t.Logf("%s, family package WITHOUT a minimum: exit %d stderr=%q", released.version, got.code, strings.TrimSpace(got.stderr))
			// This package comes from the pack fixture and carries no base capability
			// mark, so the old client refuses it on the engine capability (exit 15,
			// a different cause): without a minimum the refusal never names one, and
			// it is never a pass.
			if got.code == 0 || strings.Contains(got.stderr, "upgrade prufyx to >=") {
				t.Fatalf("without a minimum %s exited %d with %q", released.version, got.code, got.stderr)
			}
		})
	}
}
