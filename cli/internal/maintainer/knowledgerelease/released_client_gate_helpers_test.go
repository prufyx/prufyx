// SPDX-License-Identifier: AGPL-3.0-only

package knowledgerelease

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
)

var releaseVersionRE = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z]+)\.([0-9]+))?$`)

type releaseVersion struct {
	core    [3]int
	preName string // empty for a final release
	preN    int
}

func parseVersion(s string) (releaseVersion, error) {
	m := releaseVersionRE.FindStringSubmatch(s)
	if m == nil {
		return releaseVersion{}, fmt.Errorf("%q is not vMAJOR.MINOR.PATCH[-pre.N]", s)
	}
	var v releaseVersion
	for i := range v.core {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return releaseVersion{}, err
		}
		v.core[i] = n
	}
	if m[4] != "" {
		n, err := strconv.Atoi(m[5])
		if err != nil {
			return releaseVersion{}, err
		}
		v.preName, v.preN = m[4], n
	}
	return v, nil
}

// compareVersions orders two releases: a pre-release is before its release.
func compareVersions(a, b releaseVersion) int {
	if c := slices.Compare(a.core[:], b.core[:]); c != 0 {
		return c
	}
	switch {
	case a.preName == "" && b.preName == "":
		return 0
	case a.preName == "":
		return 1
	case b.preName == "":
		return -1
	}
	if c := strings.Compare(a.preName, b.preName); c != 0 {
		return c
	}
	return a.preN - b.preN
}

// releasedVersions is the pinned oldest supported version and every release
// tagged after it, oldest first. A v tag it cannot place, or a pin without its
// tag, is an error: a release must never drop out of the check unnoticed.
func releasedVersions(pin string, tags []string) ([]string, error) {
	low, err := parseVersion(pin)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(tags, pin) {
		return nil, fmt.Errorf("the tag of the oldest supported client %s is not in this checkout", pin)
	}
	parsed := map[string]releaseVersion{}
	var out []string
	for _, tag := range tags {
		v, err := parseVersion(tag)
		if err != nil {
			return nil, err
		}
		if compareVersions(v, low) >= 0 {
			parsed[tag] = v
			out = append(out, tag)
		}
	}
	slices.SortFunc(out, func(a, b string) int { return compareVersions(parsed[a], parsed[b]) })
	return out, nil
}

func belowVersion(t *testing.T, version, floor string) bool {
	t.Helper()
	v, err := parseVersion(version)
	if err != nil {
		t.Fatal(err)
	}
	f, err := parseVersion(floor)
	if err != nil {
		t.Fatal(err)
	}
	return compareVersions(v, f) < 0
}

type verdictKind int

const (
	// verdictHarness is the zero value: nothing is proven.
	verdictHarness verdictKind = iota
	verdictRefused
	verdictNeedsNewer
	verdictCapability
	verdictAccepted
)

type verdict struct {
	kind   verdictKind
	detail string
}

func verified(r clientRun) bool {
	var receipt struct {
		Status string `json:"status"`
	}
	return r.code == 0 && json.Unmarshal([]byte(r.stdout), &receipt) == nil && receipt.Status == "VERIFIED"
}

func said(r clientRun) string {
	message := strings.TrimSpace(r.stderr)
	if message == "" {
		message = strings.TrimSpace(r.stdout)
	}
	if len(message) > 600 {
		message = message[:600]
	}
	return fmt.Sprintf("exit %d, message %q", r.code, message)
}

// judgeClient reads the answer of one released program. control is its answer
// to a package of its own release code under the same keys and test root.
func judgeClient(control, got clientRun) verdict {
	if !verified(control) {
		return verdict{verdictHarness, "HARNESS, nothing is proven: the program does not accept its own release's package under the test root: " + said(control)}
	}
	switch {
	case verified(got):
		return verdict{verdictAccepted, "accepted: exit 0, VERIFIED"}
	case got.code == 15 && strings.Contains(got.stderr, "upgrade prufyx to >="):
		return verdict{verdictNeedsNewer, "REFUSED, the package needs a newer client: " + said(got)}
	case got.code == 15 && strings.Contains(got.stderr, "KNOWLEDGE CAPABILITY MISMATCH"):
		return verdict{verdictCapability, "REFUSED on the engine capability, the content was not examined: " + said(got)}
	}
	return verdict{verdictRefused, "REFUSED: " + said(got)}
}

// reachesPackage reports whether a change can alter the package or the check:
// data under cli/knowledge, the modules, this workflow, or a file of a package
// the publisher is compiled from. Doubt checks.
func reachesPackage(changed, packageDirs []string) bool {
	if len(packageDirs) == 0 {
		return true
	}
	seen := false
	for _, path := range changed {
		if path == "" {
			continue
		}
		seen = true
		if strings.HasPrefix(path, "cli/knowledge/") || strings.HasPrefix(path, "cli/vendor/") ||
			path == "cli/go.mod" || path == "cli/go.sum" || path == ".github/workflows/ci.yml" {
			return true
		}
		for _, dir := range packageDirs {
			if strings.HasPrefix(path, dir+"/") {
				return true
			}
		}
	}
	return !seen
}

func gitOutput(root string, args ...string) (string, error) {
	out, err := exec.Command("git", append([]string{"-C", root}, args...)...).Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, exit.Stderr)
	}
	return string(out), err
}

// changedSince lists the paths that differ from base; false means unknown.
func changedSince(root, base string) ([]string, bool) {
	if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(base) {
		return nil, false
	}
	out, err := gitOutput(root, "diff", "--no-renames", "--name-only", base, "HEAD")
	if err != nil {
		return nil, false
	}
	return strings.Split(strings.TrimSpace(out), "\n"), true
}

// packageDirs are the repository directories of the packages the publisher is
// compiled from, this package included.
func packageDirs(t *testing.T, root string) []string {
	t.Helper()
	cmd := exec.Command("go", "list", "-deps", "-f", "{{if .Module}}{{if .Module.Main}}{{.Dir}}{{end}}{{end}}", "./internal/maintainer/knowledgerelease/")
	cmd.Dir = filepath.Join(root, "cli")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("list the publisher's packages: %v", err)
	}
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	var dirs []string
	for _, dir := range strings.Fields(string(out)) {
		rel, err := filepath.Rel(real, dir)
		if err != nil {
			t.Fatal(err)
		}
		dirs = append(dirs, filepath.ToSlash(rel))
	}
	return dirs
}

type pin struct{ ref, version string }

func pinFile(t *testing.T) pin {
	t.Helper()
	version := pinFileVersion(t)
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "knowledge", "oldest-supported-client.txt"))
	if err != nil {
		t.Fatal(err)
	}
	first, _, _ := strings.Cut(string(raw), "\n")
	ref, ok := strings.CutPrefix(first, "ref=")
	if !ok || !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(ref) {
		t.Fatalf("pin file ref line %q", first)
	}
	return pin{ref, version}
}

type releasedClient struct {
	version string
	source  string // the cli directory of the released tree, never written
	client  string
}

// buildReleasedClients extracts every release to check from its tag and
// builds its program with the release version stamp.
func buildReleasedClients(t *testing.T, root string, p pin) []releasedClient {
	t.Helper()
	out, err := gitOutput(root, "tag", "-l", "v*")
	if err != nil {
		t.Fatal(err)
	}
	versions, err := releasedVersions(p.version, strings.Fields(out))
	if err != nil {
		t.Fatal(err)
	}
	var releases []releasedClient
	for _, version := range versions {
		commit, err := gitOutput(root, "rev-parse", "--verify", "refs/tags/"+version+"^{commit}")
		if err != nil {
			t.Fatal(err)
		}
		commit = strings.TrimSpace(commit)
		if version == p.version && commit != p.ref {
			t.Fatalf("the tag %s is %s, the pin file names %s", version, commit, p.ref)
		}
		dir := t.TempDir()
		archive := filepath.Join(dir, "source.tar")
		if _, err := gitOutput(root, "archive", "--output", archive, commit); err != nil {
			t.Fatal(err)
		}
		tree := filepath.Join(dir, "tree")
		if err := os.Mkdir(tree, 0o700); err != nil {
			t.Fatal(err)
		}
		if output, err := exec.Command("tar", "-xf", archive, "-C", tree).CombinedOutput(); err != nil {
			t.Fatalf("extract %s: %v\n%s", version, err, output)
		}
		r := releasedClient{version: version, source: filepath.Join(tree, "cli"), client: filepath.Join(dir, "prufyx")}
		buildClient(t, r.source, "prufyx-community", version, r.client)
		releases = append(releases, r)
	}
	return releases
}

const seedEnv = "PRUFYX_SEED_UNKNOWN_COMMUNITY"

// seedSource adds one community project to the knowledge the released code
// signs, when seedEnv is set. It is compiled into a copy of a released tree.
const seedSource = `// SPDX-License-Identifier: AGPL-3.0-only

package knowledgerelease

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"sort"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
)

func init() {
	if os.Getenv("` + seedEnv + `") != "1" {
		return
	}
	original := buildPinned
	buildPinned = func(revision string, previous []byte, oldest string) (cncfcheck.ExternalTarget, []cncfcheck.ExternalTarget, int, error) {
		index, targets, n, err := original(revision, previous, oldest)
		if err != nil {
			return index, targets, n, err
		}
		var doc map[string]json.RawMessage
		var entries []cncfcheck.ExternalIndexEntry
		if err := json.Unmarshal(index.Bytes, &doc); err != nil {
			return index, targets, n, err
		}
		if err := json.Unmarshal(doc["projects"], &entries); err != nil {
			return index, targets, n, err
		}
		for _, entry := range entries {
			if entry.Catalog != cncfcheck.CatalogCommunity {
				continue
			}
			for _, target := range targets {
				if target.Path != entry.TargetPath {
					continue
				}
				entry.Project = "zz-future-operator"
				entry.TargetPath = cncfcheck.ExternalCommunityTargetPrefix + entry.Project + cncfcheck.ExternalProjectTargetSuffix
				entries = append(entries, entry)
				sort.Slice(entries, func(i, j int) bool { return entries[i].Project < entries[j].Project })
				raw, err := json.Marshal(entries)
				if err != nil {
					return index, targets, n, err
				}
				// Splice the list in place: the released parser admits only
				// the canonical member order.
				before := index.Bytes
				if index.Bytes = bytes.Replace(before, doc["projects"], raw, 1); bytes.Equal(before, index.Bytes) {
					return index, targets, n, errors.New("seed: the index did not change")
				}
				return index, append(targets, cncfcheck.ExternalTarget{Path: entry.TargetPath, Bytes: target.Bytes}), n, nil
			}
		}
		return index, targets, n, errors.New("seed: the release lists no community project to copy")
	}
}
`

// loosenForSeed lets the released SIGNING copy write the seeded package: its
// own checks refuse the unknown project, which is the point of the proof. The
// program that judges the package is built from the untouched tree. Each text
// must occur exactly once, else the proof fails.
var loosenForSeed = []struct{ file, old, new string }{
	{"internal/cncfcheck/split.go",
		"} else if !profile.compat || !futureProjectEntryShape(entry) {",
		"} else if !futureProjectEntryShape(entry) {"},
	{"internal/cncfcheck/split.go",
		"if len(match[1]) > 64 || !isCommunitySlug(match[1]) {",
		`if len(match[1]) > 64 || !isCommunitySlug(match[1]) && match[1] != "zz-future-operator" {`},
	{"internal/maintainer/knowledgepublish/knowledgepublish.go",
		"if _, err := cncfcheck.AdmitExternalProjectTarget(index, entry.Project, raw); err != nil {",
		`if _, err := cncfcheck.AdmitExternalProjectTarget(index, entry.Project, raw); err != nil && entry.Project != "zz-future-operator" {`},
}

// signer builds, in a copy of the released tree, the helper that signs that
// release's own knowledge (pinnedControlMain), with the release as the oldest
// client and its evidence times moved to the test clock.
func (r releasedClient) signer(t *testing.T, now time.Time) string {
	t.Helper()
	copyCLI := filepath.Join(t.TempDir(), "cli")
	if err := os.CopyFS(copyCLI, os.DirFS(r.source)); err != nil {
		t.Fatalf("copy %s: %v", r.version, err)
	}
	write := func(name string, raw []byte) {
		path := filepath.Join(copyCLI, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) []byte {
		raw, err := os.ReadFile(filepath.Join(copyCLI, filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	replaceOnce := func(text, old, new, where string) string {
		if n := strings.Count(text, old); n != 1 {
			t.Fatalf("%s of %s holds %q %d times, want once", where, r.version, old, n)
		}
		return strings.Replace(text, old, new, 1)
	}
	const rules = "internal/cncfcheck/data/rules.json"
	write(rules, shiftEvidence(t, read(rules), now))
	const clock = "knowledgerelease.ProfileCNCFProjects, true, 1, at"
	write("cmd/pinned-control/main.go", []byte(replaceOnce(pinnedControlMain, clock, clock+"\n\to.OldestClient = "+strconv.Quote(r.version), "the helper")))
	if belowVersion(t, r.version, cncfcheck.CommunityTargetFloor) {
		write("internal/maintainer/knowledgerelease/zz_seed.go", []byte(seedSource))
		for _, c := range loosenForSeed {
			write(c.file, []byte(replaceOnce(string(read(c.file)), c.old, c.new, c.file)))
		}
	}
	out := filepath.Join(t.TempDir(), "signer")
	buildClient(t, copyCLI, "pinned-control", r.version, out)
	return out
}

// run signs one package with the release's own code (seeded or not) under the
// keys and test root of o, and returns the released program's answer to it.
func (r releasedClient) run(t *testing.T, signer string, o Options, now time.Time, seeded bool) clientRun {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "release")
	cmd := exec.Command(signer, "-now", now.Format(time.RFC3339),
		"-revision", o.Revision, "-root", o.Root, "-root-digest", o.RootDigest,
		"-targets-key", o.TargetsKey, "-snapshot-key", o.SnapshotKey, "-timestamp-key", o.TimestampKey,
		"-passphrase-file", o.PassphraseFile, "-output-dir", dir)
	cmd.Env = os.Environ()
	if seeded {
		cmd.Env = append(cmd.Env, seedEnv+"=1")
	}
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the release code of %s cannot sign its control package (seeded %v); nothing is proven: %v\n%s", r.version, seeded, err, output)
	}
	return runVerify(t, r.client, filepath.Join(dir, "cncf-projects-"+o.Revision+".tar"), o, o.Revision)
}
