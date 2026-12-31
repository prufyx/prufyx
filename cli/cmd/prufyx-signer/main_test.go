// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/tufrole"
	"github.com/secure-systems-lab/go-securesystemslib/encrypted"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"
)

// Every key here is made by the test, in memory, and thrown away with it.
const testPassphrase = "throwaway signer test passphrase"

type testKey struct {
	private ed25519.PrivateKey
	// value is what the publishing secret holds: the file without its last
	// newline.
	value string
}

var (
	keyOnce sync.Once
	keySet  map[string]testKey
	keyErr  error
)

func testKeys(t *testing.T) map[string]testKey {
	t.Helper()
	keyOnce.Do(func() {
		keySet = map[string]testKey{}
		for _, name := range []string{"root", "targets", "snapshot", "timestamp", "stranger"} {
			_, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				keyErr = err
				return
			}
			der, err := x509.MarshalPKCS8PrivateKey(private)
			if err != nil {
				keyErr = err
				return
			}
			sealed, err := encrypted.Encrypt(der, []byte(testPassphrase))
			if err != nil {
				keyErr = err
				return
			}
			value := pem.EncodeToMemory(&pem.Block{Type: tufrole.EncryptedPEMType, Bytes: sealed})
			keySet[name] = testKey{private: private, value: strings.TrimSuffix(string(value), "\n")}
		}
	})
	if keyErr != nil {
		t.Fatal(keyErr)
	}
	return keySet
}

func testRoot(t *testing.T, expires time.Time, change func(*metadata.Metadata[metadata.RootType])) []byte {
	t.Helper()
	keys := testKeys(t)
	root := metadata.Root(expires.UTC().Truncate(time.Second))
	for _, role := range []string{"root", "targets", "snapshot", "timestamp"} {
		key, err := metadata.KeyFromPublicKey(keys[role].private.Public())
		if err != nil {
			t.Fatal(err)
		}
		if err := root.Signed.AddKey(key, role); err != nil {
			t.Fatal(err)
		}
	}
	if change != nil {
		change(root)
	}
	signer, err := signature.LoadED25519Signer(keys["root"].private)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := root.Sign(signer); err != nil {
		t.Fatal(err)
	}
	raw, err := root.ToBytes(false)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// world is one run of the signer: what is written to disk, the flags and the
// environment.
type world struct {
	t     *testing.T
	base  string
	now   time.Time
	doc   index
	files map[string][]byte // project files by target path
	raw   []byte            // the index bytes, when the case sets them
	root  []byte
	flags map[string]string
	env   map[string]string
	read  []string // environment variables the signer asked for
}

const testNumber = "200"

func newWorld(t *testing.T) *world {
	t.Helper()
	base := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	keys := testKeys(t)
	w := &world{
		t: t, base: base, now: now, files: map[string][]byte{},
		root: testRoot(t, now.Add(300*24*time.Hour), nil),
		doc: index{Schema: "prufyx.io/cncf-knowledge-index/v3", Revision: testNumber, Purpose: "operator_provided",
			EngineCapabilityDigest: tufrole.Digest([]byte("capability")), Projects: []indexEntry{}},
		env: map[string]string{
			"TARGETS_KEY": keys["targets"].value, "SNAPSHOT_KEY": keys["snapshot"].value,
			"TIMESTAMP_KEY": keys["timestamp"].value, "PASSPHRASE": testPassphrase,
		},
		flags: map[string]string{
			"targets-dir": filepath.Join(base, "targets"), "root": filepath.Join(base, "root.json"),
			"number": testNumber, "run-attempt": "1",
			"expires": now.Add(10 * 24 * time.Hour).Format(time.RFC3339), "output-dir": filepath.Join(base, "out"),
		},
	}
	w.flags["root-digest"] = tufrole.Digest(w.root)
	w.add("alpha", "knowledge/cncf/projects/alpha.v1.json", "", []byte(`{"project":"alpha"}`))
	w.add("beta", "knowledge/community/projects/beta.v1.json", "community", []byte(`{"project":"beta"}`))
	return w
}

func (w *world) add(project, path, catalog string, raw []byte) {
	w.files[path] = raw
	w.doc.Projects = append(w.doc.Projects, indexEntry{
		Project: project, TargetPath: path, Catalog: catalog, Revision: testNumber, Length: int64(len(raw)),
		Digest: tufrole.Digest(raw), RuleDigest: tufrole.Digest([]byte(project)),
		EvidenceExpiresAt: w.now.Add(90 * 24 * time.Hour).Format(time.RFC3339),
	})
}

// setFile replaces the bytes of the first project and keeps the index true.
func (w *world) setFile(i int, raw []byte) {
	entry := &w.doc.Projects[i]
	w.files[entry.TargetPath] = raw
	entry.Length, entry.Digest = int64(len(raw)), tufrole.Digest(raw)
}

func (w *world) indexBytes() []byte {
	raw, err := json.Marshal(w.doc)
	if err != nil {
		w.t.Fatal(err)
	}
	return raw
}

func (w *world) path(name string) string {
	return filepath.Join(w.flags["targets-dir"], filepath.FromSlash(name))
}

func (w *world) put(path string, raw []byte) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		w.t.Fatal(err)
	}
}

// materialize writes the root and the targets directory.
func (w *world) materialize() {
	w.put(filepath.Join(w.base, "root.json"), w.root)
	raw := w.raw
	if raw == nil {
		raw = w.indexBytes()
	}
	targets := filepath.Join(w.base, "targets")
	w.put(filepath.Join(targets, filepath.FromSlash(indexPath)), raw)
	for name, file := range w.files {
		w.put(filepath.Join(targets, filepath.FromSlash(name)), file)
	}
}

func (w *world) args() []string {
	names := make([]string, 0, len(w.flags))
	for name := range w.flags {
		names = append(names, name)
	}
	sort.Strings(names)
	args := []string{}
	for _, name := range names {
		args = append(args, "--"+name, w.flags[name])
	}
	return args
}

func (w *world) run(args []string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, func(name string) string {
		w.read = append(w.read, name)
		return w.env[name]
	}, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func (w *world) noSecrets(output string) {
	w.t.Helper()
	keys := testKeys(w.t)
	for _, secret := range []string{testPassphrase, strings.Split(keys["targets"].value, "\n")[1]} {
		if strings.Contains(output, secret) {
			w.t.Fatal("output holds key material")
		}
	}
}

// accept runs the signer, expects success and reads the result back the way a
// client does.
func (w *world) accept() (*trustedmetadata.TrustedMetadata, string) {
	w.t.Helper()
	code, stdout, stderr := w.run(w.args())
	if code != 0 {
		w.t.Fatalf("refused: %s", stderr)
	}
	w.noSecrets(stdout + stderr)
	out := w.flags["output-dir"]
	entries, err := os.ReadDir(out)
	if err != nil {
		w.t.Fatal(err)
	}
	names := []string{}
	for _, e := range entries {
		names = append(names, e.Name())
	}
	number := w.flags["number"]
	if got, want := strings.Join(names, " "), number+".snapshot.json "+number+".targets.json timestamp.json"; got != want {
		w.t.Fatalf("output holds %q, want %q", got, want)
	}
	read := func(name string) []byte {
		raw, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			w.t.Fatal(err)
		}
		return raw
	}
	trusted, err := trustedmetadata.New(w.root)
	if err != nil {
		w.t.Fatal(err)
	}
	if _, err := trusted.UpdateTimestamp(read("timestamp.json")); err != nil {
		w.t.Fatal(err)
	}
	if _, err := trusted.UpdateSnapshot(read(number+".snapshot.json"), false); err != nil {
		w.t.Fatal(err)
	}
	if _, err := trusted.UpdateTargets(read(number + ".targets.json")); err != nil {
		w.t.Fatal(err)
	}
	return trusted, stdout
}

func TestSignsTheTargetFiles(t *testing.T) {
	w := newWorld(t)
	// A project that did not change keeps a lower revision.
	w.doc.Projects[0].Revision = "7"
	w.materialize()
	trusted, stdout := w.accept()
	asked, _ := time.Parse(time.RFC3339, w.flags["expires"])
	targets := trusted.Targets["targets"].Signed
	for _, got := range []time.Time{targets.Expires, trusted.Snapshot.Signed.Expires, trusted.Timestamp.Signed.Expires} {
		if !got.Equal(asked) {
			t.Fatalf("expires %s, want %s", got, asked)
		}
	}
	for _, got := range []int64{targets.Version, trusted.Snapshot.Signed.Version, trusted.Timestamp.Signed.Version} {
		if got != 200 {
			t.Fatalf("version %d", got)
		}
	}
	if len(targets.Targets) != 3 || targets.Targets[indexPath] == nil {
		t.Fatalf("targets %v", targets.Targets)
	}
	for name, raw := range w.files {
		if targets.Targets[name] == nil || targets.Targets[name].VerifyLengthHashes(raw) != nil {
			t.Fatalf("target %s does not match", name)
		}
	}
	var got receipt
	if err := json.Unmarshal([]byte(stdout), &got); err != nil || got.Number != 200 || got.Projects != 2 || got.Expires != w.flags["expires"] || got.Index != tufrole.Digest(w.indexBytes()) {
		t.Fatalf("receipt %s", stdout)
	}
}

func TestExpiryIsBounded(t *testing.T) {
	t.Run("fourteen days", func(t *testing.T) {
		w := newWorld(t)
		w.flags["expires"] = w.now.Add(40 * 24 * time.Hour).Format(time.RFC3339)
		w.materialize()
		before := time.Now().UTC().Truncate(time.Second)
		trusted, _ := w.accept()
		after := time.Now().UTC()
		got := trusted.Timestamp.Signed.Expires
		if got.Before(before.Add(lifetime)) || got.After(after.Add(lifetime)) {
			t.Fatalf("expires %s", got)
		}
	})
	t.Run("evidence", func(t *testing.T) {
		w := newWorld(t)
		evidence := w.now.Add(3 * 24 * time.Hour)
		w.doc.Projects[1].EvidenceExpiresAt = evidence.Format(time.RFC3339)
		w.materialize()
		trusted, _ := w.accept()
		if !trusted.Targets["targets"].Signed.Expires.Equal(evidence) || !trusted.Timestamp.Signed.Expires.Equal(evidence) {
			t.Fatalf("expires %s, want %s", trusted.Timestamp.Signed.Expires, evidence)
		}
	})
}

// The largest index the signer admits, with the longest names, stays inside what
// clients accept for the metadata.
func TestSignsTheMostProjects(t *testing.T) {
	w := newWorld(t)
	w.doc.Projects, w.files = []indexEntry{}, map[string][]byte{}
	for i := range maxProjects {
		slug := fmt.Sprintf("p%063d", i)
		w.add(slug, "knowledge/community/projects/"+slug+".v1.json", "community", []byte("{}"))
	}
	w.materialize()
	w.accept()
}

func TestMetadataSizeBounds(t *testing.T) {
	if maxTargetsMetadata != 262144 || maxSnapshotMetadata != 262144 || maxTimestampMetadata != 65536 {
		t.Fatal("the bounds are not what clients accept")
	}
	if within("x", make([]byte, 8), 8) != nil || within("x", make([]byte, 9), 8) == nil {
		t.Fatal("the bound is not held")
	}
}

type refusal struct {
	name string
	want string
	// before changes the inputs, after changes what is on disk.
	before, after func(*world)
}

// refuse runs every case and holds it to its own reason, with nothing written.
// keysUnread says that the refusal comes before any secret is asked for.
func refuse(t *testing.T, keysUnread bool, cases []refusal) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			if c.before != nil {
				c.before(w)
			}
			w.materialize()
			if c.after != nil {
				c.after(w)
			}
			code, stdout, stderr := w.run(w.args())
			if code != 2 || stdout != "" || !strings.Contains(stderr, c.want) {
				t.Fatalf("code %d stdout %q stderr %q, want %q", code, stdout, stderr, c.want)
			}
			w.noSecrets(stderr)
			if _, err := os.Lstat(filepath.Join(w.base, "out")); !os.IsNotExist(err) {
				t.Fatal("something was written")
			}
			if keysUnread && len(w.read) != 0 {
				t.Fatalf("secrets were asked for: %v", w.read)
			}
		})
	}
}

func flagIs(name, value string) func(*world) { return func(w *world) { w.flags[name] = value } }
func envIs(name, value string) func(*world)  { return func(w *world) { w.env[name] = value } }

func (w *world) must(err error) {
	if err != nil {
		w.t.Fatal(err)
	}
}

func after(d time.Duration) string { return time.Now().UTC().Add(d).Format(time.RFC3339) }

func TestRefusesTheRun(t *testing.T) {
	refuse(t, true, []refusal{
		{name: "no run attempt", want: "run attempt is not 1", before: flagIs("run-attempt", "")},
		{name: "second attempt", want: "run attempt is not 1", before: flagIs("run-attempt", "2")},
		{name: "no number", want: "not a positive integer", before: flagIs("number", "")},
		{name: "number with a zero", want: "not a positive integer", before: flagIs("number", "0200")},
		{name: "signed number", want: "not a positive integer", before: flagIs("number", "+200")},
		{name: "number too high", want: "out of range", before: flagIs("number", "2147483648")},
		{name: "number below the floor", want: "below the floor 141", before: flagIs("number", "140")},
		{name: "empty expiry", want: "is empty", before: flagIs("expires", "")},
		{name: "unreadable expiry", want: "not an exact UTC", before: flagIs("expires", "tomorrow")},
		{name: "expiry with an offset", want: "not an exact UTC", before: flagIs("expires", "2999-01-01T00:00:00+01:00")},
		{name: "past expiry", want: "in the past", before: flagIs("expires", after(-time.Hour))},
		{name: "expiry within a day", want: "less than a day away", before: flagIs("expires", after(23*time.Hour))},
		{name: "relative targets", want: "absolute paths", before: flagIs("targets-dir", "targets")},
		{name: "relative root", want: "absolute paths", before: func(w *world) { w.flags["root"] = "root.json" }},
		{name: "relative output", want: "absolute paths", before: flagIs("output-dir", "out-relative")},
	})
}

func TestRefusesTheRoot(t *testing.T) {
	pin := func(w *world) { w.flags["root-digest"] = tufrole.Digest(w.root) }
	refuse(t, true, []refusal{
		{name: "another digest", want: "root identity", before: flagIs("root-digest", tufrole.Digest([]byte("x")))},
		{name: "no digest", want: "root identity", before: flagIs("root-digest", "")},
		{name: "not canonical", want: "root canonical", before: func(w *world) { w.root = append(w.root, '\n'); pin(w) }},
		{name: "not a root", want: "root policy", before: func(w *world) { w.root = []byte("{}"); pin(w) }},
		{name: "policy", want: "root policy", before: func(w *world) {
			w.root = testRoot(w.t, w.now.Add(time.Hour*240), func(r *metadata.Metadata[metadata.RootType]) { r.Signed.ConsistentSnapshot = false })
			pin(w)
		}},
		{name: "expired", want: "the root has expired", before: func(w *world) { w.root = testRoot(w.t, w.now.Add(-time.Hour), nil); pin(w) }},
		{name: "too large", want: "at most 128 KiB", before: func(w *world) { w.root = bytes.Repeat([]byte(" "), tufrole.MaxRootBytes+1); pin(w) }},
		{name: "a link", want: "not a regular file", after: func(w *world) {
			w.must(os.Rename(w.flags["root"], w.flags["root"]+".real"))
			w.must(os.Symlink(w.flags["root"]+".real", w.flags["root"]))
		}},
		{name: "absent", want: "not a regular file", after: func(w *world) { w.must(os.Remove(w.flags["root"])) }},
	})
}

func TestRefusesTheDirectory(t *testing.T) {
	const alpha = "knowledge/cncf/projects/alpha.v1.json"
	extra := func(name string) func(*world) {
		return func(w *world) { w.put(w.path(name), []byte("{}")) }
	}
	refuse(t, true, []refusal{
		{name: "absent", want: "not a directory", after: func(w *world) { w.must(os.RemoveAll(w.path("."))) }},
		{name: "a link", want: "not a directory", after: func(w *world) {
			w.must(os.Rename(w.path("."), w.path(".")+".real"))
			w.must(os.Symlink(w.path(".")+".real", w.path(".")))
		}},
		{name: "a second entry at the top", want: "more than 1 entries", after: extra("README")},
		{name: "a file for knowledge", want: "exactly the directory knowledge", after: func(w *world) {
			w.must(os.RemoveAll(w.path("knowledge")))
			w.put(w.path("knowledge"), []byte("{}"))
		}},
		{name: "another catalog", want: "more than 2 entries", after: extra("knowledge/other/x.json")},
		{name: "an unknown catalog", want: `unexpected entry "knowledge/other"`, before: func(w *world) {
			w.doc.Projects, w.files = w.doc.Projects[:1], map[string][]byte{alpha: w.files[alpha]}
		}, after: extra("knowledge/other/x.json")},
		{name: "a file beside the index", want: `unexpected entry "knowledge/cncf/extra.json"`, after: func(w *world) {
			w.must(os.RemoveAll(w.path("knowledge/cncf/projects")))
			w.put(w.path("knowledge/cncf/extra.json"), []byte("{}"))
		}},
		{name: "a community index", want: `unexpected entry "knowledge/community/index.v1.json"`, after: extra("knowledge/community/index.v1.json")},
		{name: "a bad project name", want: "not a project target path", after: extra("knowledge/cncf/projects/Bad.v1.json")},
		{name: "another suffix", want: "not a project target path", after: extra("knowledge/cncf/projects/alpha.json")},
		{name: "a long name", want: "not a project target path", after: extra("knowledge/cncf/projects/" + strings.Repeat("a", 65) + ".v1.json")},
		{name: "a linked project", want: "not a regular file", after: func(w *world) {
			w.must(os.Remove(w.path(alpha)))
			w.must(os.Symlink(w.flags["root"], w.path(alpha)))
		}},
		{name: "a directory for a project", want: "not a regular file", after: func(w *world) {
			w.must(os.Remove(w.path(alpha)))
			w.must(os.Mkdir(w.path(alpha), 0o700))
		}},
		{name: "a linked index", want: "not a regular file", after: func(w *world) {
			w.must(os.Remove(w.path(indexPath)))
			w.must(os.Symlink(w.flags["root"], w.path(indexPath)))
		}},
		{name: "no index", want: "the index is missing", after: func(w *world) { w.must(os.Remove(w.path(indexPath))) }},
		{name: "an empty file", want: "empty or larger than 1 MiB", before: func(w *world) { w.setFile(0, []byte{}) }},
		{name: "a file over 1 MiB", want: "empty or larger than 1 MiB", before: func(w *world) { w.setFile(0, bytes.Repeat([]byte("a"), maxTargetBytes+1)) }},
		{name: "over 7 MiB in all", want: "larger than 7 MiB", before: func(w *world) {
			for i := range 7 {
				slug := fmt.Sprintf("z%d", i)
				w.add(slug, "knowledge/cncf/projects/"+slug+".v1.json", "", bytes.Repeat([]byte("a"), maxTargetBytes))
			}
		}},
		{name: "too many in one directory", want: "more than 1024 entries", before: func(w *world) {
			for i := range maxProjects + 1 {
				w.files[fmt.Sprintf("knowledge/cncf/projects/q%d.v1.json", i)] = []byte("{}")
			}
		}},
		{name: "too many in two directories", want: "more than 1024 project targets", before: func(w *world) {
			for i := range 600 {
				w.files[fmt.Sprintf("knowledge/cncf/projects/q%d.v1.json", i)] = []byte("{}")
				w.files[fmt.Sprintf("knowledge/community/projects/r%d.v1.json", i)] = []byte("{}")
			}
		}},
		{name: "a listed file is gone", want: "differ from the index", after: func(w *world) { w.must(os.Remove(w.path(alpha))) }},
		{name: "a file that is not listed", want: "differ from the index", after: extra("knowledge/cncf/projects/gamma.v1.json")},
		{name: "another file for a listed one", want: "no file for it", after: func(w *world) {
			w.must(os.Rename(w.path(alpha), w.path("knowledge/cncf/projects/gamma.v1.json")))
		}},
		{name: "other bytes", want: "length or digest differs", after: func(w *world) { w.put(w.path(alpha), []byte(`{"project":"ALPHA"}`)) }},
		{name: "another length", want: "length or digest differs", before: func(w *world) { w.doc.Projects[0].Length++ }},
	})
}

func TestRefusesTheIndex(t *testing.T) {
	entry := func(change func(*indexEntry)) func(*world) {
		return func(w *world) { change(&w.doc.Projects[0]) }
	}
	rawIs := func(change func([]byte) []byte) func(*world) {
		return func(w *world) { w.raw = change(w.indexBytes()) }
	}
	replace := func(old, new string) func(*world) {
		return rawIs(func(raw []byte) []byte { return bytes.Replace(raw, []byte(old), []byte(new), 1) })
	}
	refuse(t, true, []refusal{
		{name: "not JSON", want: "does not parse", before: rawIs(func([]byte) []byte { return []byte("index") })},
		{name: "an unknown field", want: "does not parse", before: replace(`{"schema"`, `{"extra":1,"schema"`)},
		{name: "a repeated key", want: "not in canonical form", before: replace(`{"schema"`, `{"revision":"2147483647","schema"`)},
		{name: "a key spelled differently", want: "not in canonical form", before: replace(`"revision"`, `"Revision"`)},
		{name: "a trailing byte", want: "not in canonical form", before: rawIs(func(raw []byte) []byte { return append(raw, '\n') })},
		{name: "an unknown schema", want: "unknown index schema", before: func(w *world) { w.doc.Schema = "prufyx.io/cncf-knowledge-index/v4" }},
		{name: "test data", want: "not for publication", before: func(w *world) { w.doc.Purpose = "synthetic_test_only" }},
		{name: "revision below", want: "index revision is not 200", before: func(w *world) { w.doc.Revision = "199" }},
		{name: "revision above", want: "index revision is not 200", before: func(w *world) { w.doc.Revision = "201" }},
		{name: "no project", want: "1 to 1024 projects", before: func(w *world) { w.doc.Projects, w.files = []indexEntry{}, map[string][]byte{} }},
		{name: "unsorted", want: "not sorted and unique", before: func(w *world) {
			w.doc.Projects[0], w.doc.Projects[1] = w.doc.Projects[1], w.doc.Projects[0]
		}},
		{name: "a repeated project", want: "not sorted and unique", before: func(w *world) {
			w.doc.Projects[1] = w.doc.Projects[0]
			delete(w.files, "knowledge/community/projects/beta.v1.json")
			w.files["knowledge/cncf/projects/gamma.v1.json"] = []byte("{}")
		}},
		{name: "another project", want: "disagree", before: entry(func(e *indexEntry) { e.Project = "aardvark" })},
		{name: "another catalog", want: "disagree", before: entry(func(e *indexEntry) { e.Catalog = "community" })},
		{name: "another path", want: "disagree", before: entry(func(e *indexEntry) { e.TargetPath = "knowledge/cncf/index.v1.json" })},
		{name: "project revision above", want: "revision is above 200", before: entry(func(e *indexEntry) { e.Revision = "201" })},
		{name: "project revision zero", want: "not a positive integer", before: entry(func(e *indexEntry) { e.Revision = "0" })},
		{name: "project revision with a zero", want: "not a positive integer", before: entry(func(e *indexEntry) { e.Revision = "0200" })},
		{name: "project revision out of range", want: "not a positive integer", before: entry(func(e *indexEntry) { e.Revision = "2147483648" })},
		{name: "another digest", want: "length or digest differs", before: entry(func(e *indexEntry) { e.Digest = tufrole.Digest([]byte("x")) })},
		{name: "unreadable evidence", want: "unreadable evidence expiry", before: entry(func(e *indexEntry) { e.EvidenceExpiresAt = "soon" })},
		{name: "evidence within a day", want: "evidence expires within a day", before: func(w *world) {
			w.doc.Projects[0].EvidenceExpiresAt = after(12 * time.Hour)
		}},
	})
}

func TestRefusesTheKeys(t *testing.T) {
	keys := testKeys(t)
	cases := []refusal{
		{name: "no passphrase", want: "PASSPHRASE is empty", before: envIs("PASSPHRASE", "")},
		{name: "short passphrase", want: "PASSPHRASE is empty or not", before: envIs("PASSPHRASE", "short")},
		{name: "wrong passphrase", want: "TARGETS_KEY cannot be opened", before: envIs("PASSPHRASE", "another passphrase of length")},
		{name: "not a key of the root", want: "TARGETS_KEY is not a key of the targets role", before: envIs("TARGETS_KEY", keys["stranger"].value)},
		{name: "the root key", want: "TIMESTAMP_KEY is not a key of the timestamp role", before: envIs("TIMESTAMP_KEY", keys["root"].value)},
		{name: "swapped", want: "TARGETS_KEY is not a key of the targets role", before: func(w *world) {
			w.env["TARGETS_KEY"], w.env["SNAPSHOT_KEY"] = w.env["SNAPSHOT_KEY"], w.env["TARGETS_KEY"]
		}},
		{name: "a threshold of two", want: "targets signature does not verify", before: func(w *world) {
			w.root = testRoot(w.t, w.now.Add(240*time.Hour), func(r *metadata.Metadata[metadata.RootType]) {
				key, err := metadata.KeyFromPublicKey(keys["stranger"].private.Public())
				w.must(err)
				w.must(r.Signed.AddKey(key, "targets"))
				r.Signed.Roles["targets"].Threshold = 2
			})
			w.flags["root-digest"] = tufrole.Digest(w.root)
		}},
	}
	for _, name := range []string{"TARGETS_KEY", "SNAPSHOT_KEY", "TIMESTAMP_KEY"} {
		cases = append(cases,
			refusal{name: "no " + name, want: name + " is empty", before: envIs(name, "")},
			refusal{name: "large " + name, want: name + " is empty or too large", before: envIs(name, strings.Repeat("a", tufrole.MaxKeyBytes))},
			refusal{name: "garbage " + name, want: name + " cannot be opened", before: envIs(name, "not a key")},
		)
	}
	cases = append(cases, refusal{name: "a second newline", want: "TARGETS_KEY cannot be opened", before: envIs("TARGETS_KEY", keys["targets"].value+"\n")})
	refuse(t, false, cases)
}

func TestKeepsAnExistingOutput(t *testing.T) {
	w := newWorld(t)
	w.materialize()
	kept := filepath.Join(w.flags["output-dir"], "timestamp.json")
	w.put(kept, []byte("kept"))
	code, _, stderr := w.run(w.args())
	raw, err := os.ReadFile(kept)
	if code != 2 || !strings.Contains(stderr, "the output directory exists") || err != nil || string(raw) != "kept" {
		t.Fatalf("code %d stderr %q file %q %v", code, stderr, raw, err)
	}
}

func TestRefusesAnyOtherArgument(t *testing.T) {
	for name, extra := range map[string][]string{"a word": {"sign"}, "an unknown flag": {"--previous", "x"}} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.materialize()
			code, stdout, stderr := w.run(append(w.args(), extra...))
			if code != 2 || stdout != "" || !strings.Contains(stderr, "usage:") || len(w.read) != 0 {
				t.Fatalf("code %d stderr %q", code, stderr)
			}
		})
	}
}
