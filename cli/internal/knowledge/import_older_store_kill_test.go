// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
)

// A real stop: the import of a package into a copy of an older store runs in
// a child process (this test binary) that is ended with SIGKILL after a random
// short time; the same import is then run again and must exit 0 and leave a
// store that opens. It is skipped unless PRUFYX_KILL_ROUNDS is set, because
// it takes minutes: PRUFYX_KILL_ROUNDS=200 go test -run KillNineRounds -v.

var hexRun = regexp.MustCompile(`[0-9a-f]{16,}`)

func TestKillChildImport(t *testing.T) {
	store, pkg := os.Getenv("PRUFYX_KILL_STORE"), os.Getenv("PRUFYX_KILL_PKG")
	if store == "" || pkg == "" {
		t.Skip("child of TestKillNineRounds")
	}
	p := constraintsProjectsProfile()
	if _, err := importWithProfile(ImportRequest{PackagePath: pkg, StoreRoot: store}, p, p.admit, time.Time{}, nil, nil); err != nil {
		fmt.Fprintln(os.Stderr, "import:", err)
		os.Exit(3)
	}
}

func runImportChild(store, pkg string, killAfter time.Duration) (killed bool, out []byte, err error) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestKillChildImport$", "-test.count=1")
	cmd.Env = append(os.Environ(), "PRUFYX_KILL_STORE="+store, "PRUFYX_KILL_PKG="+pkg)
	var buf lockedBuffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	if err = cmd.Start(); err != nil {
		return false, nil, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	if killAfter <= 0 {
		err = <-done
		return false, buf.bytes(), err
	}
	select {
	case err = <-done:
		return false, buf.bytes(), err
	case <-time.After(killAfter):
		_ = cmd.Process.Kill()
		<-done
		return true, buf.bytes(), nil
	}
}

// newest names the file the kill most plausibly hit: a leftover temporary file
// if there is one, else the newest changed or added file, digests shortened.
func hitFile(root string, before map[string]string) string {
	type seen struct {
		rel string
		mod time.Time
	}
	var temp string
	var changed []seen
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		short := hexRun.ReplaceAllString(rel, "H")
		if len(d.Name()) > 7 && d.Name()[:7] == ".write-" {
			temp = "temp in " + hexRun.ReplaceAllString(filepath.Dir(rel), "H")
			return nil
		}
		raw, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil
		}
		if _, ok := before[rel]; ok && before[rel] == digestHex(raw) {
			return nil
		}
		info, _ := d.Info()
		changed = append(changed, seen{short, info.ModTime()})
		return nil
	})
	if temp != "" {
		return temp
	}
	if len(changed) == 0 {
		return "nothing written yet"
	}
	sort.Slice(changed, func(i, j int) bool { return changed[i].mod.After(changed[j].mod) })
	return "last: " + changed[0].rel
}

func digestHex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// lockedBuffer collects the output of a child from two copy goroutines.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf.Bytes()...)
}

func TestKillNineRounds(t *testing.T) {
	rounds, _ := strconv.Atoi(os.Getenv("PRUFYX_KILL_ROUNDS"))
	if rounds < 1 {
		t.Skip("set PRUFYX_KILL_ROUNDS")
	}
	for _, kind := range olderStoreKinds {
		t.Run(kind, func(t *testing.T) {
			f := buildOlderStore(t, kind, "")
			requireUnreadable(t, f)
			pkg := f.write(t, knowledgefixture.ProjectsPackage{Targets: cachedTargets(t, "6", nil)})
			base := treeDigest(t, f.store)
			// Calibrate: how long an uninterrupted import takes in a child.
			calib := filepath.Join(t.TempDir(), "store")
			copyTree(t, f.store, calib)
			start := time.Now()
			if _, out, err := runImportChild(calib, pkg, 0); err != nil {
				t.Fatalf("calibration: %v %s", err, out)
			}
			full := time.Since(start)
			t.Logf("uninterrupted import in a child: %v", full)
			rng := rand.New(rand.NewSource(time.Now().UnixNano()))
			hits := map[string]int{}
			bad := 0
			for round := 0; round < rounds; round++ {
				store := filepath.Join(t.TempDir(), "store")
				copyTree(t, f.store, store)
				delay := time.Duration(rng.Int63n(int64(full) + 1))
				killed, _, err := runImportChild(store, pkg, delay)
				if err != nil {
					t.Fatalf("round %d first run: %v", round, err)
				}
				hit := "finished before the kill"
				if killed {
					hit = hitFile(store, base)
				}
				hits[hit]++
				_, out, err := runImportChild(store, pkg, 0)
				if err != nil {
					bad++
					t.Errorf("round %d (%s): second import failed: %v %s", round, hit, err, out)
					continue
				}
				status, err := InspectConstraintsProjects(store)
				if err != nil || status.State != "READY" || status.SelectedRevision != "6" {
					bad++
					t.Errorf("round %d (%s): status=%+v err=%v", round, hit, status, err)
					continue
				}
				if _, err := OpenSelectedCNCF(SelectionRequest{StoreRoot: store}, []string{"cert-manager"}); err != nil {
					bad++
					t.Errorf("round %d (%s): store does not open: %v", round, hit, err)
				}
				_ = os.RemoveAll(store)
			}
			var names []string
			for name := range hits {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				t.Logf("KILLCOUNT %s: %5d  %s", kind, hits[name], name)
			}
			t.Logf("KILLTOTAL %s: rounds=%d failed=%d", kind, rounds, bad)
		})
	}
}
