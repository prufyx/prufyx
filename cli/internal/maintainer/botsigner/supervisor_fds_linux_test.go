// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package botsigner

// More negative tests of the supervisor: the descriptors a real child gets, a
// refused start, an incomplete supervisor, a bad draft and a leftover output
// file. The child is this test binary started again with PRUFYX_SUP_FDS set.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

func init() {
	if os.Getenv("PRUFYX_SUP_FDS") == "" {
		return
	}
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		os.Exit(2)
	}
	var lines []string
	for _, e := range ents {
		target, _ := os.Readlink("/proc/self/fd/" + e.Name())
		lines = append(lines, e.Name()+" "+target)
	}
	sort.Strings(lines)
	frame := os.NewFile(3, "frame")
	fmt.Fprintln(frame, strings.Join(lines, ";"))
	frame.Close()
	os.Exit(0)
}

func TestSupervisorPTYChildGetsNoDescriptorBeyondEight(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	spec := stubSpec(t, t.TempDir(), exe)
	spec.Env = append(spec.Env, "PRUFYX_SUP_FDS=1")
	c, err := SpawnPTY(spec)
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	t.Cleanup(func() { c.Kill() })
	go io.Copy(io.Discard, c.Terminal())
	got := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(c.Frame())
		got <- strings.TrimSpace(string(b))
	}()
	var line string
	select {
	case line = <-got:
	case <-time.After(30 * time.Second):
		t.Fatal("no answer from the child")
	}
	seen := map[int]bool{}
	for _, ent := range strings.Split(line, ";") {
		f := strings.SplitN(ent, " ", 2)
		n, err := strconv.Atoi(f[0])
		if err != nil || len(f) != 2 {
			t.Fatalf("bad descriptor line %q", ent)
		}
		seen[n] = true
		// Past fd 8 only the directory handle of the listing (closed again when
		// its link is read, so no target), the Go runtime's own anonymous
		// descriptors and its cgroup limit file may exist.
		own := strings.HasSuffix(f[1], "/fd") || strings.HasPrefix(f[1], "anon_inode:") || strings.HasPrefix(f[1], "/sys/fs/cgroup/")
		if n > 8 && f[1] != "" && !own {
			t.Fatalf("the child holds descriptor %d: %s", n, f[1])
		}
	}
	for n := 0; n <= 8; n++ {
		if !seen[n] {
			t.Fatalf("descriptor %d is missing in %q", n, line)
		}
	}
}

func TestSupervisorPTYRefusesToStartWithoutPathOrWithRootAsDroppedUID(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	good := stubSpec(t, t.TempDir(), exe)
	for name, mut := range map[string]func(*ChildSpec){
		"no path":      func(s *ChildSpec) { s.Path = "" },
		"no directory": func(s *ChildSpec) { s.Dir = "" },
		"drop to root": func(s *ChildSpec) { s.DropUID, s.Uid, s.Gid = true, 0, 0 },
		"path missing": func(s *ChildSpec) { s.Path = filepath.Join(s.Dir, "nothing-here") },
	} {
		s := good
		mut(&s)
		if c, err := SpawnPTY(s); err == nil {
			c.Kill()
			t.Fatalf("%s: the child was started", name)
		}
	}
}

func TestSupervisorIncompleteSupervisorStartsNothing(t *testing.T) {
	mutations := map[string]func(x *supFx){
		"no spawn":      func(x *supFx) { x.sup.Spawn = nil },
		"no clock":      func(x *supFx) { x.sup.Now = nil },
		"no pause":      func(x *supFx) { x.sup.Pause = nil },
		"no sweep":      func(x *supFx) { x.sup.Sweep = nil },
		"no spool":      func(x *supFx) { x.sup.NewSpool = nil },
		"no export":     func(x *supFx) { x.sup.ExportTrees = nil },
		"no entry":      func(x *supFx) { x.sup.CheckEntry = nil },
		"no key":        func(x *supFx) { x.sup.LoadKey = nil },
		"no executable": func(x *supFx) { x.sup.Executable = "" },
		"no token":      func(x *supFx) { x.sup.Token = "" },
	}
	for name, mut := range mutations {
		x := newSupFx(t)
		mut(x)
		out, err := x.run()
		if !errors.Is(err, ErrSupInput) || len(out) != 0 || x.log.count("spawn") != 0 || x.log.count("sweep") != 0 || x.log.count("key-open") != 0 {
			t.Fatalf("%s: err %v, %d bytes, events %s", name, err, len(out), x.log.all())
		}
	}
}

func TestSupervisorBadDraftStartsNothing(t *testing.T) {
	for name, draft := range map[string]string{
		"unknown member":  `{"batchId":"ob-20261220-2","candidateId":"pr-1035","projects":[],"extra":1}`,
		"no projects":     `{"batchId":"ob-20261220-2","candidateId":"pr-1035","projects":[]}`,
		"bad batch id":    `{"batchId":"x","candidateId":"pr-1035","projects":[]}`,
		"not json":        `nope`,
		"trailing data":   string(newSupFx(t).in.Draft) + `{}`,
		"other batch id":  strings.Replace(string(newSupFx(t).in.Draft), "ob-20261220-2", "ob-20261220-3", 1),
		"repeated member": strings.Replace(string(newSupFx(t).in.Draft), `"batchId"`, `"batchId": "ob-20261220-2", "batchId"`, 1),
	} {
		x := newSupFx(t)
		x.in.Draft = []byte(draft)
		out, err := x.run()
		if !errors.Is(err, ErrSupInput) || len(out) != 0 || x.log.count("spawn") != 0 || x.log.count("spool") != 0 {
			t.Fatalf("%s: err %v, %d bytes, events %s", name, err, len(out), x.log.all())
		}
	}
}

func TestSupervisorOutputFileLeftByTheChildRefusesBeforeTheKey(t *testing.T) {
	x := newSupFx(t)
	pauses := 0
	x.sup.Pause = func() (bool, error) {
		x.log.add("pause")
		if pauses++; pauses == 2 {
			p := filepath.Join(x.root, "spool", "out", "onboarding", onbBatch+".json")
			if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return false, nil
	}
	out, err := x.run()
	x.refused("output file exists", out, err, ErrSupChild)
}

func TestSupervisorKillFailureIsInternalAndKeyStaysClosed(t *testing.T) {
	x := newSupFx(t)
	x.sup.Spawn = func(spec ChildSpec) (ChildProc, error) {
		x.log.add("spawn")
		c := newFakeChild(x, spec, x.beh)
		x.children = append(x.children, c)
		go c.run()
		return failingKill{c}, nil
	}
	out, err := x.run()
	if err == nil || errors.Is(err, ErrSupKey) || len(out) != 0 || x.log.count("key-open") != 0 {
		t.Fatalf("err %v, %d bytes, events %s", err, len(out), x.log.all())
	}
}

// failingKill reaps the child but reports that the kill failed.
type failingKill struct{ *fakeChild }

func (f failingKill) Kill() error {
	f.fakeChild.Kill()
	return errors.New("kill failed")
}
