// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

// Tests of what binds the executable digest and the time limits of one call:
// the child is started from exactly the bytes whose digest the child is told,
// the two key file digests are not mixed, and a call has a deadline.

import (
	"errors"
	"testing"
	"time"
)

var supImage = []byte("executable image used by the supervisor tests")

func TestSupervisorExecutableBindingIsOverTheImage(t *testing.T) {
	for name, edit := range map[string]func(x *supFx){
		"no image":                 func(x *supFx) { x.sup.Image = nil },
		"empty image":              func(x *supFx) { x.sup.Image = []byte{} },
		"digest of other bytes":    func(x *supFx) { x.in.ExecSHA256 = "sha256:" + hexSum([]byte("other")) },
		"digest without prefix":    func(x *supFx) { x.in.ExecSHA256 = hexSum(supImage) },
		"digest with upper case":   func(x *supFx) { x.in.ExecSHA256 = "sha256:" + upper(hexSum(supImage)) },
		"digest prefixed twice":    func(x *supFx) { x.in.ExecSHA256 = "sha256:sha256:" + hexSum(supImage) },
		"digest of the prefix too": func(x *supFx) { x.in.ExecSHA256 = "sha256:" + hexSum([]byte("sha256:"+hexSum(supImage))) },
	} {
		x := newSupFx(t)
		edit(x)
		out, err := x.run()
		if !errors.Is(err, ErrSupInput) || len(out) != 0 || x.log.count("spawn") != 0 || x.log.count("spool") != 0 {
			t.Fatalf("%s: err %v, %d bytes, events %s", name, err, len(out), x.log.all())
		}
	}
	x := newSupFx(t)
	out, err := x.run()
	x.wantSigned("image and digest agree", out, err)
}

func upper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'f' {
			b[i] = c - 32
		}
	}
	return string(b)
}

// The key file digest of the child is over the raw bytes with the final newline;
// the pin the child compares with is the root value, over the file without it.
func TestSupervisorKeyFileDigestsAreNotMixed(t *testing.T) {
	x := newSupFx(t)
	raw, pin := x.in.Fetched.KeysFile, x.in.Pin
	if len(raw) == 0 || raw[len(raw)-1] != '\n' || "sha256:"+hexSum(raw) == pin {
		t.Fatal("the fixture must have a final newline, so that the two digests differ")
	}
	out, err := x.run()
	x.wantSigned("good run", out, err)
	args := x.children[0].spec.Args
	if got, _ := flagVal(args, "--admission-keys-sha256"); got != hexSum(raw) {
		t.Fatalf("--admission-keys-sha256 %q is not the sha256 of the raw file bytes", got)
	}
	if got, _ := flagVal(args, "--keys-digest"); got != pin {
		t.Fatalf("--keys-digest %q is not the root pin %q", got, pin)
	}
}

func TestSupervisorWholeCallDeadline(t *testing.T) {
	// A call whose deadline has passed starts nothing.
	x := newSupFx(t)
	x.sup.CallDeadline = x.clock.Now().Add(-time.Second)
	out, err := x.run()
	if !errors.Is(err, ErrSupTimeout) || len(out) != 0 || x.log.count("spawn") != 0 || x.log.count("spool") != 0 {
		t.Fatalf("passed deadline: err %v, events %s", err, x.log.all())
	}
	// No deadline at all is an incomplete supervisor.
	x = newSupFx(t)
	x.sup.CallDeadline = time.Time{}
	if out, err := x.run(); !errors.Is(err, ErrSupInput) || len(out) != 0 || x.log.count("spawn") != 0 {
		t.Fatalf("no deadline: err %v, events %s", err, x.log.all())
	}
	// A deadline shorter than the child limit ends the child at the deadline.
	x = newSupFx(t)
	x.sup.CallDeadline = x.clock.Now().Add(80 * time.Millisecond)
	x.beh.frame, x.beh.hold = nil, true
	start := time.Now()
	out, err = x.run()
	if !errors.Is(err, ErrSupTimeout) || len(out) != 0 {
		t.Fatalf("deadline during the child: err %v, %d bytes", err, len(out))
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("the child was not stopped at the call deadline (%v)", d)
	}
	if x.log.count("kill") != 1 || x.log.count("reaped") != 1 || x.log.count("spool-removed") != 1 {
		t.Fatalf("child or spool left behind: %s", x.log.all())
	}
}
