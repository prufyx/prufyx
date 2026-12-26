// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The bot's signing command holds a batch to the gate's own row rules: a batch
// the gate would refuse for a row is refused before the review question, the
// readiness frame and the key.
func TestBotSigningAppliesRowRules(t *testing.T) {
	t.Parallel()
	a, err := newAdmissionFixtureWith(t, admissionSetup{group: obGroup})
	if err != nil {
		t.Fatal(err)
	}
	reader, fd := admissionTestPipe(t)
	reads := 0
	env := approvalEnv{onboardingSource: a.f.src, stdin: bytes.NewReader(a.bot.pemKey(t)), checkStdin: func(io.Reader) error {
		reads++
		return errors.New("key input reached")
	}, now: func() time.Time { return gateNow }, random: bytes.NewReader(make([]byte, 128)), confirm: func(string) (string, error) {
		t.Fatal("the review question was asked for a batch with a refused row")
		return "", nil
	}}
	output := filepath.Join(t.TempDir(), filepath.Base(a.opts.Layout.Onboarding.Dir), a.f.draft.BatchID+".json")
	args := append(admissionSignArgs(t, a), "--admission-ready-fd", strconv.Itoa(fd), "--output", output)
	var out, errs bytes.Buffer
	if code := approvalMain(args, env, DefaultLayout(), &out, &errs); code != 2 || reads != 0 || !strings.Contains(errs.String(), "does not name the owner") {
		t.Fatalf("code=%d key accesses=%d error=%s", code, reads, errs.String())
	}
	if raw, err := io.ReadAll(reader); err != nil || len(raw) != 0 {
		t.Fatalf("a refused row emitted readiness: %q %v", raw, err)
	}
	if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused row wrote a signature: %v", err)
	}
}
