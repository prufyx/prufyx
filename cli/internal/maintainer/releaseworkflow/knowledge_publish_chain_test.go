// SPDX-License-Identifier: AGPL-3.0-only

package releaseworkflow

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// chain runs the run blocks of the publish workflow, as written, in one
// workspace with real programs and keys made for this test only.
type chain struct {
	t                *testing.T
	wf               publishWorkflow
	workspace, temp  string
	bin              string
	rootDigest, keys string
}

type chainRun struct {
	outputs map[string]string
	log     string
	err     error
}

func (c chain) step(job, name string, env map[string]string) chainRun {
	c.t.Helper()
	steps := c.wf.Jobs[job].Steps
	i := stepIndex(steps, name)
	if i < 0 {
		c.t.Fatalf("no step %q in job %s", name, job)
	}
	outputs := filepath.Join(c.t.TempDir(), "outputs")
	script := filepath.Join(c.t.TempDir(), "step.sh")
	if err := os.WriteFile(script, []byte(steps[i].Run), 0o600); err != nil {
		c.t.Fatal(err)
	}
	// Every variable the step declares must be given here, and nothing else is
	// given to it: a step that starts to read a new input fails the test.
	full := map[string]string{
		"PATH": os.Getenv("PATH"), "HOME": os.Getenv("HOME"),
		"RUNNER_TEMP": c.temp, "GITHUB_WORKSPACE": c.workspace,
		"GITHUB_OUTPUT": outputs, "GITHUB_STEP_SUMMARY": filepath.Join(c.temp, "summary"),
		"GITHUB_RUN_NUMBER": "150", "GITHUB_RUN_ATTEMPT": "1", "MAX_PACKAGE_BYTES": "8388608",
	}
	for k := range steps[i].Env {
		if _, ok := env[k]; !ok {
			c.t.Fatalf("step %q declares %s and the test gives no value", name, k)
		}
	}
	for k, v := range env {
		if !strings.HasPrefix(k, "GITHUB_RUN_") {
			if _, ok := steps[i].Env[k]; !ok {
				c.t.Fatalf("step %q does not declare %s", name, k)
			}
		}
		full[k] = v
	}
	cmd := exec.Command("bash", script)
	for k, v := range full {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	run := chainRun{outputs: map[string]string{}, log: string(out), err: err}
	written, _ := os.ReadFile(outputs)
	for _, line := range strings.Split(string(written), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			run.outputs[k] = v
		}
	}
	return run
}

func (c chain) must(job, name string, env map[string]string) map[string]string {
	c.t.Helper()
	run := c.step(job, name, env)
	if run.err != nil {
		c.t.Fatalf("%s: %v\n%s", name, run.err, run.log)
	}
	return run.outputs
}

func (c chain) refused(job, name string, env map[string]string, want string) {
	c.t.Helper()
	run := c.step(job, name, env)
	if run.err == nil || !strings.Contains(run.log, want) {
		c.t.Fatalf("%s: err=%v, want a refusal with %q\n%s", name, run.err, want, run.log)
	}
}

// fresh is the same workspace on a new runner: its own temporary directory,
// the same programs.
func (c chain) fresh(t *testing.T) chain {
	t.Helper()
	c.t, c.temp = t, privateDir(t)
	if err := os.Symlink(c.bin, filepath.Join(c.temp, "bin")); err != nil {
		t.Fatal(err)
	}
	return c
}

func copyInto(t *testing.T, from, to string) {
	t.Helper()
	raw, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// privateDir is a new directory of mode 0700, as mktemp -d makes one.
func privateDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func newChain(t *testing.T) chain {
	t.Helper()
	if testing.Short() {
		t.Skip("builds three programs")
	}
	for _, tool := range []string{"bash", "jq", "sha256sum", "go"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not available")
		}
	}
	if out, err := exec.Command("date", "-u", "-d", "@0", "+%s").CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "0" {
		t.Skip("GNU date required")
	}
	repo := repoRoot(t)
	wf, _ := loadPublishWorkflow(t)
	c := chain{t: t, wf: wf, workspace: privateDir(t), temp: privateDir(t)}
	c.bin = filepath.Join(c.temp, "bin")
	for name, pkg := range map[string]string{"prufyx": "./cmd/prufyx-community", "prufyx-maintainer": "./cmd/prufyx-maintainer", "prufyx-signer": "./cmd/prufyx-signer"} {
		build := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", filepath.Join(c.bin, name), pkg)
		build.Dir = filepath.Join(repo, "cli")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", name, err, out)
		}
	}
	for _, name := range []string{"scripts/knowledge-publish-package.sh", "scripts/knowledge-publish-oldest-pin.sh", "scripts/knowledge-publish-oldest-gate.sh", "cli/knowledge/oldest-supported-client.txt"} {
		copyInto(t, filepath.Join(repo, name), filepath.Join(c.workspace, name))
	}
	// The stand-in for the production root and keys: made here, used here.
	c.keys = filepath.Join(privateDir(t), "keys")
	out, err := exec.Command(filepath.Join(c.bin, "prufyx-maintainer"), "knowledge-sign", "rehearsal-keys", "--key-dir", c.keys).Output()
	if err != nil {
		t.Fatalf("keys: %v", err)
	}
	var made struct {
		RootDigest string `json:"rootDigest"`
	}
	if err := json.Unmarshal(out, &made); err != nil {
		t.Fatal(err)
	}
	c.rootDigest = made.RootDigest
	copyInto(t, filepath.Join(c.keys, "root.json"), filepath.Join(c.workspace, "cli", "internal", "knowledgepin", "root.json"))
	return c
}

func (c chain) targetsEnv(oldest string, over map[string]string) map[string]string {
	env := map[string]string{"MODE": "first", "PREV_REVISION": "", "PREV_TUF": "", "PREV_INDEX": "", "OLDEST_VERSION": oldest}
	for k, v := range over {
		env[k] = v
	}
	return env
}

func (c chain) rehearsalEnv(oldest string, over map[string]string) map[string]string {
	env := map[string]string{"EVENT_NAME": "push", "FORCE_SIGN": "false", "MODE": "first", "PREV_RULES": "", "PREV_CREATED": "", "OLDEST_VERSION": oldest}
	for k, v := range over {
		env[k] = v
	}
	return env
}

func (c chain) signEnv(signerDigest string, over map[string]string) map[string]string {
	secret := func(name string) string {
		raw, err := os.ReadFile(filepath.Join(c.keys, name))
		if err != nil {
			c.t.Fatal(err)
		}
		return strings.TrimSuffix(string(raw), "\n")
	}
	env := map[string]string{
		"TARGETS_KEY": secret("targets.key.pem"), "SNAPSHOT_KEY": secret("snapshot.key.pem"),
		"TIMESTAMP_KEY": secret("timestamp.key.pem"), "PASSPHRASE": secret("passphrase"),
		"ROOT_DIGEST": c.rootDigest, "SIGNER_DIGEST": signerDigest,
	}
	for k, v := range over {
		env[k] = v
	}
	return env
}

// buildAsTheSignJob runs the "Build the signer" step in cli with the sign job's
// environment and returns the digest it reports.
func buildAsTheSignJob(t *testing.T, wf publishWorkflow, runner string) string {
	t.Helper()
	job := wf.Jobs["sign"]
	outputs := filepath.Join(runner, "outputs")
	modules, err := exec.Command("go", "env", "GOMODCACHE").Output()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", job.Steps[stepIndex(job.Steps, "Build the signer")].Run)
	cmd.Dir = filepath.Join(repoRoot(t), "cli")
	cmd.Env = append(os.Environ(), "RUNNER_TEMP="+runner, "GITHUB_OUTPUT="+outputs, "GOMODCACHE="+strings.TrimSpace(string(modules)))
	for k, v := range job.Env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the sign job cannot build the signer: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(outputs)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimPrefix(strings.TrimSpace(string(raw)), "digest=")
}

// evidenceStillSigns skips when the reviewed evidence of this tree runs out
// within two days: the signer then refuses by design.
func evidenceStillSigns(t *testing.T, targets string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(targets, "knowledge", "cncf", "index.v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var index struct {
		Projects []struct {
			EvidenceExpiresAt time.Time `json:"evidenceExpiresAt"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(raw, &index); err != nil || len(index.Projects) == 0 {
		t.Fatalf("index: %v", err)
	}
	for _, p := range index.Projects {
		if time.Until(p.EvidenceExpiresAt) < 48*time.Hour {
			t.Skip("the reviewed evidence of this tree expires within two days")
		}
	}
}

// The whole path of one publication: target files, rehearsal with throwaway
// keys, signing, and the check of the signed package; then what each of the
// three refuses.
func TestKnowledgePublishChain(t *testing.T) {
	c := newChain(t)

	pin := c.must("build", "Read the oldest supported client pin", map[string]string{})
	oldest := pin["version"]
	if !strings.HasPrefix(oldest, "v") || len(pin["ref"]) != 40 {
		t.Fatalf("pin outputs = %v", pin)
	}

	c.must("build", "Build the targets", c.targetsEnv(oldest, nil))
	targets := filepath.Join(c.temp, "targets")
	evidenceStillSigns(t, targets)
	rehearsed := c.must("build", "Rehearse the signing", c.rehearsalEnv(oldest, nil))
	if rehearsed["skip"] != "false" || rehearsed["root"] == "" || rehearsed["package"] == "" || !strings.HasPrefix(rehearsed["package_digest"], "sha256:") {
		t.Fatalf("rehearsal outputs = %v", rehearsed)
	}
	if root, err := os.ReadFile(rehearsed["root"]); err != nil || strings.Contains(string(root), c.rootDigest) {
		t.Fatalf("rehearsal root: %v", err)
	}

	// The signer is built as the sign job builds it, under the job's own Go
	// settings, into a runner of its own.
	runner := privateDir(t)
	signer := buildAsTheSignJob(t, c.wf, runner)
	built, err := os.ReadFile(filepath.Join(runner, "bin", "prufyx-signer"))
	if err != nil || signer != fmt.Sprintf("sha256:%x", sha256.Sum256(built)) {
		t.Fatalf("signer digest %q: %v", signer, err)
	}
	// From here the signing runs that very program.
	if err := os.WriteFile(filepath.Join(c.bin, "prufyx-signer"), built, 0o700); err != nil {
		t.Fatal(err)
	}
	// A signer that is not the one that was built is not run.
	c.refused("sign", "Sign the knowledge metadata", c.signEnv("sha256:"+strings.Repeat("0", 64), nil), "differs from the one built")
	c.refused("sign", "Sign the knowledge metadata", c.signEnv(signer, map[string]string{"ROOT_DIGEST": "sha256:" + strings.Repeat("0", 64)}), "nothing was signed")
	c.refused("sign", "Sign the knowledge metadata", c.signEnv(signer, map[string]string{"GITHUB_RUN_ATTEMPT": "2"}), "run attempt is not 1")
	c.refused("sign", "Sign the knowledge metadata", c.signEnv(signer, map[string]string{"GITHUB_RUN_NUMBER": "151"}), "index revision is not 151")
	if _, err := os.Stat(filepath.Join(c.temp, "signed-metadata")); !os.IsNotExist(err) {
		t.Fatalf("a refused signing left output: %v", err)
	}
	c.must("sign", "Sign the knowledge metadata", c.signEnv(signer, nil))

	checkEnv := map[string]string{"ROOT_DIGEST": c.rootDigest, "OLDEST_VERSION": oldest}
	checked := c.must("check", "Finalize and verify the signed package", checkEnv)
	if checked["revision"] != "150" || checked["artifact_name"] != "knowledge-150-"+strings.TrimPrefix(checked["package_digest"], "sha256:") {
		t.Fatalf("check outputs = %v", checked)
	}

	t.Run("oldest client", func(t *testing.T) {
		src := os.Getenv("PRUFYX_PINNED_CLIENT_SRC")
		if src == "" {
			t.Skip("integration test: set PRUFYX_PINNED_CLIENT_SRC to the source tree of the oldest supported client")
		}
		if err := os.Symlink(src, filepath.Join(c.workspace, "oldest")); err != nil {
			t.Fatal(err)
		}
		sub := c
		sub.t = t
		sub.must("build", "Verify with the oldest supported client", map[string]string{
			"OLDEST_REF": pin["ref"], "OLDEST_VERSION": oldest, "PACKAGE": rehearsed["package"], "PACKAGE_DIGEST": rehearsed["package_digest"],
			"REVISION": "150", "CANDIDATE_ROOT": rehearsed["root"], "MODE": "first", "PREV_PKG": "", "PREV_DIGEST": "", "PREV_REVISION": "",
		})
	})

	// The next publication, over the previous index.
	next := c.fresh(t)
	next.must("build", "Build the targets", func() map[string]string {
		env := c.targetsEnv(oldest, map[string]string{"MODE": "state", "PREV_REVISION": "150", "PREV_TUF": "150", "PREV_INDEX": filepath.Join(targets, "knowledge", "cncf", "index.v1.json")})
		env["GITHUB_RUN_NUMBER"] = "151"
		return env
	}())
	raw, err := os.ReadFile(filepath.Join(next.temp, "targets", "knowledge", "cncf", "index.v1.json"))
	if err != nil || !strings.Contains(string(raw), `"revision":"151"`) || !strings.Contains(string(raw), `"revision":"150"`) {
		t.Fatalf("the next index must move to 151 and keep unchanged projects at 150: %v", err)
	}

	t.Run("targets refusals", func(t *testing.T) {
		for _, bad := range []struct {
			name string
			env  map[string]string
			want string
		}{
			{"number not above the previous revision", map[string]string{"MODE": "state", "PREV_REVISION": "150", "PREV_TUF": "1", "PREV_INDEX": "/x"}, "not above"},
			{"number not above the previous TUF version", map[string]string{"MODE": "capability", "PREV_REVISION": "1", "PREV_TUF": "150"}, "not above"},
			{"unknown previous revision", map[string]string{"MODE": "capability", "PREV_TUF": "1"}, "not above"},
			{"state without a previous index", map[string]string{"MODE": "state", "PREV_REVISION": "1", "PREV_TUF": "1"}, "previous index"},
			{"unknown mode", map[string]string{"MODE": "other", "PREV_REVISION": "1", "PREV_TUF": "1"}, "unknown state mode"},
			{"no mode", map[string]string{"MODE": ""}, "unknown state mode"},
			{"second attempt", map[string]string{"GITHUB_RUN_ATTEMPT": "2"}, "first attempt"},
			{"unusable number", map[string]string{"GITHUB_RUN_NUMBER": "0"}, "not a positive integer"},
		} {
			t.Run(bad.name, func(t *testing.T) {
				sub := c.fresh(t)
				sub.refused("build", "Build the targets", c.targetsEnv(oldest, bad.env), bad.want)
				if _, err := os.Stat(filepath.Join(sub.temp, "targets")); !os.IsNotExist(err) {
					t.Errorf("refused step left targets: %v", err)
				}
			})
		}
	})

	t.Run("the rehearsal refuses a number below the floor", func(t *testing.T) {
		sub := c.fresh(t)
		const number = "140"
		env := c.targetsEnv(oldest, nil)
		env["GITHUB_RUN_NUMBER"] = number
		sub.must("build", "Build the targets", env)
		env = c.rehearsalEnv(oldest, nil)
		env["GITHUB_RUN_NUMBER"] = number
		sub.refused("build", "Rehearse the signing", env, "below the floor")
	})

	t.Run("the check refuses", func(t *testing.T) {
		finalize := func(t *testing.T, want string, env map[string]string, edit func(temp string)) {
			t.Helper()
			sub := c.fresh(t)
			for _, dir := range []string{"targets", "signed-metadata"} {
				if out, err := exec.Command("cp", "-R", filepath.Join(c.temp, dir), filepath.Join(sub.temp, dir)).CombinedOutput(); err != nil {
					t.Fatalf("%v: %s", err, out)
				}
			}
			edit(sub.temp)
			sub.refused("check", "Finalize and verify the signed package", env, want)
			if _, err := os.Stat(filepath.Join(sub.temp, "package", "cncf-projects.tar")); !os.IsNotExist(err) && want != "does not verify" {
				t.Errorf("refused check left a package: %v", err)
			}
		}
		t.Run("a changed target", func(t *testing.T) {
			finalize(t, "cannot be finalized", checkEnv, func(temp string) {
				name := filepath.Join(temp, "targets", "knowledge", "cncf", "index.v1.json")
				raw, err := os.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				changed := strings.Replace(string(raw), `"revision":"150"`, `"revision":"149"`, 1)
				if changed == string(raw) || os.WriteFile(name, []byte(changed), 0o600) != nil {
					t.Fatal("the index was not changed")
				}
			})
		})
		t.Run("a missing metadata file", func(t *testing.T) {
			finalize(t, "exactly the three signed files", checkEnv, func(temp string) {
				if err := os.Remove(filepath.Join(temp, "signed-metadata", "timestamp.json")); err != nil {
					t.Fatal(err)
				}
			})
		})
		t.Run("an extra file", func(t *testing.T) {
			finalize(t, "exactly the three signed files", checkEnv, func(temp string) {
				if err := os.WriteFile(filepath.Join(temp, "signed-metadata", "extra"), []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
			})
		})
		t.Run("a link", func(t *testing.T) {
			finalize(t, "not a regular file", checkEnv, func(temp string) {
				name := filepath.Join(temp, "signed-metadata", "timestamp.json")
				if err := os.Remove(name); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(c.temp, "signed-metadata", "timestamp.json"), name); err != nil {
					t.Fatal(err)
				}
			})
		})
		t.Run("another root digest", func(t *testing.T) {
			finalize(t, "cannot be finalized", map[string]string{"ROOT_DIGEST": "sha256:" + strings.Repeat("0", 64), "OLDEST_VERSION": oldest}, func(string) {})
		})
		t.Run("a package over the limit", func(t *testing.T) {
			env := map[string]string{"ROOT_DIGEST": c.rootDigest, "OLDEST_VERSION": oldest, "GITHUB_RUN_NUMBER": "150"}
			sub := c
			sub.t = t
			// The limit is the workflow's; the script is held to it directly.
			cmd := exec.Command("bash", filepath.Join(c.workspace, "scripts", "knowledge-publish-package.sh"))
			cmd.Env = append(os.Environ(), "MAINT="+filepath.Join(c.bin, "prufyx-maintainer"), "CLIENT="+filepath.Join(c.bin, "prufyx"),
				"TARGETS_DIR="+targets, "METADATA_DIR="+filepath.Join(c.temp, "signed-metadata"),
				"ROOT="+filepath.Join(c.workspace, "cli", "internal", "knowledgepin", "root.json"), "ROOT_DIGEST="+env["ROOT_DIGEST"],
				"NUMBER=150", "OLDEST_VERSION="+oldest, "PACKAGE_DIR="+filepath.Join(privateDir(t), "package"), "MAX_PACKAGE_BYTES=16")
			out, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(out), "larger than the package limit") {
				t.Fatalf("err=%v %s", err, out)
			}
		})
	})
}
