// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The race job is sharded through the matrix that the race plan prints. These
// tests run the plan, the race step and the shard script of the tree with fake
// commands: every test of a raced package must run in exactly one job.

// ciPlanShardedJob is the job whose shards come from the race plan.
const ciPlanShardedJob = "race"

// ciRaceShards is the number of jobs of each sharded race package; every other
// raced package is one job that runs the whole package.
var ciRaceShards = map[string]int{
	"./internal/communityapp/": 4,
	"./internal/knowledge/":    3,
	"./internal/scanrun/":      3,
}

type ciRaceEntry struct {
	Package string `json:"package"`
	Shard   *int   `json:"shard"`
	Shards  *int   `json:"shards"`
}

// ciRaceMatrix runs the race plan of the text for one event, as racePlan does,
// and returns the whole entries.
func ciRaceMatrix(t *testing.T, text, event string) []ciRaceEntry {
	t.Helper()
	dir := t.TempDir()
	writeFakes(t, dir, map[string]string{"git": "#!/bin/bash\necho .github/workflows/ci.yml\n", "go": "#!/bin/bash\nexit 9\n"})
	out := filepath.Join(dir, "out")
	cmd := exec.Command("bash", "-c", ciStepRun(t, text, "race-plan", "EVENT_NAME"))
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "EVENT_NAME="+event, "MERGE_GROUP_BASE_SHA=", "GITHUB_OUTPUT="+out)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: race plan: %v\n%s", event, err, b)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	line, ok := strings.CutPrefix(strings.TrimSpace(string(raw)), "matrix=")
	if !ok {
		t.Fatalf("%s: no matrix output: %s", event, raw)
	}
	var matrix []ciRaceEntry
	if err := json.Unmarshal([]byte(line), &matrix); err != nil {
		t.Fatal(err)
	}
	return matrix
}

// ciRaceMatrixProblems returns every package of the matrix that is not either
// one unsharded job or exactly the shards 1..N of its pinned N.
func ciRaceMatrixProblems(matrix []ciRaceEntry) []string {
	byPackage := map[string][]ciRaceEntry{}
	for _, e := range matrix {
		byPackage[e.Package] = append(byPackage[e.Package], e)
	}
	var problems []string
	for pkg := range ciRaceShards {
		if len(byPackage[pkg]) == 0 {
			problems = append(problems, pkg+" is not raced")
		}
	}
	for pkg, entries := range byPackage {
		want := ciRaceShards[pkg]
		if want == 0 {
			if len(entries) != 1 || entries[0].Shard != nil || entries[0].Shards != nil {
				problems = append(problems, pkg+" must be exactly one job without shards")
			}
			continue
		}
		var got []int
		for _, e := range entries {
			if e.Shard == nil || e.Shards == nil || *e.Shards != want {
				problems = append(problems, pkg+" has an entry without a shard of "+strconv.Itoa(want))
				continue
			}
			got = append(got, *e.Shard)
		}
		sort.Ints(got)
		var all []int
		for i := 1; i <= want; i++ {
			all = append(all, i)
		}
		if !slices.Equal(got, all) {
			problems = append(problems, fmt.Sprintf("%s runs shards %v, want %v", pkg, got, all))
		}
	}
	sort.Strings(problems)
	return problems
}

// ciRaceStepCommand runs the race step of the text for one matrix entry and
// returns the command it ran.
func ciRaceStepCommand(t *testing.T, text, shard, shards string) string {
	t.Helper()
	root := t.TempDir()
	log := filepath.Join(root, "log")
	for _, d := range []string{"cli", "scripts", "bin"} {
		if err := os.Mkdir(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFakes(t, filepath.Join(root, "scripts"), map[string]string{"ci-test-shard.sh": "#!/bin/bash\necho \"shard-script $*\" >> \"$LOG\"\n"})
	writeFakes(t, filepath.Join(root, "bin"), map[string]string{"go": "#!/bin/bash\necho \"go $*\" >> \"$LOG\"\n"})
	cmd := exec.Command("bash", "-c", ciStepRun(t, text, ciPlanShardedJob, "RACE_PACKAGE"))
	cmd.Dir = filepath.Join(root, "cli")
	cmd.Env = append(os.Environ(), "PATH="+filepath.Join(root, "bin")+":"+os.Getenv("PATH"), "LOG="+log,
		"RACE_PACKAGE=./p/", "RACE_TIMEOUT=40m", "SHARD="+shard, "SHARDS="+shards)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("race step: %v\n%s", err, b)
	}
	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(raw))
}

func ciRaceShardProblems(t *testing.T, text string) []string {
	t.Helper()
	var problems []string
	for _, event := range []string{"schedule", "workflow_dispatch"} {
		for _, p := range ciRaceMatrixProblems(ciRaceMatrix(t, text, event)) {
			problems = append(problems, event+": "+p)
		}
	}

	var wf struct {
		Jobs map[string]struct {
			Strategy struct {
				Matrix map[string]any `yaml:"matrix"`
			} `yaml:"strategy"`
			Steps []ciWorkflowStep `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(text), &wf); err != nil {
		return append(problems, "ci.yml does not parse: "+err.Error())
	}
	job := wf.Jobs[ciPlanShardedJob]
	if len(job.Strategy.Matrix) != 1 || job.Strategy.Matrix["include"] != "${{ fromJSON(needs.race-plan.outputs.matrix) }}" {
		problems = append(problems, "the race matrix must be exactly the include list of the race plan")
	}
	wired := false
	for _, st := range job.Steps {
		if st.Env["SHARD"] == "${{ matrix.shard }}" && st.Env["SHARDS"] == "${{ matrix.shards }}" && st.Env["RACE_PACKAGE"] == "${{ matrix.package }}" {
			wired = true
		}
	}
	if !wired {
		problems = append(problems, "the race step must take SHARD, SHARDS and RACE_PACKAGE from the matrix entry")
	}

	for _, c := range []struct{ shard, shards, want string }{
		{"", "", "go test -race -timeout 40m ./p/"},
		{"2", "3", "shard-script 2 3 ./p/ -race -- -timeout 40m"},
		// Half an entry must reach the script, which rejects it.
		{"2", "", "shard-script 2  ./p/ -race -- -timeout 40m"},
		{"", "3", "shard-script  3 ./p/ -race -- -timeout 40m"},
	} {
		if got := ciRaceStepCommand(t, text, c.shard, c.shards); got != c.want {
			problems = append(problems, fmt.Sprintf("race step with shard %q of %q ran %q, want %q", c.shard, c.shards, got, c.want))
		}
	}
	return problems
}

func TestCIRaceShardsAreComplete(t *testing.T) {
	text := readCI(t)
	for _, p := range ciRaceShardProblems(t, text) {
		t.Error(p)
	}
	broken := map[string][2]string{
		"last shard dropped":     {"shard <= shards", "shard < shards"},
		"first shard dropped":    {"shard = 1;", "shard = 2;"},
		"fewer shards":           {"./internal/communityapp/) shards=4", "./internal/communityapp/) shards=3"},
		"package not sharded":    {"./internal/knowledge/ | ./internal/scanrun/) shards=3", "./internal/knowledge/) shards=3"},
		"total differs":          {`--argjson n "${shards}"`, `--argjson n 9`},
		"shard index pinned":     {`--argjson i "${shard}"`, `--argjson i 1`},
		"matrix shard not read":  {"SHARD: ${{ matrix.shard }}\n          SHARDS: ${{ matrix.shards }}", "SHARD: \"1\"\n          SHARDS: ${{ matrix.shards }}"},
		"step ignores the shard": {`if [ -n "${SHARD}${SHARDS}" ]; then`, "if false; then"},
		"race flag dropped":      {`"${RACE_PACKAGE}" -race -- `, `"${RACE_PACKAGE}" -- `},
		"matrix excludes":        {"        include: ${{ fromJSON(needs.race-plan.outputs.matrix) }}\n", "        include: ${{ fromJSON(needs.race-plan.outputs.matrix) }}\n        exclude: []\n"},
	}
	for name, m := range broken {
		mutated := strings.Replace(text, m[0], m[1], 1)
		if mutated == text {
			t.Errorf("%s: the mutation changed nothing", name)
			continue
		}
		if len(ciRaceShardProblems(t, mutated)) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
}

// ciShardScriptRuns runs scripts/ci-test-shard.sh for every shard with a fake
// go that lists the names, and returns how often each name was selected.
func ciShardScriptRuns(t *testing.T, names []string, total int) map[string]int {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	listing := filepath.Join(dir, "listing")
	if err := os.WriteFile(listing, []byte(strings.Join(names, "\n")+"\nok  \tp\t0.1s\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeFakes(t, dir, map[string]string{"go": `#!/bin/bash
if [ "$2" = -list ]; then cat "$LISTING"; exit 0; fi
while [ "$#" -gt 0 ]; do
  if [ "$1" = -run ]; then echo "$2" >> "$LOG"; fi
  shift
done
`})
	for i := 1; i <= total; i++ {
		cmd := exec.Command("bash", filepath.Join(repoRoot, "scripts", "ci-test-shard.sh"), strconv.Itoa(i), strconv.Itoa(total), "./p/", "-race", "--", "-timeout", "40m")
		cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "LISTING="+listing, "LOG="+log)
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("shard %d/%d: %v\n%s", i, total, err, b)
		}
	}
	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	pattern := regexp.MustCompile(`^\^\(([A-Za-z0-9_|]+)\)\$$`)
	for _, line := range strings.Fields(string(raw)) {
		m := pattern.FindStringSubmatch(line)
		if m == nil {
			t.Fatalf("unexpected -run pattern %q", line)
		}
		for _, n := range strings.Split(m[1], "|") {
			seen[n]++
		}
	}
	return seen
}

func TestCIShardScriptPartition(t *testing.T) {
	var names []string
	for i := range 23 {
		names = append(names, fmt.Sprintf("Test%02d", i))
	}
	names = append(names, "ExampleX", "FuzzY")
	for _, total := range []int{3, 4} {
		seen := ciShardScriptRuns(t, names, total)
		if len(seen) != len(names) {
			t.Errorf("%d shards run %d of %d tests", total, len(seen), len(names))
		}
		for _, n := range names {
			if seen[n] != 1 {
				t.Errorf("%d shards: %s runs %d times", total, n, seen[n])
			}
		}
	}
}
