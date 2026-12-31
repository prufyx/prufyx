// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	signWorkflow    = "onboarding-sign.yml"
	signEnvironment = "onboarding-signer"
	keySecret       = "${{ secrets.ONBOARDING_BOT_KEY }}"
	signerBuild     = `go build -buildvcs=true -trimpath -o "${RUNNER_TEMP}/prufyx-bot-signer" ./cmd/prufyx-bot-signer`
)

var (
	workflowDir  = filepath.Join("..", "..", "..", "..", ".github", "workflows")
	pinnedAction = regexp.MustCompile(`^actions/[a-z-]+@[0-9a-f]{40}$`)
	yamlComments = regexp.MustCompile(`(?m)(^|\s)#.*$`)
)

type signStep struct {
	ID      string            `yaml:"id"`
	Uses    string            `yaml:"uses"`
	Run     string            `yaml:"run"`
	If      string            `yaml:"if"`
	Dir     string            `yaml:"working-directory"`
	Env     map[string]string `yaml:"env"`
	With    map[string]any    `yaml:"with"`
	OnError any               `yaml:"continue-on-error"`
}

type signJob struct {
	Needs       any               `yaml:"needs"`
	If          string            `yaml:"if"`
	RunsOn      string            `yaml:"runs-on"`
	Environment any               `yaml:"environment"`
	Permissions map[string]string `yaml:"permissions"`
	Env         map[string]string `yaml:"env"`
	Outputs     map[string]string `yaml:"outputs"`
	OnError     any               `yaml:"continue-on-error"`
	Steps       []signStep        `yaml:"steps"`
}

type signFile struct {
	On          map[string]any     `yaml:"on"`
	Permissions map[string]string  `yaml:"permissions"`
	Concurrency map[string]any     `yaml:"concurrency"`
	Env         map[string]string  `yaml:"env"`
	Jobs        map[string]signJob `yaml:"jobs"`
}

// signProblems returns every way the workflow text breaks what the signing
// rests on; others are the other workflows' texts, by file name.
func signProblems(raw string, others map[string]string) []string {
	var out []string
	bad := func(what string) { out = append(out, what) }
	var wf signFile
	if err := yaml.Unmarshal([]byte(raw), &wf); err != nil {
		return []string{"unparseable"}
	}
	code := yamlComments.ReplaceAllString(raw, "")

	dispatch, _ := wf.On["workflow_dispatch"].(map[string]any)
	inputs, _ := dispatch["inputs"].(map[string]any)
	if len(wf.On) != 1 || len(dispatch) != 1 || len(inputs) != 1 || inputs["batch"] == nil {
		bad("dispatch only, with the one input batch")
	}
	if wf.Permissions == nil || len(wf.Permissions) != 0 || len(wf.Env) != 0 {
		bad("no permission and no environment variable for the whole workflow")
	}
	if !reflect.DeepEqual(wf.Concurrency, map[string]any{"group": signEnvironment, "cancel-in-progress": false}) {
		bad("one run at a time")
	}
	if strings.Contains(code, "always()") || strings.Contains(code, "cache@") || strings.Contains(code, "secrets:") {
		bad("no always(), no cache, no passed-on secrets")
	}
	if strings.Count(code, "secrets.") != 1 || strings.Count(code, keySecret) != 1 {
		bad("the key is the one secret, named once")
	}
	if strings.Count(code, "inputs.") != 2 {
		bad("the input is read only into the two jobs' variable")
	}
	admit, sign := wf.Jobs["admit"], wf.Jobs["sign"]
	if len(wf.Jobs) != 2 || admit.Steps == nil || sign.Steps == nil {
		return append(out, "exactly the jobs admit and sign")
	}
	if admit.Environment != nil || admit.Needs != nil {
		bad("admit has no environment")
	}
	if sign.Environment != signEnvironment || sign.Needs != "admit" {
		bad("sign runs in the environment, after admit")
	}
	if admit.Outputs["digest"] != "${{ steps.frame.outputs.digest }}" || sign.Env["FRAME_DIGEST"] != "${{ needs.admit.outputs.digest }}" {
		bad("the digest is passed as a job output")
	}
	keySteps := 0
	for name, job := range wf.Jobs {
		if job.If != "" || job.OnError != nil || job.RunsOn != "ubuntu-24.04" {
			bad(name + ": unconditional, on a hosted runner")
		}
		if !reflect.DeepEqual(job.Permissions, map[string]string{"contents": "read", "pull-requests": "read"}) {
			bad(name + ": the job token only reads")
		}
		if job.Env["BATCH"] != "${{ inputs.batch }}" {
			bad(name + ": the input goes through env")
		}
		for _, v := range []string{"KNOWLEDGE_BOT_SIGNER_PAUSED", "KNOWLEDGE_BOT_SIGNER_PAUSED_KINDS", "WEB_APPROVAL_KEYS_DIGEST"} {
			if job.Env[v] != "${{ vars."+v+" }}" {
				bad(name + ": " + v + " is read from the variable")
			}
		}
		builds, checkouts := 0, 0
		for _, s := range job.Steps {
			if s.If != "" || s.OnError != nil {
				bad(name + ": a step is conditional or may fail")
			}
			if strings.Contains(s.Run, "${{") {
				bad(name + ": an expression inside a script")
			}
			if s.Uses != "" {
				if !pinnedAction.MatchString(s.Uses) || !pinnedElsewhere(s.Uses, others) {
					bad(name + ": an action is not one of the pins in use: " + s.Uses)
				}
			}
			switch action, _, _ := strings.Cut(s.Uses, "@"); action {
			case "actions/checkout":
				checkouts++
				if !reflect.DeepEqual(s.With, map[string]any{"ref": "${{ github.sha }}", "persist-credentials": false}) {
					bad(name + ": the checkout is of github.sha, without credentials")
				}
			case "actions/setup-go":
				if s.With["cache"] != false {
					bad(name + ": no build cache")
				}
			case "actions/upload-artifact", "actions/download-artifact":
				if path, _ := s.With["path"].(string); !strings.HasPrefix(path, "${{ runner.temp }}/") || strings.Contains(path, "..") {
					bad(name + ": artifacts stay outside the checkout")
				}
			}
			if strings.TrimSpace(s.Run) == signerBuild && s.Dir == "cli" {
				builds++
			}
			for k, v := range s.Env {
				if strings.Contains(v, "secrets.") {
					keySteps++
					if name != "sign" || k != "ONBOARDING_BOT_KEY" || v != keySecret ||
						!strings.Contains(s.Run, `printf '%s' "${ONBOARDING_BOT_KEY}" | env -u ONBOARDING_BOT_KEY "${RUNNER_TEMP}/prufyx-bot-signer" sign `) ||
						strings.Count(s.Run, "ONBOARDING_BOT_KEY") != 2 {
						bad("the key goes by pipe into the signing command and nowhere else")
					}
				}
				if (k == "GITHUB_TOKEN" || k == "GH_TOKEN") && v != "${{ github.token }}" {
					bad(name + ": the token is the job token")
				}
			}
		}
		if builds != 1 || checkouts != 1 {
			bad(name + ": builds the binary itself from its one checkout")
		}
		if name == "sign" {
			for _, s := range job.Steps {
				if regexp.MustCompile(`(^|[\s;|&(])(git|gh)\s`).MatchString(s.Run) {
					bad("sign fetches nothing of the branch")
				}
			}
		}
	}
	if keySteps != 1 {
		bad("one step holds the key")
	}
	for file, text := range others {
		low := strings.ToLower(yamlComments.ReplaceAllString(text, ""))
		var other signFile
		if err := yaml.Unmarshal([]byte(text), &other); err != nil {
			bad(file + ": unparseable")
		}
		if strings.Contains(low, signEnvironment) || strings.Contains(low, "onboarding_bot_key") {
			bad(file + ": names the signing environment or its key")
		}
		for _, j := range other.Jobs {
			if env, err := yaml.Marshal(j.Environment); err != nil || strings.Contains(string(env), "${{ inputs.") || strings.Contains(string(env), "${{ vars.") {
				bad(file + ": an environment chosen at run time")
			}
		}
	}
	slices.Sort(out)
	return out
}

func pinnedElsewhere(uses string, others map[string]string) bool {
	for _, text := range others {
		if strings.Contains(text, "uses: "+uses) {
			return true
		}
	}
	return false
}

func workflowTexts(t *testing.T) (string, map[string]string) {
	t.Helper()
	files, err := os.ReadDir(workflowDir)
	if err != nil {
		t.Fatal(err)
	}
	var text string
	others := map[string]string{}
	for _, f := range files {
		raw, err := os.ReadFile(filepath.Join(workflowDir, f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if f.Name() == signWorkflow {
			text = string(raw)
		} else {
			others[f.Name()] = string(raw)
		}
	}
	if text == "" || len(others) == 0 {
		t.Fatal("workflows not found")
	}
	return text, others
}

func TestSignWorkflow(t *testing.T) {
	text, others := workflowTexts(t)
	if problems := signProblems(text, others); len(problems) != 0 {
		t.Fatal(strings.Join(problems, "\n"))
	}
}

// Each property, broken, is noticed.
func TestSignWorkflowBroken(t *testing.T) {
	text, others := workflowTexts(t)
	for name, m := range map[string][2]string{
		"another trigger":        {"on:\n  workflow_dispatch:", "on:\n  push:\n  workflow_dispatch:"},
		"a second input":         {"    inputs:\n      batch:", "    inputs:\n      ref:\n        type: string\n      batch:"},
		"workflow permission":    {"permissions: {}", "permissions:\n  contents: write"},
		"parallel runs":          {"cancel-in-progress: false", "cancel-in-progress: true"},
		"a write right":          {"      pull-requests: read", "      pull-requests: write"},
		"admit in environment":   {"    name: Admit the batch\n", "    name: Admit the batch\n    environment: onboarding-signer\n"},
		"no environment":         {"    environment: onboarding-signer\n", ""},
		"sign without admit":     {"    needs: admit\n", ""},
		"sign after failure":     {"    needs: admit\n", "    needs: admit\n    if: ${{ always() }}\n"},
		"a second secret":        {"          GH_TOKEN: ${{ github.token }}", "          GH_TOKEN: ${{ secrets.OTHER }}"},
		"input in a script":      {`--batch "${BATCH}"`, `--batch "${{ inputs.batch }}"`},
		"another ref":            {"ref: ${{ github.sha }}", "ref: main"},
		"credentials kept":       {"persist-credentials: false", "persist-credentials: true"},
		"a cache":                {"cache: false", "cache: true"},
		"an unpinned action":     {"actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "actions/checkout@v4"},
		"a new pin":              {"actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "actions/checkout@" + strings.Repeat("a", 40)},
		"artifact in checkout":   {"path: ${{ runner.temp }}/frame\n", "path: frame\n"},
		"binary not built":       {signerBuild, `cp "${RUNNER_TEMP}/frame/signer" "${RUNNER_TEMP}/prufyx-bot-signer"`},
		"key in a file":          {`printf '%s' "${ONBOARDING_BOT_KEY}" |`, `printf '%s' "${ONBOARDING_BOT_KEY}" > key;`},
		"key kept in the child":  {"| env -u ONBOARDING_BOT_KEY ", "| "},
		"the digest from a file": {"${{ needs.admit.outputs.digest }}", "${{ env.DIGEST }}"},
		"sign fetches":           {`mkdir "${RUNNER_TEMP}/batch"`, "git fetch origin\n          mkdir \"${RUNNER_TEMP}/batch\""},
		"a fixed pause":          {"${{ vars.KNOWLEDGE_BOT_SIGNER_PAUSED }}", "false"},
	} {
		changed := strings.Replace(text, m[0], m[1], 1)
		if changed == text {
			t.Errorf("%s: the mutation changed nothing", name)
		} else if len(signProblems(changed, others)) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, add := range map[string]string{
		"another workflow in the environment": "jobs:\n  x:\n    environment: Onboarding-Signer\n",
		"an environment from an input":        "jobs:\n  x:\n    environment: ${{ inputs.where }}\n",
	} {
		with := map[string]string{"x.yml": add}
		for k, v := range others {
			with[k] = v
		}
		if len(signProblems(text, with)) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
}
