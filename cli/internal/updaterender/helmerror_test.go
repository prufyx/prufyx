// SPDX-License-Identifier: AGPL-3.0-only

package updaterender

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func helmArgs(t *testing.T, values ...string) []string {
	t.Helper()
	args := []string{"template", "loki", "loki"}
	for _, v := range values {
		name := filepath.Join(t.TempDir(), "values.yaml")
		if err := os.WriteFile(name, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, "-f", name)
	}
	return args
}

func shownError(t *testing.T, stderr string, values ...string) string {
	t.Helper()
	return strings.Join(HelmError([]byte(stderr), helmArgs(t, values...), false), "\n")
}

func TestHelmErrorSaysWhatTheChartAsksFor(t *testing.T) {
	for name, c := range map[string]struct{ stderr, want string }{
		"required": {
			"coalesce.go:286: warning: cannot overwrite table with non table (map[password:hunter2hunter2])\n" +
				"Error: execution error at (loki/templates/validate.yaml:19:4): Please define loki.storage.bucketNames.chunks\n\nUse --debug flag to render out invalid YAML\n",
			"Error: execution error at (loki/templates/validate.yaml:19:4): Please define loki.storage.bucketNames.chunks",
		},
		"several lines": {
			"Error: execution error at (loki/templates/validate.yaml:4:4): \n\nYou have more than zero replicas configured\nfor both targets.\n",
			"Error: execution error at (loki/templates/validate.yaml:4:4):\nYou have more than zero replicas configured\nfor both targets.",
		},
		"nil pointer": {
			`Error: template: a/templates/x.yaml:3:10: executing "a/templates/x.yaml" at <.Values.a.b>: nil pointer evaluating interface {}.b` + "\n",
			`Error: template: a/templates/x.yaml:3:10: executing "a/templates/x.yaml" at <.Values.a.b>: nil pointer evaluating interface {}.b`,
		},
		"dependency": {
			"Error: An error occurred while checking for chart dependencies. You may need to run `helm dependency build` to fetch missing dependencies: found in Chart.yaml, but missing in charts/ directory: common, redis\n",
			"Error: found in Chart.yaml, but missing in charts/ directory: common, redis",
		},
		"version": {
			`Error: chart "loki" version "9.9.9" not found in https://user:pw@charts.example.com/x?token=abc repository` + "\n",
			`Error: chart "loki" version "9.9.9" not found in https://charts.example.com/x repository`,
		},
		"schema": {
			"Error: values don't meet the specifications of the schema(s) in the following chart(s):\nloki:\n- at '/replicas': got string, want integer\n- at '': missing property 'bucket'\n- at '/p': 'hunter2' does not match pattern '^x'\n",
			"Error: values don't meet the specifications of the schema(s)\n- at '/replicas': got string, want integer\n- at '': missing property 'bucket'",
		},
	} {
		if got := shownError(t, c.stderr); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", name, got, c.want)
		}
	}
}

func TestHelmErrorKeepsValuesAndSecretsOut(t *testing.T) {
	const at = "Error: execution error at (a/templates/x.yaml:1:1): "
	values := "auth:\n  user: admin\n  password: hunter2\n  phrase: correct horse battery\n  pin: 90210\n" +
		"config: |\n  token = inside-a-block-value\n"
	for name, message := range map[string]string{
		"value":          "bad password hunter2",
		"quoted value":   `bad password "hunter2"`,
		"printed map":    "got map[password:hunter2 user:admin]",
		"printed list":   "got [admin,hunter2]",
		"spaces":         "bad phrase correct horse battery",
		"number":         "bad pin 90210",
		"in a block":     "bad inside-a-block-value",
		"pair":           "got password=Zq8xLm2 here",
		"after the word": "token: Zq8xLm2",
		"blob":           "got aGVsbG8gd29ybGQgdGhpcyBpcyBzZWNyZXQ0Mg==",
		"url":            "cannot reach https://bob:Zq8xLm2@host.example/p?sig=Zq8xLm2#Zq8xLm2",
		"other scheme":   "cannot reach postgres://bob:Zq8xLm2@db/x?pw=Zq8xLm2",
		"path":           "open /tmp/prufyx-check-1/tree/secret.yaml",
		"key block":      "-----BEGIN PRIVATE KEY-----\nMIIBVgIBADANBgkqhkiG9w0BAQEFAASCAUAwggE8\n-----END PRIVATE KEY-----",
	} {
		got := shownError(t, at+message+"\n", values)
		for _, secret := range []string{"hunter2", "correct horse", "90210", "inside-a-block", "Zq8xLm2", "aGVsbG8", "prufyx-check", "MIIBVg", "bob"} {
			if strings.Contains(got, secret) {
				t.Errorf("%s: %q shows %q", name, got, secret)
			}
		}
		if got == "" {
			t.Errorf("%s: nothing is shown", name)
		}
	}
	got := shownError(t, at+"\x1b[31mred\u202e\x00 ping @someone\n")
	if got != at+"[31mred ping (at)someone" {
		t.Errorf("control characters: %q", got)
	}
}

// The names of settings the values already hold stay readable.
func TestHelmErrorKeepsSettingNames(t *testing.T) {
	const asks = "Error: execution error at (a/templates/x.yaml:1:1): set bucketNames or storageClass"
	if got := shownError(t, asks+"\n", "bucketNames: {}\nstorageClass: \"\"\n"); got != asks {
		t.Errorf("%q", got)
	}
}

// What has no known form may quote anything, so none of it is shown.
func TestHelmErrorShowsNothingUnknown(t *testing.T) {
	for _, stderr := range []string{
		"", "Zq8xLm2\n",
		"Error: error converting YAML to JSON: yaml: line 3: could not find expected ':' Zq8xLm2\n",
		`Error: template: a:1:2: executing "a" at <atoi .Values.x>: error calling atoi: parsing "Zq8xLm2"` + "\n",
		"Error: something new: Zq8xLm2\n",
	} {
		if got := shownError(t, stderr); got != "" {
			t.Errorf("%q: %q", stderr, got)
		}
	}
	const asks = "Error: execution error at (a/templates/x.yaml:1:1): Please define a.b\n"
	if got := HelmError([]byte(asks), helmArgs(t), true); got != nil {
		t.Errorf("redact: %q", got)
	}
	// Values that cannot be read cannot be kept out.
	if got := HelmError([]byte(asks), []string{"template", "-f", filepath.Join(t.TempDir(), "gone")}, false); got != nil {
		t.Errorf("no values file: %q", got)
	}
	if got := shownError(t, asks, "a: [\n"); got != "" {
		t.Errorf("broken values file: %q", got)
	}
	long := HelmError([]byte("Error: execution error at (a:1:1): "+strings.Repeat("word ", 500)+strings.Repeat("\nmore", 50)+"\n"), helmArgs(t), false)
	if len(long) > 4 || len(long[0]) > 303 {
		t.Errorf("unbounded: %d lines, %d bytes", len(long), len(long[0]))
	}
}
