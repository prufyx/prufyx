// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// planted stands for a password, key or token the user wrote. No output of
// compare holds it, nor a digest of it. It has the form of an option name, so
// that nothing but its place keeps it from being taken for one.
const planted = "Zq7PlantedWord"

// noPlanted runs compare in every format, with and without --redact, and fails
// when an answer or an error holds the planted word. refusal says whether the
// input is to be refused: a run that ends another way would prove nothing.
func noPlanted(t *testing.T, refusal bool, name, old, next string, args ...string) {
	t.Helper()
	switchCompare(t)
	banned := []string{planted, base64.StdEncoding.EncodeToString([]byte(planted))}
	for _, word := range []string{planted, "-" + planted, "--" + planted, "-x" + planted, "-p" + planted, "--x" + planted} {
		for _, digest := range []string{scanreport.RedactValue(word), scanreport.RedactShort(word)} {
			banned = append(banned, strings.TrimPrefix(digest, "sha256:"))
		}
	}
	oldFile, newFile := renderFile(t, "old.yaml", old), renderFile(t, "new.yaml", next)
	var leaked []string
	for _, format := range []string{"human", "markdown", "json"} {
		for _, redact := range []bool{false, true} {
			full := append([]string{"--old", oldFile, "--new", newFile, "--format", format}, args...)
			where := format
			if redact {
				full, where = append(full, "--redact"), where+" redacted"
			}
			code, stdout, stderr := compareRun(t, full...)
			if refusal != (code == ExitUsage) || !refusal && code != ExitBlocked && code != ExitUnknown {
				t.Errorf("%s (%s): exit %d, refusal wanted %v: %s", name, where, code, refusal, stderr)
				return
			}
			all := strings.ToLower(stdout + "\n" + stderr)
			if slices.ContainsFunc(banned, func(word string) bool { return strings.Contains(all, strings.ToLower(word)) }) {
				leaked = append(leaked, where)
			}
		}
	}
	if len(leaked) > 0 {
		t.Errorf("LEAK %s: %s", name, strings.Join(leaked, ", "))
	}
}

func TestCompareNeverPrintsAWordOfTheCommandLine(t *testing.T) {
	oneDash := func(record map[string]any) map[string]any {
		record["forms"].(map[string]any)["oneDash"] = true
		return record
	}
	// The third set stands in for the records in the program.
	plantShipped(t, oldRecord(), newRecord())
	sets := map[string][]string{
		"two dashes": {"--option-records", writeRecords(t, oldRecord(), newRecord())},
		"one dash":   {"--option-records", writeRecords(t, oneDash(oldRecord()), oneDash(newRecord()))},
		"shipped":    nil,
	}
	w := planted
	spellings := map[string][]any{
		"glued -xW":          {"-x" + w},
		"glued -pW":          {"-p" + w},
		"glued --xW":         {"--x" + w},
		"bare -W":            {"-" + w},
		"bare --W":           {"--" + w},
		"--W=1":              {"--" + w + "=1"},
		"-- W":               {"--", w},
		"-- -W":              {"--", "-" + w},
		"-- --W":             {"--", "--" + w},
		"word then --W":      {"--kept=1", "x", "--" + w},
		"argfile @W":         {"@" + w},
		"positional W":       {w},
		"second positional":  {"--kept=1", "x", w},
		"one word --kept W":  {"--kept " + w},
		"two in one word":    {"--kept=1 --" + w},
		"variable $(W)":      {"$(" + w + ")"},
		"--$(W)":             {"--$(" + w + ")"},
		"--kept=$(W)":        {"--kept=$(" + w + ")"},
		"after empty word":   {"", "--" + w},
		"variable then --W":  {"$(EXTRA)", "--" + w},
		"--kept=x --W again": {"--" + w, "--" + w},
	}
	for _, x := range []string{"kept", "flag", "mystery", "gone", "dir", "no-flag", "never", "old-name", "x"} {
		spellings["--"+x+"=W"] = []any{"--" + x + "=" + w}
		spellings["--"+x+" W"] = []any{"--" + x, w}
		spellings["-"+x+"=W"] = []any{"-" + x + "=" + w}
		spellings["-"+x+" W"] = []any{"-" + x, w}
		spellings["--"+x+" -W"] = []any{"--" + x, "-" + w}
		spellings["--"+x+" --W"] = []any{"--" + x, "--" + w}
		spellings["-"+x+" -W"] = []any{"-" + x, "-" + w}
		spellings["--"+x+"=-W"] = []any{"--" + x + "=-" + w}
		spellings["--"+x+" W -W"] = []any{"--" + x, w, "-" + w}
	}
	names := make([]string, 0, len(spellings))
	for name := range spellings {
		names = append(names, name)
	}
	slices.Sort(names)
	old := demoRender(t, map[string]any{"image": "registry.example/demo:v1.0.0", "args": []any{"serve", "--gone=" + w, "--kept", w}})
	for _, set := range []string{"two dashes", "one dash", "shipped"} {
		args := append(slices.Clone(sets[set]), compareBase...)
		for _, name := range names {
			noPlanted(t, false, set+": "+name, old, newDemo(t, spellings[name]...), args...)
		}
		for name, members := range map[string]map[string]any{
			"shell string":      {"command": []any{"/bin/sh", "-c"}, "args": []any{"demo serve --kept " + w + " --" + w}},
			"args as a string":  {"args": "serve --" + w},
			"command string":    {"command": "demo --" + w, "args": []any{"serve", "--kept=1"}},
			"command word":      {"command": []any{w}, "args": []any{"serve", "--kept=1"}},
			"command flag":      {"command": []any{"demo", "serve", "--" + w}},
			"subcommand":        {"args": []any{w, "--kept=1"}},
			"non-word in args":  {"args": []any{"serve", 7, "--" + w}},
			"env value":         {"args": []any{"serve", "--kept=$(TOKEN)", "$(TOKEN)", "--$(TOKEN)"}, "env": []any{map[string]any{"name": "TOKEN", "value": w}}},
			"env value unused":  {"args": []any{"serve", "--kept=1"}, "env": []any{map[string]any{"name": "DB_PASSWORD", "value": w}, map[string]any{"name": "API_KEY", "value": "--" + w}}},
			"env not a list":    {"args": []any{"serve"}, "env": map[string]any{"API_TOKEN": w}},
			"envFrom not list":  {"args": []any{"serve"}, "envFrom": map[string]any{"token": w}},
			"mounted over":      {"args": []any{"serve", "--" + w}, "volumeMounts": []any{map[string]any{"name": "v", "mountPath": "/bin"}}},
			"by another digest": {"image": "registry.example/demo@sha256:" + strings.Repeat("9", 64), "args": []any{"serve", "--" + w}},
		} {
			if members["image"] == nil {
				members["image"] = "registry.example/demo:v2.0.0"
			}
			noPlanted(t, false, set+": "+name, old, demoRender(t, members), args...)
		}
	}
}

// Every object of a render that holds a value: none of it is in an answer.
func TestCompareNeverPrintsAValueOfAnObject(t *testing.T) {
	object := func(value map[string]any) string {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw) + "\n---\n"
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(planted))
	meta := func(name string) map[string]any { return map[string]any{"name": name, "namespace": "shop"} }
	// side writes every kind of object with value where a value stands.
	side := func(value, tag string, immutable bool) string {
		// Each program's tag names the version a step declares for it: a
		// declared version that contradicts its tag is refused.
		tagOfStep := func(before, after string) string {
			switch tag {
			case "v2.55.1":
				return before
			case "v3.0.0":
				return after
			}
			return tag
		}
		secret := map[string]any{"apiVersion": "v1", "kind": "Secret", "metadata": meta("db"), "type": "Opaque",
			"immutable": immutable, "data": map[string]any{"password": base64.StdEncoding.EncodeToString([]byte(value))},
			"stringData": map[string]any{"token": value}}
		config := map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": meta("settings"), "immutable": immutable,
			"data": map[string]any{"password": value, "api-token": value, "tls.key": value,
				"prometheus.yml": "global: {}\nremote_write:\n  - url: http://a\n    basic_auth:\n      password: " + value + "\n"},
			"binaryData": map[string]any{"client.crt": base64.StdEncoding.EncodeToString([]byte(value))}}
		container := func(name, image string) map[string]any {
			return map[string]any{"name": name, "image": image,
				"args": []any{"--password=" + value, "--token", value, "--config.file=/etc/p/prometheus.yml"},
				"env":  []any{map[string]any{"name": "DB_PASSWORD", "value": value}}}
		}
		template := func(name, image string) map[string]any {
			return map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": name}},
				"spec": map[string]any{"containers": []any{container(name, image)},
					"volumes": []any{map[string]any{"name": "c", "configMap": map[string]any{"name": "settings"}}}}}
		}
		workload := func(kind, name, image string) string {
			return object(map[string]any{"apiVersion": "apps/v1", "kind": kind, "metadata": meta(name),
				"spec": map[string]any{"selector": map[string]any{"matchLabels": map[string]any{"app": name}}, "template": template(name, image)}})
		}
		job := object(map[string]any{"apiVersion": "batch/v1", "kind": "Job", "metadata": meta("migrate"),
			"spec": map[string]any{"template": template("migrate", "registry.example/demo:"+tag)}})
		custom := object(map[string]any{"apiVersion": "example.io/v1", "kind": "Store", "metadata": meta("s"),
			"spec": map[string]any{"password": value, "version": value, "image": "registry.example/demo:" + tag}})
		return object(secret) + object(config) + job + custom +
			workload("Deployment", "prometheus", "quay.io/prometheus/prometheus:"+tag) +
			workload("StatefulSet", "thanos", "quay.io/thanos/thanos:"+tagOfStep("v0.37.2", "v0.38.0")) +
			workload("Deployment", "cortex", "quay.io/cortexproject/cortex:"+tagOfStep("v1.17.1", "v1.18.0"))
	}
	records := writeRecords(t, oldRecord(), newRecord())
	plantShipped(t, oldRecord(), newRecord())
	for _, step := range [][]string{
		{"--from", "prometheus=2.55.1", "--to", "prometheus=3.0.0", "--from", "thanos=0.37.2", "--to", "thanos=0.38.0",
			"--from", "cortex=1.17.1", "--to", "cortex=1.18.0"},
		nil,
	} {
		args := append(append([]string{"--option-records", records, "--cluster-matches-old", "--from", "kubernetes=1.33.0",
			"--distribution", "official_upstream"}, compareBase...), step...)
		for _, immutable := range []bool{false, true} {
			for name, values := range map[string][2]string{"new value": {"before", planted}, "old value": {planted, "after"},
				"same value": {planted, planted}} {
				noPlanted(t, false, "objects, "+name, side(values[0], "v2.55.1", immutable), side(values[1], "v3.0.0", immutable)+"# new\n", args...)
					// The same without the flag: the records in the program.
					noPlanted(t, false, "objects, shipped, "+name, side(values[0], "v2.55.1", immutable), side(values[1], "v3.0.0", immutable)+"# new\n", args[2:]...)
			}
		}
	}
	// The encoded form is a value too.
	noPlanted(t, false, "encoded", side(encoded, "v1.0.0", true), side("x", "v2.0.0", true), compareBase...)
}

// A render that is refused is refused without a word of its content.
func TestCompareRefusalHoldsNoValue(t *testing.T) {
	good := compareDeployment
	args := append([]string{"--option-records", writeRecords(t, oldRecord(), newRecord())}, compareBase...)
	for name, bad := range map[string]string{
		"duplicate key":    "kind: Secret\nkind: " + planted + "\n",
		"bad yaml":         "password: \"" + planted + "\n  : [\n",
		"merge key":        "a: &a {password: " + planted + "}\nb:\n  <<: *a\n",
		"unknown alias":    "password: *" + planted + "\n",
		"duplicate secret": "data:\n  " + planted + ": a\n  " + planted + ": b\n",
		"scalar":           planted + "\n",
		"tab":              "a:\n\t" + planted + "\n",
		"bad tag":          "a: !!int " + planted + "\n",
	} {
		noPlanted(t, true, name, good, bad, args...)
		// After an object, a scalar and a wrongly tagged value are read past
		// without a refusal.
		noPlanted(t, name != "scalar" && name != "bad tag", name+" after an object", good, good+"# new\n---\n"+bad, args...)
	}
}
