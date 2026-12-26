// SPDX-License-Identifier: AGPL-3.0-only

package checkchange

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/communityapp"
	"github.com/prufyx/prufyx/cli/internal/rendercompare"
	"github.com/prufyx/prufyx/cli/internal/scanrun"
	"github.com/prufyx/prufyx/cli/internal/updaterender"
)

// versionMarks anywhere in a field name, or in one above it, make any value a
// version.
var versionMarks = []string{"version", "tag", "image", "revision", "chart", "release", "channel", "sha", "ref", "hash", "semver", "digest",
	"amiselectorterms"}

// noVersionWords hold one of the marks and say nothing of a version. They are
// taken out of a name before it is read, the longer ones first.
var noVersionWords = []string{"preferredduringscheduling", "imagepullpolicy", "imagepullsecrets", "revisionhistorylimit", "refreshinterval",
	"percentage", "percent", "sharding", "staging", "shared", "prefix", "stage"}

// noVersionKeys are whole field names that hold one of the marks and say nothing
// of a version. As a part of a longer name they count.
var noVersionKeys = []string{"secretkeyref", "secretref", "configmapkeyref", "secretstoreref", "remoteref", "issuerref", "parentrefs", "backendrefs"}

func versionName(key string) bool {
	name := strings.ToLower(key)
	// rev, also as istio.io/rev, is the revision of what is installed.
	if name == "rev" || strings.HasSuffix(name, "/rev") {
		return true
	}
	if slices.Contains(noVersionKeys, name) {
		return false
	}
	for _, word := range noVersionWords {
		name = strings.ReplaceAll(name, word, " ")
	}
	return slices.ContainsFunc(versionMarks, func(mark string) bool { return strings.Contains(name, mark) })
}

// The uses of .Chart that a change of the chart's own version may meet.
var (
	chartUse     = regexp.MustCompile(`\.Chart\b|"Chart"`)
	chartName    = regexp.MustCompile(`\.Chart\.Name\b`)
	chartLabel   = regexp.MustCompile(`^\s*helm\.sh/chart:\s*"?(\{\{[^{}]*\}\}|[-_.])+"?\s*$`)
	versionLabel = regexp.MustCompile(`^\s*app\.kubernetes\.io/version:\s*\{\{-?\s*\.Chart\.(AppVersion|Version)(\s*\|\s*quote)?\s*-?\}\}\s*$`)
	versionIf    = regexp.MustCompile(`^\s*\{\{-?\s*if\s+\.Chart\.AppVersion\s*-?\}\}\s*$`)
	chartDefine  = regexp.MustCompile(`^\s*\{\{-?\s*define\s+"([^"]*\.chart)"\s*-?\}\}\s*$`)
	chartPrint   = regexp.MustCompile(`^\s*\{\{-?\s*printf\s+"%s-%s"\s+\.Chart\.Name\s+\.Chart\.Version(\s*\|\s*replace\s+"\+"\s+"_")?` +
		`(\s*\|\s*trunc\s+63)?(\s*\|\s*trimSuffix\s+"-")?\s*-?\}\}\s*$`)
	defined  = regexp.MustCompile(`\bdefine\s+"([^"]*)"`)
	included = regexp.MustCompile(`\b(?:include|template)\s+"([^"]*)"`)
	computed = regexp.MustCompile(`\b(?:include|template)\s+[^"\s]`)
)

// versionUnused says that nothing the chart in dir deploys takes up the chart's
// own version, apart from the two standard labels. What cannot be read, or calls
// a template that is not in the chart, can.
func versionUnused(dir string, sides [2]folder) (bool, error) {
	prefix := dir + "/"
	if dir == "." {
		prefix = ""
	}
	defines, includes, helpers := map[string]bool{}, map[string]bool{}, map[string]bool{}
	var others []string
	dynamic := false
	for _, side := range sides {
		for _, file := range slices.Sorted(maps.Keys(side.entries)) {
			rel, below := strings.CutPrefix(file, prefix)
			base := path.Base(rel)
			// The helm-docs template and the snapshots of helm unittest are not
			// rendered.
			if !below || rel == "Chart.yaml" || rel == "Chart.lock" || base == "NOTES.txt" || isDocumentationName(rel) && !isTemplate(rel) ||
				rel == "README.md.gotmpl" || strings.HasPrefix(rel, "tests/__snapshot__/") && strings.HasSuffix(rel, ".snap") {
				continue
			}
			if side.entries[file].kind != regular || strings.HasSuffix(rel, ".tgz") {
				return false, nil
			}
			raw, err := side.read(file)
			if err != nil {
				return false, err
			}
			var written []string
			for _, line := range strings.Split(string(raw), "\n") {
				// A comment of a values file is not evaluated; in a template it is.
				if yamlName(rel) && !isTemplate(rel) && strings.HasPrefix(strings.TrimSpace(line), "#") {
					continue
				}
				if strings.TrimSpace(line) != "" {
					written = append(written, strings.TrimRight(line, "\r"))
				}
			}
			for i, line := range written {
				for _, found := range defined.FindAllStringSubmatch(line, -1) {
					defines[found[1]] = true
				}
				for _, found := range included.FindAllStringSubmatch(line, -1) {
					includes[found[1]] = true
				}
				dynamic = dynamic || computed.MatchString(line) && !strings.Contains(line, ".Template.BasePath")
				others = append(others, line)
				if !chartUse.MatchString(chartName.ReplaceAllString(line, "")) || chartLabel.MatchString(line) ||
					versionLabel.MatchString(line) || versionIf.MatchString(line) {
					continue
				}
				// The usual helper of the helm.sh/chart label.
				if chartPrint.MatchString(line) && i > 0 {
					if helper := chartDefine.FindStringSubmatch(written[i-1]); helper != nil {
						helpers[helper[1]] = true
						continue
					}
				}
				return false, nil
			}
		}
	}
	for name := range includes {
		if !defines[name] {
			return false, nil
		}
	}
	for helper := range helpers {
		label := regexp.MustCompile(`^\s*helm\.sh/chart:\s*\{\{-?\s*(include|template)\s+"` + regexp.QuoteMeta(helper) + `"\s+[.$]\s*-?\}\}\s*$`)
		quoted := `"` + helper + `"`
		if dynamic || slices.ContainsFunc(others, func(line string) bool {
			return strings.Contains(line, quoted) && !label.MatchString(line) && !chartDefine.MatchString(line)
		}) {
			return false, nil
		}
	}
	return true, nil
}

// ownVersionUnused says that a Chart.yaml whose own version moved moves nothing
// that is deployed with it. Every other file says yes.
func ownVersionUnused(name string, sides [2]folder) (bool, error) {
	if path.Base(name) != "Chart.yaml" {
		return true, nil
	}
	var version [2]string
	for i, side := range sides {
		raw, err := side.read(name)
		if err != nil {
			return false, err
		}
		read, ok := values(raw)
		if !ok {
			return false, nil
		}
		version[i] = read[`0/"version"`].value
	}
	if version[0] == version[1] {
		return true, nil
	}
	return versionUnused(path.Dir(name), sides)
}

// chartVersionOnly says that a Chart.yaml differs in nothing but the chart's own
// version, beside a change of the values of that chart, and that nothing the
// chart deploys takes up that version.
func chartVersionOnly(name string, sides [2]folder) (bool, error) {
	dir := path.Dir(name)
	beside := path.Join(dir, "values.yaml")
	old, inBefore := sides[0].entries[beside]
	next, inAfter := sides[1].entries[beside]
	if path.Base(name) != "Chart.yaml" || !inBefore || !inAfter || old == next || !stepOnly(name, sides, updaterender.Plan{}) {
		return false, nil
	}
	return versionUnused(dir, sides)
}

// sameMeaning are the only moves of an apiVersion alone that pass: the two
// versions have the same fields with the same meaning. A disruption budget with
// an empty selector and an autoscaler of autoscaling/v1 do not.
var sameMeaning = func() map[[3]string]bool {
	out := map[[3]string]bool{
		{"CronJob", "batch/v1beta1", "batch/v1"}:                               true,
		{"HorizontalPodAutoscaler", "autoscaling/v2beta2", "autoscaling/v2"}:   true,
		{"PriorityClass", "scheduling.k8s.io/v1beta1", "scheduling.k8s.io/v1"}: true,
		{"RuntimeClass", "node.k8s.io/v1beta1", "node.k8s.io/v1"}:              true,
		{"StorageClass", "storage.k8s.io/v1beta1", "storage.k8s.io/v1"}:        true,
	}
	for _, kind := range []string{"Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"} {
		out[[3]string{kind, "rbac.authorization.k8s.io/v1beta1", "rbac.authorization.k8s.io/v1"}] = true
	}
	return out
}()

// addable are the objects, by apiVersion and kind, that may be added: those that
// do nothing by themselves, and a few that change how what runs is reached,
// scaled or allowed. Network policies and cluster-wide RBAC are none of them.
var addable = map[[2]string]bool{
	{"v1", "ConfigMap"}: true, {"v1", "ServiceAccount"}: true, {"v1", "Secret"}: true, {"v1", "Namespace"}: true, {"v1", "Service"}: true,
	{"networking.k8s.io/v1", "Ingress"}: true, {"rbac.authorization.k8s.io/v1", "Role"}: true,
	{"rbac.authorization.k8s.io/v1", "RoleBinding"}: true, {"policy/v1", "PodDisruptionBudget"}: true,
	{"autoscaling/v2", "HorizontalPodAutoscaler"}: true,
}

// references are the places of an added object that name another object of the
// cluster. Their field names read like versions; only their values are read.
var references = map[string]*regexp.Regexp{
	"RoleBinding":             regexp.MustCompile(`^("roleRef"/"(apiGroup|kind|name)"|"subjects"/[0-9]+/"(apiGroup|kind|name|namespace)")$`),
	"HorizontalPodAutoscaler": regexp.MustCompile(`^"spec"/"scaleTargetRef"/"(apiVersion|kind|name)"$`),
}

// objects are the fields of each document of a file by the kind, namespace and
// name of its object. It is false when a document is no object named once.
func objects(raw []byte) (map[string]map[string]field, bool) {
	read, ok := values(raw)
	if !ok {
		return nil, false
	}
	documents := map[string]map[string]field{}
	for at, value := range read {
		document, rest, _ := strings.Cut(at, "/")
		if documents[document] == nil {
			documents[document] = map[string]field{}
		}
		documents[document][rest] = value
	}
	out := map[string]map[string]field{}
	for _, fields := range documents {
		// An empty document.
		if only, ok := fields[""]; ok && len(fields) == 1 && (only.value == "" || only.value == "null") {
			continue
		}
		kind, name := fields[`"kind"`].value, fields[`"metadata"/"name"`].value
		id := kind + "\x00" + fields[`"metadata"/"namespace"`].value + "\x00" + name
		if fields[`"apiVersion"`].value == "" || kind == "" || kind == "List" || name == "" || out[id] != nil {
			return nil, false
		}
		out[id] = fields
	}
	return out, true
}

// newObjects says that all that is new in a file that can name a version is the
// apiVersion of an object, between two versions of the same meaning and with
// nothing else of it changed, or an added object of an addable kind without a
// version-like field. Whether the API is served is not said here.
func newObjects(before, after []byte) bool {
	old, okOld := objects(before)
	next, okNext := objects(after)
	if !okOld || !okNext {
		return false
	}
	moved := false
	for id, was := range old {
		is, kept := next[id]
		if !kept {
			return false
		}
		otherAPI := was[`"apiVersion"`].value != is[`"apiVersion"`].value
		moved = moved || otherAPI
		if otherAPI && (len(was) != len(is) || !sameMeaning[[3]string{is[`"kind"`].value, was[`"apiVersion"`].value, is[`"apiVersion"`].value}]) {
			return false
		}
		for _, sides := range [2][2]map[string]field{{was, is}, {is, was}} {
			for at, value := range sides[0] {
				other, ok := sides[1][at]
				if ok && other == value || at == `"apiVersion"` {
					continue
				}
				if otherAPI || !harmless(value) {
					return false
				}
			}
		}
	}
	for id, is := range next {
		if old[id] != nil {
			continue
		}
		moved = true
		kind := is[`"kind"`].value
		if !addable[[2]string{is[`"apiVersion"`].value, kind}] {
			return false
		}
		reference := references[kind]
		for at, value := range is {
			if at == `"apiVersion"` || at == `"kind"` {
				continue
			}
			if reference != nil && reference.MatchString(at) {
				value = field{value: value.value}
			}
			if !harmless(value) {
				return false
			}
		}
	}
	return moved
}

// provenServed says that the Kubernetes version given with --to serves every
// object of the file. Without --to, or when the check could not be done, it does
// not.
func provenServed(ctx context.Context, o Options, raw []byte) (bool, error) {
	// The flags alone: a configured target makes no file pass here.
	declared := flagged(o, updaterender.Plan{})
	if !slices.Contains(declared, "--to") {
		return false, nil
	}
	work, err := os.MkdirTemp("", "prufyx-served-")
	if err != nil {
		return false, errWork
	}
	defer os.RemoveAll(work)
	old, next := filepath.Join(work, "old.yaml"), filepath.Join(work, "new.yaml")
	if os.WriteFile(old, []byte("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: prufyx-none}\n"), 0o600) != nil ||
		os.WriteFile(next, raw, 0o600) != nil {
		return false, errWork
	}
	args := append([]string{"compare", "--old", old, "--new", next, "--plain-files", "--format", "json", "--fail-on", scanrun.FailOnNone}, declared...)
	var out bytes.Buffer
	code := communityapp.RunCLI(ctx, args, &out, io.Discard, o.Version)
	if code == communityapp.ExitIntegrity {
		return false, fmt.Errorf("the comparison failed the knowledge integrity check")
	}
	var compared rendercompare.Report
	if code != communityapp.ExitOK || json.Unmarshal(out.Bytes(), &compared) != nil || compared.Schema != rendercompare.Schema {
		return false, nil
	}
	return slices.ContainsFunc(compared.Checks, func(check rendercompare.Check) bool {
		return check.ID == "api-versions" && check.Done && len(check.Findings) == 0
	}), nil
}
