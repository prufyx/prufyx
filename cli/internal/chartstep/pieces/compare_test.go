// SPDX-License-Identifier: AGPL-3.0-only

package pieces

// Every manifest of these tests is written by hand for the test; none is a copy
// of a project's manifests.

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func deployment(name, image string) string {
	return "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: " + name +
		"\n  namespace: ns\nspec:\n  template:\n    spec:\n      containers:\n      - name: main\n        image: " + image + "\n"
}

func stream(documents ...string) []byte { return []byte(strings.Join(documents, "---\n")) }

const (
	controller = "quay.io/jetstack/cert-manager-controller"
	webhook    = "quay.io/jetstack/cert-manager-webhook"
	injector   = "quay.io/jetstack/cert-manager-cainjector"
)

func release(c, w, i string) []byte {
	return stream(deployment("controller", controller+":"+c), deployment("webhook", webhook+":"+w), deployment("cainjector", injector+":"+i))
}

var install = release("v1.15.0", "v1.15.0", "v1.15.0")

func run(t *testing.T, old, next, published []byte) Result {
	t.Helper()
	result, err := Compare(Input{Old: old, New: next, Install: published})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func reasons(result Result) []Reason {
	var out []Reason
	for _, gap := range result.NotChecked {
		out = append(out, gap.Reason)
	}
	return out
}

func wantGap(t *testing.T, result Result, reason Reason) {
	t.Helper()
	if !slices.Contains(reasons(result), reason) {
		t.Fatalf("no gap %s: %+v", reason, result.NotChecked)
	}
	if result.Complete() {
		t.Fatal("a result with a gap is not complete")
	}
}

func TestControllerRaisedAlone(t *testing.T) {
	old := release("v1.14.0", "v1.14.0", "v1.14.0")
	result := run(t, old, release("v1.15.0", "v1.14.0", "v1.14.0"), install)
	if len(result.Findings) != 1 || !result.Complete() {
		t.Fatalf("%+v", result)
	}
	finding := result.Findings[0]
	if finding.Direction != ToRaised || len(finding.Uses) != 3 || len(finding.Suggestions) != 2 {
		t.Fatalf("%+v", finding)
	}
	want := []string{webhook + ":v1.15.0", injector + ":v1.15.0"}
	for index, suggestion := range finding.Suggestions {
		if suggestion.Suggested != want[index] || suggestion.Container != "main" ||
			suggestion.Path != "spec.template.spec.containers[0].image" || suggestion.Object.Namespace != "ns" {
			t.Fatalf("%+v", suggestion)
		}
	}
	// Each document has eleven lines and a separator line follows it; the image
	// is the last of the eleven.
	if place := finding.Suggestions[0].Place; place != (Place{Document: 2, Line: 23}) {
		t.Fatalf("%+v", place)
	}
	if finding.Uses[0].Change != Raised || finding.Uses[1].Change != Unchanged {
		t.Fatalf("%+v", finding.Uses)
	}
	text := finding.Text()
	if !strings.Contains(text, "published install") || strings.Contains(strings.ToLower(text), "fail") || strings.Contains(text, "BLOCKED") {
		t.Fatal(text)
	}
}

func TestOneVersionNoFinding(t *testing.T) {
	old := release("v1.14.0", "v1.14.0", "v1.14.0")
	result := run(t, old, release("v1.15.0", "v1.15.0", "v1.15.0"), install)
	if len(result.Findings) != 0 || !result.Complete() || len(result.Groups) != 1 || len(result.Groups[0].Repositories) != 3 {
		t.Fatalf("%+v", result)
	}
}

func TestSidecarWithItsOwnVersion(t *testing.T) {
	sidecar := deployment("proxy", "quay.io/jetstack/proxy:v0.3.0")
	published := stream(string(install), sidecar)
	result := run(t, published, published, published)
	if len(result.Findings) != 0 || !result.Complete() || len(result.Groups) != 1 || len(result.Groups[0].Repositories) != 3 {
		t.Fatalf("%+v", result)
	}
}

func TestMirroredRegistry(t *testing.T) {
	old := release("v1.14.0", "v1.14.0", "v1.14.0")
	next := []byte(strings.ReplaceAll(string(release("v1.15.0", "v1.14.0", "v1.15.0")), "quay.io/", "mirror.example:5000/"))
	result := run(t, old, next, install)
	if len(result.Findings) != 1 || len(result.Findings[0].Suggestions) != 1 ||
		result.Findings[0].Suggestions[0].Suggested != "mirror.example:5000/jetstack/cert-manager-webhook:v1.15.0" {
		t.Fatalf("%+v", result)
	}
}

func TestMirrorWithAnotherPathIsNotChecked(t *testing.T) {
	next := []byte(strings.ReplaceAll(string(release("v1.15.0", "v1.14.0", "v1.15.0")), "quay.io/jetstack/cert-manager-webhook", "mirror.example/quay/jetstack/cert-manager-webhook"))
	result := run(t, next, next, install)
	if len(result.Findings) != 0 {
		t.Fatalf("%+v", result.Findings)
	}
	wantGap(t, result, OtherRepositoryPath)
	wantGap(t, result, ImageNotSeen)
}

func TestInstallWithoutGroup(t *testing.T) {
	next := release("v1.15.0", "v1.14.0", "v1.14.0")
	for name, published := range map[string][]byte{
		"one image":        []byte(deployment("a", controller+":v1.15.0")),
		"own versions":     release("v1.15.0", "v2.0.0", "v3.0.0"),
		"two prefixes":     stream(deployment("a", "quay.io/a/x:v1.0.0"), deployment("b", "quay.io/b/y:v1.0.0")),
		"two registries":   stream(deployment("a", "quay.io/a/x:v1.0.0"), deployment("b", "ghcr.io/a/y:v1.0.0")),
		"official library": stream(deployment("a", "redis:7.2.0"), deployment("b", "docker.io/library/nginx:7.2.0")),
	} {
		t.Run(name, func(t *testing.T) {
			result := run(t, next, next, published)
			if len(result.Findings) != 0 || len(result.Groups) != 0 {
				t.Fatalf("%+v", result)
			}
			wantGap(t, result, NoGroup)
		})
	}
	result := run(t, next, next, nil)
	wantGap(t, result, NoInstall)
}

func TestDirection(t *testing.T) {
	old := release("v1.14.0", "v1.14.0", "v1.14.0")
	for name, each := range map[string]struct {
		old, next []byte
		want      Direction
	}{
		"both raised to different versions": {old, release("v1.15.0", "v1.16.0", "v1.16.0"), AllChanged},
		"none changed":                      {release("v1.15.0", "v1.14.0", "v1.14.0"), release("v1.15.0", "v1.14.0", "v1.14.0"), NoneChanged},
		"one lowered":                       {old, release("v1.15.0", "v1.13.0", "v1.14.0"), DirectionUnset},
		"two raised versions and one left":  {old, release("v1.15.0", "v1.16.0", "v1.14.0"), DirectionUnset},
		"the one left is higher":            {release("v1.14.0", "v1.17.0", "v1.17.0"), release("v1.15.0", "v1.17.0", "v1.17.0"), DirectionUnset},
		"no old counterpart":                {[]byte(deployment("other", "quay.io/a/b:v1.0.0")), release("v1.15.0", "v1.14.0", "v1.14.0"), DirectionUnset},
	} {
		t.Run(name, func(t *testing.T) {
			result := run(t, each.old, each.next, install)
			if len(result.Findings) != 1 || result.Findings[0].Direction != each.want || len(result.Findings[0].Suggestions) != 0 {
				t.Fatalf("%+v", result.Findings)
			}
			if result.Findings[0].Text() == "" {
				t.Fatal("no text")
			}
		})
	}
}

func TestTagsThatCannotBeCompared(t *testing.T) {
	digest := "@sha256:" + strings.Repeat("a", 64)
	for name, each := range map[string]struct {
		image string
		want  Reason
	}{
		"digest only":  {webhook + digest, DigestOnly},
		"no tag":       {webhook, NotAVersionTag},
		"latest":       {webhook + ":latest", NotAVersionTag},
		"one number":   {webhook + ":20240101", NotAVersionTag},
		"variant":      {webhook + ":v1.15.0-fips", TagVariant},
		"spelling":     {webhook + ":1.15.0", TagVariant},
		"floating":     {webhook + ":v1.15", TagVariant},
		"template":     {"\"" + webhook + ":{{ .Tag }}\"", ContainerNotRead},
		"not an image": {"\"a b c\"", ContainerNotRead},
		"chart text":   {"\"{{ .Values.image }}\"", TemplateText},
	} {
		t.Run(name, func(t *testing.T) {
			next := stream(deployment("controller", controller+":v1.15.0"), deployment("webhook", each.image), deployment("cainjector", injector+":v1.15.0"))
			result, err := Compare(Input{Old: install, New: next, Install: install})
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Findings) != 0 {
				t.Fatalf("%+v", result.Findings)
			}
			wantGap(t, result, each.want)
		})
	}
}

func TestDigestAndSuffixWithholdTheLine(t *testing.T) {
	digest := "@sha256:" + strings.Repeat("a", 64)
	for name, tag := range map[string]string{"digest": "v1.14.0" + digest, "suffix": "v1.14.0-fips"} {
		t.Run(name, func(t *testing.T) {
			// The old render writes the same, so the container was not changed.
			before := release("v1.14.0", tag, "v1.14.0")
			result := run(t, before, release("v1.15.0", tag, "v1.15.0"), install)
			if len(result.Findings) != 1 || result.Findings[0].Direction != ToRaised || len(result.Findings[0].Suggestions) != 0 {
				t.Fatalf("%+v", result.Findings)
			}
			wantGap(t, result, LineNotSuggested)
		})
	}
}

func TestInstallMemberWithoutVersionIsAGap(t *testing.T) {
	published := stream(string(install), deployment("extra", "quay.io/jetstack/extra:latest"))
	result := run(t, install, install, published)
	wantGap(t, result, NotAVersionTag)
	published = stream(string(install), deployment("again", webhook+":v1.14.0"))
	result = run(t, install, install, published)
	wantGap(t, result, TwoVersions)
	// A repository with its own prefix cannot belong to a group.
	published = stream(string(install), deployment("db", "quay.io/other/db:latest"))
	if result := run(t, install, install, published); !result.Complete() {
		t.Fatalf("%+v", result.NotChecked)
	}
}

func TestUnreadableDocumentsAreNeverSilent(t *testing.T) {
	twice := stream(string(install), deployment("webhook", webhook+":v1.14.0"))
	wantGap(t, run(t, install, twice, install), DuplicateObject)

	names := strings.Replace(deployment("webhook", webhook+":v1.15.0"), "      containers:\n", "      containers:\n      - name: main\n        image: "+webhook+":v1.14.0\n", 1)
	wantGap(t, run(t, install, stream(string(install), strings.Replace(names, "name: webhook", "name: second", 1)), install), DuplicateContainer)

	nameless := strings.Replace(deployment("x", webhook+":v1.14.0"), "name: x", "generateName: x", 1)
	wantGap(t, run(t, install, stream(string(install), nameless), install), NameMissing)

	wantGap(t, run(t, install, stream(string(install), "just: text\n"), install), DocumentNotRead)

	empty := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: e\nspec: {}\n"
	wantGap(t, run(t, install, stream(string(install), empty), install), ContainersNotRead)

	items := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\nitems: []\n"
	wantGap(t, run(t, install, stream(string(install), items), install), DocumentNotRead)
}

func TestListItemsAndKinds(t *testing.T) {
	cron := "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: c\nspec:\n  jobTemplate:\n    spec:\n      template:\n        spec:\n          initContainers:\n          - name: i\n            image: " + injector + ":v1.14.0\n          containers:\n          - name: main\n            image: " + webhook + ":v1.15.0\n"
	list := "apiVersion: v1\nkind: List\nitems:\n- apiVersion: apps/v1\n  kind: DaemonSet\n  metadata:\n    name: d\n  spec:\n    template:\n      spec:\n        containers:\n        - name: main\n          image: " + controller + ":v1.15.0\n"
	result := run(t, install, stream(cron, list), install)
	if len(result.Findings) != 1 || len(result.Findings[0].Uses) != 3 {
		t.Fatalf("%+v", result)
	}
	uses := result.Findings[0].Uses
	if uses[0].Path != "spec.jobTemplate.spec.template.spec.initContainers[0].image" || uses[0].Place != (Place{Document: 1, Line: 12}) {
		t.Fatalf("%+v", uses[0])
	}
	if uses[2].Path != "spec.template.spec.containers[0].image" || uses[2].Place.Document != 2 || uses[2].Place.Line != 29 {
		t.Fatalf("%+v", uses[2])
	}
}

func TestRedact(t *testing.T) {
	old := release("v1.14.0", "v1.14.0", "v1.14.0")
	next := release("v1.15.0", "v1.14.0", "v1.14.0")
	next = stream(string(next), deployment("webhook-secretname", webhook+":latest"))
	result, err := Compare(Input{Old: old, New: next, Install: install, Redact: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 || len(result.Findings[0].Suggestions) != 2 || len(result.NotChecked) == 0 {
		t.Fatalf("%+v", result)
	}
	shown := dump(reflect.ValueOf(result))
	for _, private := range []string{"cert-manager", "jetstack", "quay", "secretname", "ns\n", "main", "1.15", "1.14"} {
		if strings.Contains(shown, private) {
			t.Fatalf("%q is shown: %s", private, shown)
		}
	}
}

// dump writes every string of a value on its own line.
func dump(value reflect.Value) string {
	out := ""
	switch value.Kind() {
	case reflect.String:
		return value.String() + "\n"
	case reflect.Struct:
		for index := range value.NumField() {
			out += dump(value.Field(index))
		}
	case reflect.Slice:
		for index := range value.Len() {
			out += dump(value.Index(index))
		}
	}
	return out
}

func TestDeterministic(t *testing.T) {
	old := release("v1.14.0", "v1.14.0", "v1.14.0")
	next := release("v1.15.0", "v1.14.0", "latest")
	first := run(t, old, next, install)
	for range 20 {
		if again := run(t, old, next, install); !reflect.DeepEqual(first, again) {
			t.Fatalf("%+v\n%+v", first, again)
		}
	}
}

func TestInputBounds(t *testing.T) {
	large := append([]byte("a: "), make([]byte, 9<<20)...)
	for name, in := range map[string]Input{
		"no old":        {New: install, Install: install},
		"no new":        {Old: install, Install: install},
		"large":         {Old: install, New: large, Install: install},
		"large install": {Old: install, New: install, Install: large},
		"bad install":   {Old: install, New: install, Install: []byte("a: [\n")},
		"anchors":       {Old: install, New: []byte("a: &x 1\nb: *x\n"), Install: install},
	} {
		if _, err := Compare(in); !errors.Is(err, ErrInput) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestContainerBound(t *testing.T) {
	var out strings.Builder
	out.WriteString("apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n")
	for index := range maxContainers + 1 {
		out.WriteString("  - {name: c" + strings.Repeat("x", index%3) + ", image: a}\n")
	}
	if _, err := Compare(Input{Old: install, New: []byte(out.String()), Install: install}); !errors.Is(err, ErrInput) {
		t.Fatal(err)
	}
}

func TestEveryReasonHasText(t *testing.T) {
	for _, reason := range []Reason{NoInstall, NoGroup, TwoVersions, DocumentNotRead, TemplateText, NameMissing, DuplicateObject,
		ContainersNotRead, ContainerNotRead, DuplicateContainer, DigestOnly, NotAVersionTag, TagVariant, OtherRepositoryPath, ImageNotSeen, LineNotSuggested} {
		if text := reason.Text(); text == "" || text == string(reason) {
			t.Errorf("%s has no text", reason)
		}
	}
}
