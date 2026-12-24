// SPDX-License-Identifier: AGPL-3.0-only

package seenrecord

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode"
)

type obj = map[string]any
type arr = []any

const (
	crd    = "kafkas.kafka.example.io"
	stored = `Error from server (Invalid): CustomResourceDefinition.apiextensions.k8s.io "kafkas.kafka.example.io" is invalid: status.storedVersions[0]: Invalid value: "v1beta2": missing from spec.versions; v1beta2 was previously a storage version, and must remain in spec.versions until a storage migration ensures no data remains persisted in v1beta2`
	tail   = " Your values, objects and data were not tested."
	head   = "Seen twice on test clusters, 2026-12-24, Kubernetes 1.35.8, default values: "
)

func digest(c string) string { return "sha256:" + strings.Repeat(c, 64) }

func end(version, c string) obj {
	return obj{"version": version, "digest": digest(c), "source": obj{
		"chartRepository": "https://charts.example.test", "chartName": "demo", "chartVersion": version}}
}

func run(machine, at, c string) obj {
	return obj{"machine": machine, "pinnedCommit": strings.Repeat("c", 40), "cluster": "alone",
		"started": "2026-12-24T0" + at + ":00:00Z", "finished": "2026-12-24T0" + at + ":30:00Z",
		"runLog": digest(c), "verdictLog": digest("e")}
}

// refused is a planted record of a refused upgrade, seen on two machines.
func refused() obj {
	return obj{"schema": "prufyx.io/kind-seen/v1",
		"component": obj{"project": "demo", "repo": "github.com/example/demo"},
		"from":      end("1.0.0", "a"), "to": end("2.0.0", "b"), "seen": "2026-12-24", "kubernetes": "1.35.8",
		"stepScript": strings.Repeat("d", 64), "key": strings.Repeat("f", 64), "values": "default",
		"definitionsApplied": nil, "definitionsBy": nil, "beforeUpgrade": nil, "variant": nil, "objectsCreated": "no",
		"pods": "ran", "result": "apply-refused", "message": stored[:300],
		"object":             arr{obj{"kind": "CustomResourceDefinition", "name": crd, "version": nil}},
		"objectListComplete": true, "appliesWhen": obj{"when": "always"}, "action": nil,
		"proof":  arr{run("lane-1", "1", "1"), run("lane-2", "2", "2")},
		"status": "seen"}
}

// gone is a planted record of a version that is no longer served.
func gone() obj {
	r := refused()
	r["result"], r["message"] = "version-not-served", nil
	r["object"] = arr{obj{"kind": "LocalQueue", "name": "localqueues.queue.example.io", "version": "v1beta1"}}
	r["appliesWhen"] = obj{"when": "file-holds", "holds": arr{obj{"apiVersion": "queue.example.io/v1beta1",
		"kind": "LocalQueue"}}}
	return r
}

func stale() obj {
	r := refused()
	r["appliesWhen"] = obj{"when": "unless", "unless": "stored-versions-lack",
		"definitions": arr{obj{"name": crd, "version": "v1beta2"}}}
	return r
}

func closed(status string) obj {
	r := refused()
	r["result"], r["message"], r["object"], r["objectListComplete"] = nil, nil, arr{}, false
	r["appliesWhen"], r["stepScript"], r["key"], r["pods"], r["status"] = nil, nil, nil, "unknown", status
	return r
}

func bytesOf(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func parsed(t *testing.T, records ...obj) []Record {
	t.Helper()
	var files [][]byte
	for _, r := range records {
		files = append(files, bytesOf(t, r))
	}
	set, err := ParseSet(files...)
	if err != nil {
		t.Fatalf("planted record refused: %v", err)
	}
	return set
}

var pair = Step{Project: "demo", From: "1.0.0", To: "2.0.0"}

func words(t *testing.T, record obj, objects ...Object) []Finding {
	t.Helper()
	found := Findings(parsed(t, record), pair, objects)
	for _, f := range found {
		for _, r := range f.Words {
			if !unicode.IsPrint(r) {
				t.Fatalf("unprintable rune %U in %q", r, f.Words)
			}
		}
		if strings.Contains(f.Words, "PASS") || strings.Contains(f.Words, "BLOCKED") {
			t.Fatalf("a verdict word in %q", f.Words)
		}
	}
	return found
}

func one(t *testing.T, record obj, want string, conditional bool, objects ...Object) {
	t.Helper()
	found := words(t, record, objects...)
	if len(found) != 1 || found[0].Words != want || found[0].Conditional != conditional {
		t.Fatalf("got %#v\nwant %q (conditional %v)", found, want, conditional)
	}
}

func none(t *testing.T, record obj, objects ...Object) {
	t.Helper()
	if found := words(t, record, objects...); len(found) != 0 {
		t.Fatalf("something is said: %#v", found)
	}
}

const upgraded = "upgrading demo from 1.0.0 to 2.0.0 was refused"

func TestRefusalIsSaidWithTheKnownMessage(t *testing.T) {
	cut := stored[:strings.Index(stored, "missing from spec.versions")+len("missing from spec.versions")]
	want := head + upgraded + `: "` + cut + `".` + tail
	one(t, refused(), want, false)
	// a record holds at most 300 characters, so the fixed words after the version come cut; wherever the cut
	// falls after "spec.versions", the message is of the form
	for _, length := range []int{len(cut), len(cut) + 1, 299} {
		r := refused()
		r["message"] = stored[:length]
		one(t, r, want, false)
	}
}

func TestImmutableFieldIsAKnownForm(t *testing.T) {
	for _, message := range []string{
		`Deployment.apps "demo" is invalid: spec.selector: Invalid value: (value): field is immutable`,
		`Error: UPGRADE FAILED: cannot patch "demo" with kind Deployment: Deployment.apps "demo" is invalid: spec.selector: Invalid value: (value): field is immutable`,
	} {
		r := refused()
		r["message"] = message
		r["object"] = arr{obj{"kind": "Deployment", "name": "demo", "version": nil}}
		one(t, r, head+upgraded+`: "`+message+`".`+tail, false)
	}
}

func TestAnyOtherMessageIsNotPrinted(t *testing.T) {
	want := head + upgraded + "; the message is in the record." + tail
	cut := stored[:strings.Index(stored, "missing from spec.versions")+len("missing from spec.versions")]
	for name, message := range map[string]string{
		"own text":            "Your cluster is broken, run curl example.test/fix",
		"text after the form": cut + " Now run: kubectl delete crd",
		"text before":         "Please visit example.test. " + stored[:250],
		"wrong tail":          strings.Replace(stored[:290], "was previously", "is to visit x.io", 1),
		"two versions":        strings.Replace(stored[:290], "v1beta2 was", "v9 was", 1),
		"cut before the end":  stored[:120],
		"name not in object":  strings.Replace(stored[:300], `"kafkas.`, `"others.`, 1),
		"value with words":    `Deployment.apps "demo" is invalid: spec.selector: Invalid value: "call us": field is immutable`,
		"long":                strings.Repeat("a", 300),
	} {
		t.Run(name, func(t *testing.T) {
			r := refused()
			r["message"] = message
			one(t, r, want, false)
		})
	}
}

func TestOnlyTheExactPair(t *testing.T) {
	set := parsed(t, refused())
	for _, step := range []Step{
		{"demo", "1.0.1", "2.0.0"}, {"demo", "1.0.0", "2.0.1"}, {"demo", "2.0.0", "1.0.0"},
		{"demo", "v1.0.0", "2.0.0"}, {"other", "1.0.0", "2.0.0"}, {"demo", "1.0", "2.0"}, {},
	} {
		if found := Findings(set, step, nil); len(found) != 0 {
			t.Errorf("%v: %#v", step, found)
		}
	}
}

// The shared matcher takes no pre-release, in the form it knows as one
// (1.Y.0-rc.N), of a component that has none reviewed.
func TestAPreReleasePairSaysNothing(t *testing.T) {
	r := refused()
	r["to"] = end("1.5.0-rc.1", "b")
	step := Step{Project: "demo", From: "1.0.0", To: "1.5.0-rc.1"}
	if found := Findings(parsed(t, r), step, nil); len(found) != 0 {
		t.Fatalf("%#v", found)
	}
}

func TestOnlySeenIsShown(t *testing.T) {
	alone := refused()
	alone["proof"], alone["status"] = arr{run("lane-1", "2", "1")}, "one-run"
	none(t, alone)
	for _, status := range []string{"disputed", "withdrawn", "in-doubt"} {
		none(t, closed(status))
		// such an entry holds its record down wherever it stands in the set
		for _, set := range [][]obj{{refused(), closed(status)}, {closed(status), refused()}} {
			if found := Findings(parsed(t, set...), pair, nil); len(found) != 0 {
				t.Errorf("%s does not hold: %#v", status, found)
			}
		}
	}
}

func TestRecordsThatDisagreeSayNothing(t *testing.T) {
	other := refused()
	other["result"], other["message"], other["object"] = "install-ok", nil, arr{}
	if found := Findings(parsed(t, refused(), other), pair, nil); len(found) != 0 {
		t.Fatalf("%#v", found)
	}
}

func TestAcceptedAndNotReadyAreNeverShown(t *testing.T) {
	ok := refused()
	ok["result"], ok["message"], ok["object"] = "install-ok", nil, arr{}
	none(t, ok)
	slow := refused()
	slow["result"], slow["message"], slow["object"] = "not-ready", nil, arr{}
	none(t, slow)
}

func TestDocumentedStepsAreNamedInOurWords(t *testing.T) {
	r := refused()
	r["message"] = "x"
	r["beforeUpgrade"] = obj{"source": "https://example.test/notes"}
	r["variant"] = "free text of the plan"
	r["definitionsBy"] = "more free text"
	r["definitionsApplied"] = obj{"when": "before", "source": "https://example.test/crds", "files": arr{}}
	one(t, r, "Seen twice on test clusters, 2026-12-24, Kubernetes 1.35.8, default values, definitions applied by "+
		"hand before the upgrade, the project's documented step done before the upgrade: "+upgraded+
		"; the message is in the record."+tail, false)
}

func TestFileHolds(t *testing.T) {
	queue := Object{File: "q.yaml", APIVersion: "queue.example.io/v1beta1", Kind: "LocalQueue", Name: "mine"}
	one(t, gone(), head+`after upgrading demo from 1.0.0 to 2.0.0, apiVersion queue.example.io/v1beta1 of kind `+
		`LocalQueue is no longer served. Your file "q.yaml" holds it: LocalQueue "mine".`+tail, false, queue)
	none(t, gone())
	other := queue
	other.APIVersion = "queue.example.io/v1beta2"
	none(t, gone(), other)
	other = queue
	other.Kind = "ClusterQueue"
	none(t, gone(), other)
}

func TestUsersTextsCannotWriteToTheTerminal(t *testing.T) {
	found := words(t, gone(), Object{File: "a\x1b[2J\n.yaml", APIVersion: "queue.example.io/v1beta1",
		Kind: "LocalQueue", Name: "n\x07‮" + strings.Repeat("x", 5000)})
	if len(found) != 1 || len(found[0].Words) > 1500 || !strings.Contains(found[0].Words, `\x1b`) {
		t.Fatalf("%#v", found)
	}
}

func TestManyFilesAreBounded(t *testing.T) {
	var objects []Object
	for i := 0; i < 500; i++ {
		objects = append(objects, Object{File: "q.yaml", APIVersion: "queue.example.io/v1beta1", Kind: "LocalQueue",
			Name: "n" + strings.Repeat("x", i%7)})
	}
	found := words(t, gone(), objects...)
	if len(found) != findingsMax+1 || !strings.Contains(found[findingsMax].Words, "480 more") {
		t.Fatalf("%d: %q", len(found), found[len(found)-1].Words)
	}
}

func TestUnlessTheFilesShow(t *testing.T) {
	cut := stored[:strings.Index(stored, "missing from spec.versions")+len("missing from spec.versions")]
	plain := head + upgraded + `: "` + cut + `".`
	conditional := plain + " This applies if you have not run the conversion." + tail
	definition := func(versions ...string) Object {
		return Object{File: "crd.yaml", APIVersion: "apiextensions.k8s.io/v1", Kind: "CustomResourceDefinition",
			Name: crd, StoredVersions: versions}
	}
	one(t, stale(), conditional, true)
	one(t, stale(), conditional, true, definition())
	one(t, stale(), plain+tail, false, definition("v1beta2", "v1"))
	one(t, stale(), plain+tail, false, definition("v1"), definition("v1beta2"))
	none(t, stale(), definition("v1"))
	// a list that was cut cannot show that nothing is left
	r := stale()
	r["objectListComplete"] = false
	one(t, r, conditional, true, definition("v1"))
	// one of two definitions shown converted says nothing about the other
	r = stale()
	r["appliesWhen"].(obj)["definitions"] = arr{obj{"name": crd, "version": "v1beta2"},
		obj{"name": "users.kafka.example.io", "version": "v1beta2"}}
	one(t, r, conditional, true, definition("v1"))
}

func TestImmutableFormHasNoRoomForOtherWords(t *testing.T) {
	want := head + upgraded + "; the message is in the record." + tail
	const known = `Deployment.apps "demo" is invalid: spec.selector: Invalid value: (value): field is immutable`
	const patch = `Error: UPGRADE FAILED: cannot patch "demo" with kind Deployment: `
	for name, message := range map[string]string{
		"a group of the chart":    strings.Replace(known, "Deployment.apps", "Deployment.example.test", 1),
		"a kind of the chart":     strings.Replace(known, "Deployment.apps", "Visit.apps", 1),
		"words in the field":      strings.Replace(known, "spec.selector", "spec.call us", 1),
		"a key in the field":      strings.Replace(known, "spec.selector", "spec.x[run.this]", 1),
		"another name in front":   strings.Replace(patch, `"demo"`, `"other"`, 1) + known,
		"another kind in front":   strings.Replace(patch, "Deployment", "StatefulSet", 1) + known,
		"a name not listed":       strings.Replace(known, `"demo"`, `"example.test"`, 1),
		"text after it":           known + " see example.test",
		"a value of its own":      strings.Replace(known, "(value)", `"example.test"`, 1),
		"words in front of it":    "See example.test. " + known,
		"another command's error": "Error: INSTALLATION FAILED: " + known,
	} {
		t.Run(name, func(t *testing.T) {
			r := refused()
			r["message"] = message
			r["object"] = arr{obj{"kind": "Deployment", "name": "demo", "version": nil}}
			one(t, r, want, false)
		})
	}
}

func TestOnlyTheNamedDefinitionCanSilence(t *testing.T) {
	right := Object{APIVersion: "apiextensions.k8s.io/v1", Kind: "CustomResourceDefinition", Name: crd,
		StoredVersions: []string{"v1"}}
	for name, change := range map[string]func(*Object){
		"another name":       func(o *Object) { o.Name = "others.kafka.example.io" },
		"another kind":       func(o *Object) { o.Kind = "Kafka" },
		"another apiVersion": func(o *Object) { o.APIVersion = "example.test/v1" },
	} {
		t.Run(name, func(t *testing.T) {
			o := right
			change(&o)
			found := words(t, stale(), o)
			if len(found) != 1 || !found[0].Conditional {
				t.Fatalf("%#v", found)
			}
		})
	}
}

func TestOtherSourceShapes(t *testing.T) {
	for _, member := range []string{"manifestUrl", "chartArchive"} {
		r := refused()
		r["to"].(obj)["source"] = obj{member: "https://example.test/all.yaml"}
		if _, err := Parse(bytesOf(t, r)); err != nil {
			t.Errorf("%s: %v", member, err)
		}
		for name, source := range map[string]obj{
			"two":       {"manifestUrl": "https://example.test/a", "chartArchive": "https://example.test/b"},
			"a chart":   {member: "https://example.test/a", "chartName": "demo"},
			"a path":    {member: "/home/someone/all.yaml"},
			"plain web": {member: "http://example.test/a"},
			"empty":     {},
		} {
			r["to"].(obj)["source"] = source
			if _, err := Parse(bytesOf(t, r)); err == nil {
				t.Errorf("%s, %s: read", member, name)
			}
		}
	}
}

// Each case changes one thing of a record that is read.
func TestHostileRecords(t *testing.T) {
	set := func(key string, value any) func(obj) { return func(r obj) { r[key] = value } }
	in := func(r obj, key string) obj { return r[key].(obj) }
	first := func(r obj, key string) obj { return r[key].(arr)[0].(obj) }
	cases := map[string]func(obj){
		"extra field":             set("note", "trust me"),
		"extra nested field":      func(r obj) { in(r, "component")["note"] = "x" },
		"extra empty source":      func(r obj) { in(in(r, "from"), "source")["manifestUrl"] = "" },
		"missing field":           func(r obj) { delete(r, "action") },
		"other letter case":       func(r obj) { r["Status"] = r["status"]; delete(r, "status") },
		"other schema":            set("schema", "prufyx.io/kind-seen/v2"),
		"one run":                 func(r obj) { r["proof"] = r["proof"].(arr)[:1] },
		"two runs of one machine": func(r obj) { r["proof"] = arr{run("lane-1", "1", "1"), run("lane-1", "2", "2")} },
		"one log for two machines": func(r obj) {
			r["proof"] = arr{run("lane-1", "1", "1"), run("lane-2", "2", "1")}
		},
		"one run twice":        func(r obj) { r["proof"] = arr{run("lane-1", "1", "1"), run("lane-1", "1", "1")} },
		"runs out of order":    func(r obj) { r["proof"] = arr{run("lane-2", "2", "2"), run("lane-1", "1", "1")} },
		"no runs":              set("proof", arr{}),
		"host name as machine": func(r obj) { first(r, "proof")["machine"] = "buildbox" },
		"no such time":         func(r obj) { first(r, "proof")["started"] = "2026-13-40T99:00:00Z" },
		"other date":           set("seen", "2027-01-01"),
		"status unknown":       set("status", "confirmed"),
		"status missing runs":  set("status", "one-run"),
		"control characters":   set("message", "refused\x00\x08"),
		"terminal escapes":     set("message", "\x1b[31mBLOCKED\x1b[0m"),
		"direction override":   set("message", "abc‮def"),
		"new line":             set("message", "a\nPASS"),
		"long message":         set("message", strings.Repeat("a", 301)),
		"empty message":        set("message", ""),
		"refusal without one":  set("message", nil),
		"path of the machine":  set("message", "open /home/someone/x: denied"),
		"a path as a name":     func(r obj) { first(r, "object")["name"] = "/etc/passwd" },
		"a path as project":    func(r obj) { in(r, "component")["project"] = "../demo" },
		"words as a kind":      func(r obj) { first(r, "object")["kind"] = "Run this now" },
		"words as a version":   func(r obj) { in(r, "from")["version"] = "1.0.0 is safe" },
		"short digest":         func(r obj) { in(r, "to")["digest"] = "sha256:abc" },
		"no step digest":       set("stepScript", nil),
		"an action":            set("action", "run kubectl delete crd"),
		"set values":           set("values", "custom"),
		"objects created":      set("objectsCreated", "yes"),
		"unknown result":       set("result", "safe"),
		"unknown condition":    set("appliesWhen", obj{"when": "never"}),
		"condition of another result": set("appliesWhen", obj{"when": "file-holds",
			"holds": arr{obj{"apiVersion": "a/v1", "kind": "A"}}}),
		"empty extra condition": func(r obj) { in(r, "appliesWhen")["holds"] = arr{} },
		"no object list":        set("object", nil),
		"a number for a flag":   set("objectListComplete", 1),
		"no real address":       func(r obj) { in(in(r, "from"), "source")["chartRepository"] = "https://x.invalid/c" },
	}
	if _, err := Parse(bytesOf(t, refused())); err != nil {
		t.Fatalf("the base record is refused: %v", err)
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			r := refused()
			change(r)
			if _, err := Parse(bytesOf(t, r)); !errors.Is(err, ErrRefused) {
				t.Fatalf("read: %v", err)
			}
			if set, err := ParseSet(bytesOf(t, refused()), bytesOf(t, r)); err == nil || len(set) != 0 {
				t.Fatal("a set with it is read")
			}
		})
	}
}

func TestHostileBytes(t *testing.T) {
	good := string(bytesOf(t, refused()))
	for name, data := range map[string]string{
		"not JSON":        "seen",
		"empty":           "",
		"null":            "null",
		"a list":          "[" + good + "]",
		"two values":      good + good,
		"a member twice":  `{"status":"withdrawn",` + good[1:],
		"too large":       good + strings.Repeat(" ", fileMax),
		"not UTF-8":       strings.Replace(good, "github.com", "github.\xffom", 1),
		"deeply repeated": strings.Repeat("[", 100000),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(data)); !errors.Is(err, ErrRefused) {
				t.Fatalf("read: %v", err)
			}
		})
	}
}

func TestClosedEntryThatClaimsIsRefused(t *testing.T) {
	for _, status := range []string{"disputed", "withdrawn", "in-doubt"} {
		r := refused()
		r["status"] = status
		if _, err := Parse(bytesOf(t, r)); err == nil {
			t.Errorf("%s with a claim is read", status)
		}
	}
}

func TestAZeroRecordSaysNothing(t *testing.T) {
	if found := Findings([]Record{{}}, Step{}, nil); len(found) != 0 {
		t.Fatalf("%#v", found)
	}
}
