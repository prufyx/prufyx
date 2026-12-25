// SPDX-License-Identifier: AGPL-3.0-only

package updatepr

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/chartidentity"
	"github.com/prufyx/prufyx/cli/internal/imageidentity"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
	"github.com/prufyx/prufyx/cli/internal/scanrun"
)

var testNow = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name+".diff"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// hunk builds a one-file diff whose hunk header counts match the body.
func hunk(path string, body ...string) string {
	old, neu := 0, 0
	for _, line := range body {
		switch line[0] {
		case '-':
			old++
		case '+':
			neu++
		default:
			old, neu = old+1, neu+1
		}
	}
	return "diff --git a/" + path + " b/" + path + "\n--- a/" + path + "\n+++ b/" + path +
		"\n@@ -1," + strconv.Itoa(old) + " +1," + strconv.Itoa(neu) + " @@\n" + strings.Join(body, "\n") + "\n"
}

// Each supported source kind is read as exactly the step the diff makes.
func TestReadEachSourceKind(t *testing.T) {
	for name, want := range map[string]Step{
		"helm-dependency":    {Kind: KindHelmDependency, Name: "keda", Repo: "https://kedacore.github.io/charts", From: "2.15.0", To: "2.16.0"},
		"argocd":             {Kind: KindArgoCD, Name: "cert-manager", Repo: "oci://quay.io/jetstack/charts", From: "1.16.0", To: "1.17.0"},
		"flux-helmrelease":   {Kind: KindHelmRelease, Name: "keda", From: "2.15.0", To: "2.16.0"},
		"flux-ocirepository": {Kind: KindOCIRepository, Name: "cert-manager", Repo: "oci://quay.io/jetstack/charts", From: "1.16.0", To: "1.17.0"},
		"image-values": {Kind: KindImage, Repo: "reg.kyverno.io/kyverno/kyverno", OldRef: "reg.kyverno.io/kyverno/kyverno:v1.15.0",
			Ref: "reg.kyverno.io/kyverno/kyverno:v1.16.0", From: "1.15.0", To: "1.16.0"},
		"image-manifest": {Kind: KindImage, Repo: "reg.kyverno.io/kyverno/kyverno", OldRef: "reg.kyverno.io/kyverno/kyverno:v1.15.0",
			Ref: "reg.kyverno.io/kyverno/kyverno:v1.16.0", From: "1.15.0", To: "1.16.0"},
	} {
		reading, err := Read(fixture(t, name))
		if err != nil || !reflect.DeepEqual(reading.Steps, []Step{want}) {
			t.Errorf("%s: %+v %v, want %+v", name, reading.Steps, err, want)
		}
	}
}

// A diff that cannot be read exactly gives no reading and a fixed reason.
func TestReadRefuses(t *testing.T) {
	dep := func(from, to string) string {
		return hunk("Chart.yaml", " dependencies:", "   - name: keda", "-    version: "+from, "+    version: "+to,
			"     repository: https://kedacore.github.io/charts")
	}
	img := func(from, to string) string { return hunk("d.yaml", "-image: "+from, "+image: "+to) }
	for name, diff := range map[string]string{
		"empty":                  "",
		"not a diff":             "hello\n",
		"range":                  dep("2.15.0", "^2.16.0"),
		"two part version":       dep("2.15", "2.16"),
		"pre-release":            dep("2.15.0", "2.16.0-rc.1"),
		"latest":                 img("ghcr.io/kedacore/keda:2.15.0", "ghcr.io/kedacore/keda:latest"),
		"image moved":            img("ghcr.io/kedacore/keda:2.15.0", "ghcr.io/evil/keda:2.16.0"),
		"template":               img("ghcr.io/kedacore/keda:2.15.0", "{{ .Values.image }}"),
		"two steps one chart":    dep("2.15.0", "2.16.0") + dep("2.14.0", "2.16.0"),
		"digest key":             hunk("v.yaml", " repository: ghcr.io/kedacore/keda", "-digest: sha256:aa", "+digest: sha256:bb"),
		"digest beside tag":      hunk("v.yaml", " repository: ghcr.io/kedacore/keda", " digest: sha256:aa", "-tag: 2.15.0", "+tag: 2.16.0"),
		"tag without repository": hunk("v.yaml", "-tag: 2.15.0", "+tag: 2.16.0"),
		"version alone":          hunk("x.yaml", "-version: 2.15.0", "+version: 2.16.0"),
		"git targetRevision":     hunk("a.yaml", " repoURL: https://example.com/r.git", " path: k", "-targetRevision: 1.0.0", "+targetRevision: 1.1.0"),
		"duplicate sibling": hunk("a.yaml", " chart: keda", " chart: other", " repoURL: https://kedacore.github.io/charts",
			"-targetRevision: 2.15.0", "+targetRevision: 2.16.0"),
		"sibling in another item": hunk("Chart.yaml", " dependencies:", "   - name: a", "     repository: https://a.example.com",
			"   - name: b", "-    version: 1.0.0", "+    version: 1.1.0"),
		"sibling across documents": hunk("a.yaml", " repository: ghcr.io/kedacore/keda", " ---", "-tag: 2.15.0", "+tag: 2.16.0"),
		"block scalar":             hunk("c.yaml", " data:", "   run.sh: |", "-    image: ghcr.io/kedacore/keda:2.15.0", "+    image: ghcr.io/kedacore/keda:2.16.0"),
		"added image":              hunk("d.yaml", "+image: ghcr.io/kedacore/keda:2.16.0"),
		"removed only":             hunk("d.yaml", "-image: ghcr.io/kedacore/keda:2.16.0"),
		"rename":                   "diff --git a/a.yaml b/b.yaml\nsimilarity index 90%\nrename from a.yaml\nrename to b.yaml\n" + dep("2.15.0", "2.16.0"),
		"binary":                   dep("2.15.0", "2.16.0") + "diff --git a/x b/x\nBinary files a/x and b/x differ\n",
		"binary patch":             "diff --git a/x b/x\nGIT binary patch\nliteral 0\n",
		"quoted path":              "diff --git \"a/\\n.yaml\" \"b/\\n.yaml\"\n" + dep("2.15.0", "2.16.0"),
		"combined":                 "diff --cc a.yaml\n@@@ -1,1 -1,1 +1,1 @@@\n",
		"short hunk":               "--- a/a.yaml\n+++ b/a.yaml\n@@ -1,3 +1,3 @@\n a: 1\n",
		"hunk without file":        "@@ -1 +1 @@\n-image: a:1.0.0\n+image: a:1.1.0\n",
		"oversized":                dep("2.15.0", "2.16.0") + strings.Repeat(" ", MaxDiffBytes),
		"long line":                hunk("v.yaml", " a: "+strings.Repeat("x", 5000)),
		"nul":                      dep("2.15.0", "2.16.0") + "\x00",
		"injected chart name": hunk("a.yaml", " chart: \"::set-output name=x::1\"", " repoURL: https://kedacore.github.io/charts",
			"-targetRevision: 2.15.0", "+targetRevision: 2.16.0"),
	} {
		reading, err := Read([]byte(diff))
		var unreadable *Unreadable
		if !errors.As(err, &unreadable) || len(reading.Steps) != 0 {
			t.Errorf("%s: read %+v, err %v", name, reading.Steps, err)
			continue
		}
		if strings.ContainsAny(unreadable.Reason, "\n\r`") || strings.Contains(unreadable.Reason, "::") {
			t.Errorf("%s: reason %q", name, unreadable.Reason)
		}
	}
}

// A path the diff names is never opened: a traversal path reads the same.
func TestReadNeverUsesPaths(t *testing.T) {
	reading, err := Read([]byte(hunk("../../../../etc/passwd.yaml", "-image: ghcr.io/kedacore/keda:2.15.0", "+image: ghcr.io/kedacore/keda:2.16.0")))
	if err != nil || len(reading.Steps) != 1 {
		t.Fatalf("%+v %v", reading, err)
	}
}

func fakeRun(verdict string, chart string, findings ...scanreport.Finding) func(scanrun.Request, scanrun.Options) (scanrun.Result, error) {
	return func(request scanrun.Request, _ scanrun.Options) (scanrun.Result, error) {
		report := scanreport.Report{Verdict: verdict, Headline: "headline ::x `y`", Findings: findings}
		for slug, to := range request.To {
			report.Inventory = append(report.Inventory, scanreport.Component{Name: slug, Target: to, Chart: chart})
		}
		return scanrun.Result{Report: report}, nil
	}
}

func decide(t *testing.T, diff []byte, run func(scanrun.Request, scanrun.Options) (scanrun.Result, error)) Answer {
	t.Helper()
	answer, err := Decide(diff, Options{Root: t.TempDir(), Now: testNow, Run: run})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range answer.Lines {
		if strings.ContainsAny(line, "\n\r`") || strings.Contains(line, "::") || strings.HasPrefix(line, "##") {
			t.Fatalf("unsafe line %q", line)
		}
	}
	return answer
}

// PASS needs a PASS of the scan and a pull request that changes nothing else;
// BLOCKED needs a finding about the updated component.
func TestDecideMapsTheScanAnswer(t *testing.T) {
	clean := fixture(t, "image-manifest")
	other := []byte(string(clean) + hunk("v.yaml", "-replicas: 1", "+replicas: 2"))
	own := scanreport.Finding{Component: "kyverno", RuleID: "r", Title: "t\n::error::x"}
	foreign := scanreport.Finding{Component: "kubernetes", RuleID: "k"}
	for name, c := range map[string]struct {
		diff []byte
		run  func(scanrun.Request, scanrun.Options) (scanrun.Result, error)
		want string
	}{
		"pass":                  {clean, fakeRun(scanreport.VerdictPass, ""), StatusPass},
		"pass with other edits": {other, fakeRun(scanreport.VerdictPass, ""), StatusUnknown},
		"pass for a chart hop":  {clean, fakeRun(scanreport.VerdictPass, "kyverno"), StatusUnknown},
		"unknown":               {clean, fakeRun(scanreport.VerdictUnknown, ""), StatusUnknown},
		"blocked":               {clean, fakeRun(scanreport.VerdictBlocked, "", own), StatusBlocked},
		"blocked elsewhere":     {clean, fakeRun(scanreport.VerdictBlocked, "", foreign), StatusUnknown},
		"scan refuses": {clean, func(scanrun.Request, scanrun.Options) (scanrun.Result, error) {
			return scanrun.Result{}, &scanrun.UsageError{Message: "::error::x"}
		}, StatusUnknown},
		"empty report": {clean, func(scanrun.Request, scanrun.Options) (scanrun.Result, error) { return scanrun.Result{}, nil }, StatusUnknown},
	} {
		answer := decide(t, c.diff, c.run)
		if answer.Status != c.want || c.want == StatusUnknown && len(answer.Lines) != 1 {
			t.Errorf("%s: %s %q", name, answer.Status, answer.Lines)
		}
	}
	_, err := Decide(clean, Options{Root: t.TempDir(), Run: func(scanrun.Request, scanrun.Options) (scanrun.Result, error) {
		return scanrun.Result{}, scanrun.ErrIntegrity
	}})
	if !errors.Is(err, scanrun.ErrIntegrity) {
		t.Fatalf("integrity failure was swallowed: %v", err)
	}
}

// Whatever is changed and not counted as a step keeps a PASS of the scan from
// becoming a PASS of the pull request.
func TestUncountedChangesGiveNoPass(t *testing.T) {
	clean := string(fixture(t, "image-manifest"))
	section := func(header ...string) string {
		return "diff --git a/s.sh b/s.sh\n" + strings.Join(header, "\n") + "\n"
	}
	bare := "--- a/e.yaml\n+++ b/e.yaml\n"
	for name, diff := range map[string]string{
		"mode only":           clean + section("old mode 100644", "new mode 100755"),
		"mode only first":     section("old mode 100644", "new mode 100755") + clean,
		"added empty file":    clean + section("new file mode 100644", "index 0000000..e69de29"),
		"deleted empty file":  clean + section("deleted file mode 100644", "index e69de29..0000000"),
		"index only":          clean + section("index 1111111..2222222 100644"),
		"header only":         clean + "diff --git a/s.sh b/s.sh\n",
		"header only first":   "diff --git a/s.sh b/s.sh\n" + clean,
		"names without hunk":  bare + clean,
		"mode beside a hunk":  strings.Replace(clean, "\n--- ", "\nold mode 100644\nnew mode 100755\n--- ", 1),
		"comment in a scalar": clean + hunk("c.yaml", " data:", "   run.sh: |", "-    # exit 1", "+    # exit 0"),
		"comment, no header":  clean + hunk("c.yaml", "     set -e", "-    # exit 1", "+    exit 1"),
		"added comment":       clean + hunk("c.yaml", " a: 1", "+# b"),
		"removed blank line":  clean + hunk("c.yaml", " a: |", "   x", "-", "   y"),
		"added blank line":    clean + hunk("c.yaml", " a: |", "   x", "+", "   y"),
	} {
		reading, err := Read([]byte(diff))
		if err != nil || len(reading.Steps) != 1 || !reading.OtherChanges {
			t.Errorf("%s: %+v %v", name, reading, err)
			continue
		}
		if got := decide(t, []byte(diff), fakeRun(scanreport.VerdictPass, "")); got.Status != StatusUnknown {
			t.Errorf("%s: %s %q", name, got.Status, got.Lines)
		}
	}
	if reading, err := Read([]byte(clean)); err != nil || reading.OtherChanges {
		t.Fatalf("the plain update: %+v %v", reading, err)
	}
}

// A built-in identity table that cannot be loaded is an integrity failure.
func TestDecideBrokenIdentityTable(t *testing.T) {
	charts, images := chartTable, imageTable
	t.Cleanup(func() { chartTable, imageTable = charts, images })
	chartTable = func() (*chartidentity.SourceTable, error) { return nil, chartidentity.ErrInvalid }
	imageTable = func() (*imageidentity.Table, error) { return nil, imageidentity.ErrInvalid }
	for _, name := range []string{"helm-dependency", "image-manifest"} {
		answer, err := Decide(fixture(t, name), Options{Root: t.TempDir(), Now: testNow, Run: fakeRun(scanreport.VerdictPass, "")})
		if !errors.Is(err, scanrun.ErrIntegrity) || answer.Status != "" {
			t.Errorf("%s: %+v %v", name, answer, err)
		}
	}
}

// Chart versions are passed only as a declared chart hop, and only through
// the reviewed chart-source table; nothing else reaches the scan.
func TestDecideRequests(t *testing.T) {
	for name, c := range map[string]struct {
		diff  string
		chart map[string]string
		to    map[string]string
	}{
		"chart":            {"helm-dependency", map[string]string{"keda": "keda@https://kedacore.github.io/charts"}, map[string]string{"keda": "2.16.0"}},
		"image":            {"image-values", nil, map[string]string{"kyverno": "1.16.0"}},
		"no chart source":  {"flux-helmrelease", nil, nil},
		"unknown image":    {hunk("d.yaml", "-image: example.com/a/b:1.0.0", "+image: example.com/a/b:1.1.0"), nil, nil},
		"unknown chart":    {hunk("a.yaml", " chart: x", " repoURL: https://example.com/c", "-targetRevision: 1.0.0", "+targetRevision: 1.1.0"), nil, nil},
		"two components":   {string(fixture(t, "image-values")) + string(fixture(t, "helm-dependency")), nil, nil},
		"wrong tag scheme": {hunk("d.yaml", "-image: reg.kyverno.io/kyverno/kyverno:1.15.0", "+image: reg.kyverno.io/kyverno/kyverno:1.16.0"), nil, nil},
		"not an update":    {hunk("d.yaml", "-replicas: 1", "+replicas: 2"), nil, nil},
	} {
		diff := []byte(c.diff)
		if !strings.Contains(c.diff, "\n") {
			diff = fixture(t, c.diff)
		}
		var got *scanrun.Request
		answer := decide(t, diff, func(request scanrun.Request, _ scanrun.Options) (scanrun.Result, error) {
			got = &request
			return scanrun.Result{}, nil
		})
		if answer.Status != StatusUnknown {
			t.Errorf("%s: %s", name, answer.Status)
		}
		switch {
		case c.to == nil:
			if got != nil {
				t.Errorf("%s: scan ran with %v", name, got.To)
			}
		case got == nil || !reflect.DeepEqual(got.To, c.to) || !reflect.DeepEqual(got.Charts, c.chart) || len(got.From) != 1:
			t.Errorf("%s: request %+v", name, got)
		}
	}
}

// Paths and config stay inside the base tree.
func TestDecideRefusesPathsOutsideRoot(t *testing.T) {
	for _, o := range []Options{{Paths: []string{"../x"}}, {Paths: []string{"/etc"}}, {Config: "a/../../x"}, {Config: "/x"}} {
		o.Root = t.TempDir()
		if _, err := Decide(fixture(t, "image-values"), o); !errors.Is(err, ErrPath) {
			t.Errorf("%+v: %v", o, err)
		}
	}
}

func baseTree(t *testing.T, manifest string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "m.yaml"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

// With the shipped knowledge and the real scan, an update with no current
// blocking rule is one quiet UNKNOWN line, never a PASS.
func TestDecideShippedKnowledge(t *testing.T) {
	root := baseTree(t, "apiVersion: kyverno.io/v1beta1\nkind: UpdateRequest\nmetadata:\n  name: a\nspec: {}\n")
	for _, name := range []string{"image-manifest", "helm-dependency"} {
		answer, err := Decide(fixture(t, name), Options{Root: root, Now: testNow})
		if err != nil || answer.Status != StatusUnknown || len(answer.Lines) != 1 || !strings.Contains(answer.Lines[0], "not every area was checked") {
			t.Fatalf("%s: %s %v %q", name, answer.Status, err, answer.Lines)
		}
	}
}

// A real BLOCKED report keeps its rule and its source in the answer. No
// project of the identity tables has a current blocking rule yet, so the
// report is of a project that has one.
func TestAnswerFromRealBlockedReport(t *testing.T) {
	root := baseTree(t, "apiVersion: kafka.strimzi.io/v1beta2\nkind: Kafka\nmetadata:\n  name: a\n")
	request, err := scanrun.ParseArgs([]string{root, "--from", "strimzi=0.51.0", "--to", "strimzi=1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	// After the review date of the shipped strimzi rules.
	request.Now = time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	result, err := scanrun.Run(request, scanrun.Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := answer("strimzi 0.51.0 -> 1.0.0", target{slug: "strimzi", from: "0.51.0", to: "1.0.0"}, true, result.Report)
	text := strings.Join(got.Lines, "\n")
	if got.Status != StatusBlocked || got.ExitCode() != scanreport.ExitBlocked || !strings.Contains(text, "source: https://github.com/strimzi/strimzi-kafka-operator/") || !strings.Contains(text, baseNote) {
		t.Fatalf("%s\n%s", got.Status, text)
	}
}
