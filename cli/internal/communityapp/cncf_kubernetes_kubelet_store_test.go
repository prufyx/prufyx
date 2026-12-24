// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/extract/supersedeids"
	"github.com/prufyx/prufyx/cli/internal/knowledge"
	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
)

// signedKubernetesStore imports a signed store holding one synthetic
// Kubernetes rule.
func signedKubernetesStore(t *testing.T) string {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	repo, err := knowledgefixture.NewProjectsRepository(now)
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	bundle, err := knowledgefixture.SyntheticKubernetesFlowControlBundle(now)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := repo.Package(knowledgefixture.ProjectsPackage{Version: 1, Targets: map[string][]byte{knowledge.ConstraintsTargetPath: bundle}})
	if err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(t.TempDir(), "store")
	root := writeCNCFFile(t, "root.json", repo.Root, 0o600)
	path := writeCNCFFile(t, "package.tar", signed, 0o600)
	if _, err := knowledge.ImportConstraints(knowledge.ImportRequest{StoreRoot: store, PackagePath: path, BootstrapRootPath: root, BootstrapRootDigest: repo.RootDigest}); err != nil {
		t.Fatal(err)
	}
	return store
}

// pinnedReplayArgs adds the knowledge pins a signed-store replay needs, read
// from the original report.
func pinnedReplayArgs(t *testing.T, args []string, report string) []string {
	t.Helper()
	var shape struct {
		Knowledge struct {
			Revision           string `json:"revision"`
			BundleDigest       string `json:"bundleDigest"`
			TrustReceiptDigest string `json:"trustReceiptDigest"`
		} `json:"knowledge"`
	}
	if err := json.Unmarshal([]byte(report), &shape); err != nil {
		t.Fatal(err)
	}
	pinned := append([]string(nil), args...)
	return append(pinned, "--knowledge-revision", shape.Knowledge.Revision, "--knowledge-bundle-digest", shape.Knowledge.BundleDigest, "--knowledge-trust-receipt-digest", shape.Knowledge.TrustReceiptDigest)
}

// TestKubernetesInputKubeletSkewEmbeddedAndSignedStoreAnswerAlike runs one
// table over the built-in knowledge and a signed store: check --input, text,
// JSON and replay.
func TestKubernetesInputKubeletSkewEmbeddedAndSignedStoreAnswerAlike(t *testing.T) {
	t.Parallel()
	const fact = "component.kubernetes.kubelet_version_skew_unsupported_for_target"
	store := signedKubernetesStore(t)
	raw := []byte(`{"apiVersion":"flowcontrol.apiserver.k8s.io/v1","kind":"FlowSchema","metadata":{"name":"private-flow"}}`)
	path := writeCNCFFile(t, "kubernetes.json", raw, 0o600)
	code, canonical, stderr := runCNCFCLI(t, "prepare", "cncf", "--project", "kubernetes", "--input", path, "--from", "1.31.0", "--to", "1.32.0", "--distribution", "official_upstream", "--target-api-apply-required", "--resource-scope-complete", "--format", "input")
	if code != ExitOK || stderr != "" {
		t.Fatalf("prepare code=%d stderr=%q", code, stderr)
	}
	for _, row := range []struct {
		name           string
		declare, value bool
		want           int
		says           string
	}{
		{"not declared", false, false, ExitUnknown, "does not state the kubelet version skew"},
		{"declared supported", true, false, ExitOK, ""},
		{"declared unsupported", true, true, ExitBlocked, "BLOCKED by the version-skew policy"},
	} {
		var document map[string]any
		if err := json.Unmarshal([]byte(canonical), &document); err != nil {
			t.Fatal(err)
		}
		if row.declare {
			addProposedBoolFact(t, document, fact, row.value)
		}
		encoded, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		input := writeCNCFFile(t, "input.json", encoded, 0o600)
		base := []string{"check", "cncf", "--project", "kubernetes", "--input", input}
		for knowledge, args := range map[string][]string{
			"embedded": append(append([]string(nil), base...), "--now", supersedeids.ClockString()),
			"store":    append(append([]string(nil), base...), "--knowledge-db", store),
		} {
			t.Run(row.name+" "+knowledge, func(t *testing.T) {
				code, text, stderr := runCNCFCLI(t, args...)
				if code != row.want || row.says != "" && !strings.Contains(text, row.says) || stderr != "" {
					t.Fatalf("text exit %d, want %d: stdout %q stderr %q", code, row.want, text, stderr)
				}
				code, report, stderr := runCNCFCLI(t, append(append([]string(nil), args...), "--format", "json")...)
				if code != row.want || row.says != "" && !strings.Contains(stderr, row.says) || row.says == "" && stderr != "" {
					t.Fatalf("json exit %d, want %d: stdout %q stderr %q", code, row.want, report, stderr)
				}
				saved := writeCNCFFile(t, "report.json", []byte(report), 0o600)
				replay := append(append([]string(nil), args...), "--format", "json", "--replay-report", saved)
				if knowledge == "store" {
					replay = append(pinnedReplayArgs(t, replay, report), "--input-digest", cncfDigest(encoded))
				}
				code, stdout, stderr := runCNCFCLI(t, replay...)
				if code != row.want {
					t.Fatalf("replay exit %d, want %d: stdout %q stderr %q", code, row.want, stdout, stderr)
				}
			})
		}
	}
}

// TestKubernetesNativeResourceNeedsAKubeletVersion: the native-resource route
// cannot be told a kubelet version, so a clean step is UNKNOWN and names where
// it can be stated; a blocker stays BLOCKED. Both knowledge sources answer
// alike.
func TestKubernetesNativeResourceNeedsAKubeletVersion(t *testing.T) {
	t.Parallel()
	store := signedKubernetesStore(t)
	const says = "prufyx scan with --kubelet-version-min"
	for _, row := range []struct {
		name, raw string
		want      int
	}{
		{"clean", `{"apiVersion":"flowcontrol.apiserver.k8s.io/v1","kind":"FlowSchema","metadata":{"name":"private-flow"}}`, ExitUnknown},
		{"removed", `{"apiVersion":"flowcontrol.apiserver.k8s.io/v1beta3","kind":"FlowSchema","metadata":{"name":"private-flow"}}`, ExitBlocked},
	} {
		path := writeCNCFFile(t, "kubernetes.json", []byte(row.raw), 0o600)
		base := []string{"check", "cncf", "--project", "kubernetes", "--native-resource", path, "--native-resource-digest", cncfDigest([]byte(row.raw)), "--from", "1.31.0", "--to", "1.32.0", "--distribution", "official_upstream", "--target-api-apply-required", "--resource-scope-complete"}
		for knowledge, args := range map[string][]string{
			"embedded": append(append([]string(nil), base...), "--now", supersedeids.ClockString()),
			"store":    append(append([]string(nil), base...), "--knowledge-db", store),
		} {
			t.Run(row.name+" "+knowledge, func(t *testing.T) {
				unknown := row.want == ExitUnknown
				code, text, stderr := runCNCFCLI(t, args...)
				if code != row.want || strings.Contains(text, says) != unknown || stderr != "" || strings.Contains(text, "declare component.") {
					t.Fatalf("text exit %d, want %d: stdout %q stderr %q", code, row.want, text, stderr)
				}
				code, report, stderr := runCNCFCLI(t, append(append([]string(nil), args...), "--format", "json")...)
				if code != row.want || strings.Contains(stderr, says) != unknown || !unknown && stderr != "" {
					t.Fatalf("json exit %d, want %d: stdout %q stderr %q", code, row.want, report, stderr)
				}
				if knowledge != "store" {
					return
				}
				saved := writeCNCFFile(t, "report.json", []byte(report), 0o600)
				code, stdout, stderr := runCNCFCLI(t, pinnedReplayArgs(t, append(append([]string(nil), args...), "--replay-report", saved), report)...)
				if code != row.want || strings.Contains(stdout, says) != unknown {
					t.Fatalf("replay exit %d, want %d: stdout %q stderr %q", code, row.want, stdout, stderr)
				}
			})
		}
	}
}
