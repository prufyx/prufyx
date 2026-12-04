// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// A reference on a continued line voids the exclusion, whatever stands
// between the backslash and the next part of the line: a comment, white
// space, comment lines or empty lines.
func TestGuardContinuedLines(t *testing.T) {
	long := strings.Repeat("a ", maxSurfaceLine)
	cases := []struct {
		name string
		file string
		body string
		// detail is what the void finding says ("" for a live exclusion).
		detail string
	}{
		{"a comment after the backslash", "Earthfile", "image:\n    COPY --dir \\ # sources\n        test/fixtures /x\n", "container build refers to test/fixtures"},
		{"a comment with no space before it", "Earthfile", "image:\n    COPY --dir \\#sources\n        test/fixtures /x\n", "container build refers to test/fixtures"},
		{"a comment with no space after the backslash text", "Earthfile", "image:\n    COPY \\# sources\n        test/fixtures /x\n", "container build refers to test/fixtures"},
		{"a comment on every continued line", "Earthfile", "image:\n    COPY --dir \\ # one\n        other \\ # two\n        test/fixtures \\ # three\n        /x\n", "container build refers to test/fixtures"},
		{"a comment before SAVE ARTIFACT sources", "Earthfile", "gen:\n    SAVE ARTIFACT \\ # out\n        test/fixtures AS LOCAL out\n", "container build refers to test/fixtures"},
		{"a comment that ends in a backslash", "Earthfile", "image:\n    COPY \\ # used as input \\\n        test/fixtures /x\n", "container build refers to test/fixtures"},
		{"a space after the backslash", "Dockerfile", "COPY \\ \n  test/fixtures /x\n", "container build refers to test/fixtures"},
		{"a tab after the backslash", "Dockerfile", "COPY \\\t\r\n  test/fixtures /x\r\n", "container build refers to test/fixtures"},
		{"a comment line inside a continuation", "Dockerfile", "COPY \\\n  # the sources\n  test/fixtures /x\n", "container build refers to test/fixtures"},
		{"an empty line inside a continuation of ADD", "Dockerfile", "ADD --chown=1:1 \\\n\n  test/fixtures /x\n", "container build refers to test/fixtures"},
		{"an empty line right after COPY", "Dockerfile", "COPY \\\n\n  test/fixtures /x\n", "cannot be checked"},
		{"a comment line that ends in a backslash inside a continuation", "Dockerfile", "COPY \\\n  # used as input \\\n  test/fixtures /x\n", "container build refers to test/fixtures"},
		{"a comment line that ends in a backslash before an instruction", "Dockerfile", "# note \\\nCOPY test/fixtures /x\n", "container build refers to test/fixtures"},
		{"a comment line inside a continuation after a RUN with a comment", "Dockerfile", "RUN make \\ # not continued\nCOPY \\\n  # the sources\n  test/fixtures /x\n", "container build refers to test/fixtures"},
		{"a Makefile recipe", "Makefile", "install:\n\tkubectl apply \\ # all\n\t  -f test/fixtures/crd.yaml\n", "Makefile refers to test/fixtures/crd.yaml"},
		{"a Makefile variable", "Makefile", "FIX = \\ # where\n  test/fixtures\n\ninstall:\n\tkubectl apply -f $(FIX)\n", "$(FIX)"},
		{"a document", "docs/install.md", "    kubectl apply \\ # all\n      -f test/fixtures/crd.yaml\n", "document refers to test/fixtures/crd.yaml"},
		{"a shell script", "hack/install.sh", "kubectl apply \\ \n  -f test/fixtures/crd.yaml\n", "shell script refers to test/fixtures/crd.yaml"},
		{"a continued line over the bound", "Earthfile", "image:\n    COPY \\ # c\n        " + long + "test/fixtures /x\n", "cannot be checked"},

		// Controls: what these say is not a reference.
		{name: "control: the comment names the path", file: "Earthfile", body: "image:\n    COPY --dir \\ # test/fixtures\n        other /x\n"},
		{name: "control: the path is the destination", file: "Earthfile", body: "image:\n    COPY \\ # c\n        bin/manager \\ # c\n        test/fixtures/\n"},
		{name: "control: a comment line in a continuation names the path", file: "Dockerfile", body: "COPY \\\n  # test/fixtures\n  other /x\n"},
		{name: "control: another path on a continued line", file: "Dockerfile", body: "COPY \\ \n  test/fixtures-v2 /x\n"},
		{name: "control: the whole context", file: "Dockerfile", body: "COPY \\ # all\n  . /src\n"},
		{name: "control: a Makefile test target", file: "Makefile", body: "test-e2e:\n\tkubectl apply \\ # c\n\t  -f test/fixtures/crd.yaml\n"},
		{name: "control: prose after a hard break", file: "README.md", body: "Read this \\\n\n# Layout\n\ntest/fixtures/ holds the fixtures.\n"},
		{name: "control: an escaped hash", file: "hack/gen.sh", body: "kubectl apply -f deploy/a.yaml\\#x\necho test/fixtures/\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, proof := guardPair(t, map[string]string{tc.file: tc.body}, fixtureExclusion())
			if p.Status != extract.PairDerived {
				t.Fatalf("pair %s %q", p.Status, p.Reason)
			}
			voids := voidFindings(proof)
			if tc.detail == "" {
				if len(voids) != 0 || !proof.Completeness.Attestable {
					t.Fatalf("voided %+v, completeness %+v", voids, proof.Completeness)
				}
				return
			}
			if len(voids) != 1 || voids[0].Path != tc.file || !strings.Contains(voids[0].Detail, tc.detail) {
				t.Fatalf("void findings %+v, want %s %q", voids, tc.file, tc.detail)
			}
			if proof.Completeness.Attestable {
				t.Fatalf("completeness %+v", proof.Completeness)
			}
		})
	}
}

// A copy instruction whose arguments cannot be read voids the exclusion.
func TestGuardCopyWithoutArguments(t *testing.T) {
	for name, body := range map[string]string{
		"continued into nothing": "FROM x\nCOPY \\\n",
		"bare":                   "FROM x\nCOPY\n",
		"bare after a comment":   "FROM x\nADD \\ # c\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, proof := guardPair(t, map[string]string{"Dockerfile": body}, fixtureExclusion())
			voids := voidFindings(proof)
			if len(voids) != 1 || !strings.Contains(voids[0].Detail, "cannot be checked") || proof.Completeness.Attestable {
				t.Fatalf("void findings %+v, completeness %+v", voids, proof.Completeness)
			}
		})
	}
}

// The tree proof sees a whole build context named on a continued line.
func TestTreeProofContextOnContinuedLines(t *testing.T) {
	for name, tc := range map[string]struct {
		body    string
		context bool
	}{
		"plain continuation":    {"COPY \\\n  . /src\n", true},
		"comment":               {"COPY \\ # all\n  . /src\n", true},
		"trailing space":        {"COPY \\ \n  . /src\n", true},
		"comment line":          {"COPY \\\n  # all\n  . /src\n", true},
		"control: one dir":      {"COPY \\ # .\n  bin /src\n", false},
		"control: a dot target": {"COPY \\\n  bin .\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := summarizeText("Dockerfile", []byte(tc.body), false, true).context; got != tc.context {
				t.Fatalf("context %v, want %v", got, tc.context)
			}
		})
	}
}
