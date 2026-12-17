// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"errors"
	"strings"
	"time"
)

// Compile-only stubs of the content-bound approval format (schema
// content-v1). Every function refuses or returns nothing; the tests of this
// commit fail against them, and the next commit fills them in.
const (
	ContentSchema         = "prufyx.io/knowledge-approval/content-v1"
	ContentSchemaFlag     = "content-v1"
	ContentDomain         = "prufyx.approval.content.v1\x00"
	ContentKindOnboarding = "onboarding"
	ContentAbsent         = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	MaxContentBundle      = 8
	MaxContentEntries     = 512
	ContentSignerValidity = 24 * time.Hour

	ContentClassOwned      = "owned"
	ContentClassEntry      = "entry"
	ContentClassDependency = "dependency"
)

var errContentStub = errors.New("content-bound approvals are not implemented yet")

type ContentEntry struct {
	Base     string `json:"base"`
	BaseMode string `json:"baseMode"`
	Class    string `json:"class"`
	Head     string `json:"head"`
	HeadMode string `json:"headMode"`
	Key      string `json:"key"`
	Path     string `json:"path"`
}

type ContentChange struct {
	ChangeDigest  string              `json:"changeDigest"`
	EntryCount    int                 `json:"entryCount"`
	Entries       []ContentEntry      `json:"entries"`
	Projects      []OnboardingProject `json:"projects"`
	Sample        []int               `json:"sample"`
	SummaryDigest string              `json:"summaryDigest"`
}

type ContentRecord struct {
	Bundle    []ContentChange `json:"bundle"`
	DecidedAt string          `json:"decidedAt"`
	Decision  string          `json:"decision"`
	Identity  string          `json:"identity"`
	Kind      string          `json:"kind"`
	Nonce     string          `json:"nonce"`
	NotAfter  string          `json:"notAfter"`
}

type ContentEnvelope struct {
	Schema    string        `json:"schema"`
	Record    ContentRecord `json:"record"`
	KeyID     string        `json:"keyId"`
	Signature string        `json:"signature"`
}

type contentView struct {
	env  ContentEnvelope
	item int
}

func contentFileName(digest string) string {
	return "cb-" + strings.TrimPrefix(digest, "sha256:") + ".json"
}

func contentConfirmToken(digest string) string { return "" }

func sortContentEntries(entries []ContentEntry) {}

func ContentChangeDigest(entries []ContentEntry) (string, error) { return "", errContentStub }

func contentSample(changeDigest, nonce string, projects []OnboardingProject) ([]int, error) {
	return nil, errContentStub
}

func SignedContentBytes(r ContentRecord) ([]byte, error) { return nil, errContentStub }

func marshalContentEnvelope(e ContentEnvelope) ([]byte, error) { return nil, errContentStub }

func decodeContent(raw []byte) (ContentEnvelope, error) { return ContentEnvelope{}, errContentStub }

func contentProbe(raw []byte) bool { return false }

func decodeOnboardingFile(name string, raw []byte) (OnboardingEnvelope, error) {
	return decodeOnboarding(raw)
}
