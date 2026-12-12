// SPDX-License-Identifier: AGPL-3.0-only

// Package kubernetesknowledge is the rule pack of the upstream-stated
// Kubernetes window rows (require_kubernetes_window): its own pack file, its
// own corpus attestation and its own engine contract. It is a vendor
// statement store, never a verification result, and it is separate from the
// CNCF and community packs on purpose: counts, labels, signatures and the
// digests those packs and old clients depend on cannot mix with it.
//
// The pack ships empty. A row enters only through a reviewed, owner-signed
// change; a row whose evidence basis is anything but reviewed is refused until
// an extractor class for this family has been reviewed.
package kubernetesknowledge

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/strictjson"
)

const (
	// PackSchema is the schema of the pack file.
	PackSchema = "prufyx.io/kubernetes-window-rule-pack/v1alpha1"
	// CorpusAttestationSchema is the schema of the corpus attestation.
	CorpusAttestationSchema = "prufyx.io/kubernetes-window-corpus-attestation/v1alpha1"
	// PolicyID names the review policy of the pack.
	PolicyID = "kubernetes-window-v1"
	// PolicyDeclaration is the text whose digest the pack carries.
	PolicyDeclaration = "prufyx kubernetes window pack: rows state what an upstream says about the Kubernetes lines one of its release lines supports; every row is a reviewed vendor statement with a pinned citation and quote; no row is a verification, a pass or a safety statement"
	// RulesPath and AttestationPath are the asset paths below this package.
	RulesPath       = "data/rules.json"
	AttestationPath = "data/corpus-attestation.json"
	// MaxPackBytes bounds the pack file.
	MaxPackBytes = 1 << 20

	maxLease = 90 * 24 * time.Hour
)

var (
	// ErrInvalid is a pack or attestation that is not admitted.
	ErrInvalid = errors.New("kubernetes window pack is not admitted")

	//go:embed data/rules.json data/corpus-attestation.json
	packaged embed.FS
)

type packDocument struct {
	Schema       string  `json:"schema"`
	Revision     string  `json:"revision"`
	PolicyID     string  `json:"policyId"`
	PolicyDigest string  `json:"policyDigest"`
	Entries      []entry `json:"entries"`
}

type entry struct {
	Project     string          `json:"project"`
	Description string          `json:"description"`
	Rule        json.RawMessage `json:"rule"`
}

// PackReport describes an admitted pack.
type PackReport struct {
	Entries                     int
	TargetBytes, MaxTargetBytes int
	Revision, PackDigest        string
	RuleSetDigest               string
	Components                  []string
}

// Attestation is the maintainer's statement that every reviewed window row
// held for each listed component is in this pack at this revision. It authors
// no compatibility claim. An empty pack attests an empty component list.
type Attestation struct {
	Schema        string   `json:"schema"`
	Attestation   string   `json:"attestation"`
	Revision      string   `json:"revision"`
	PackDigest    string   `json:"packDigest"`
	RuleSetDigest string   `json:"ruleSetDigest"`
	RuleCount     int      `json:"ruleCount"`
	Components    []string `json:"components"`
	Limitations   []string `json:"limitations"`
}

// AttestationLimitations are fixed and part of the document.
func AttestationLimitations() []string {
	return []string{
		"this attestation states only that every reviewed Kubernetes window row the maintainer holds for each listed component is present in this pack at this revision; it authors no compatibility claim and changes none",
		"a window row is an upstream statement, not a verification by Prufyx, not production fidelity and never a pass of anything",
		"components absent from this list are outside the attestation",
	}
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func strict(raw []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil {
		return ErrInvalid
	}
	var extra any
	if d.Decode(&extra) == nil {
		return ErrInvalid
	}
	return nil
}

// ruleShape is what the pack reads of a rule before the engine does.
type ruleShape struct {
	ID       string `json:"id"`
	Operator string `json:"operator"`
	Subject  struct {
		Component string `json:"component"`
	} `json:"subject"`
	Evidence struct {
		Basis      string `json:"basis"`
		Lease      string `json:"lease"`
		ReviewedAt string `json:"reviewedAt"`
		ValidUntil string `json:"validUntil"`
	} `json:"evidence"`
}

type admitted struct {
	pack   packDocument
	rules  constraintengine.RuleSet
	digest string
}

func load(packRaw []byte) (admitted, error) {
	var a admitted
	if len(packRaw) > MaxPackBytes || strictjson.Check(packRaw) != nil || strict(packRaw, &a.pack) != nil {
		return admitted{}, ErrInvalid
	}
	if a.pack.Schema != PackSchema || a.pack.PolicyID != PolicyID || a.pack.PolicyDigest != digest([]byte(PolicyDeclaration)) || a.pack.Revision == "" || a.pack.Entries == nil {
		return admitted{}, ErrInvalid
	}
	rules := make([]json.RawMessage, 0, len(a.pack.Entries))
	previousProject, previousID := "", ""
	for i, e := range a.pack.Entries {
		var shape ruleShape
		if strictjson.Check(e.Rule) != nil || json.Unmarshal(e.Rule, &shape) != nil {
			return admitted{}, ErrInvalid
		}
		// Only a window rule belongs here, for its own component, with a
		// description, in canonical order.
		if shape.Operator != constraintengine.OperatorKubernetesWindow || shape.ID == "" || e.Description == "" || e.Project == "" || e.Project != shape.Subject.Component {
			return admitted{}, ErrInvalid
		}
		// Reviewed rows only: a mechanical, consensus or lead basis (or a
		// pinned lease) waits for a reviewed extractor class for this family.
		if shape.Evidence.Basis != "" && shape.Evidence.Basis != constraintengine.BasisReviewed {
			return admitted{}, ErrInvalid
		}
		if shape.Evidence.Lease != "" {
			return admitted{}, ErrInvalid
		}
		reviewed, errR := time.Parse(time.RFC3339, shape.Evidence.ReviewedAt)
		until, errU := time.Parse(time.RFC3339, shape.Evidence.ValidUntil)
		if errR != nil || errU != nil || until.Sub(reviewed) > maxLease {
			return admitted{}, ErrInvalid
		}
		if i > 0 && (previousProject > e.Project || previousProject == e.Project && previousID >= shape.ID) {
			return admitted{}, ErrInvalid
		}
		previousProject, previousID = e.Project, shape.ID
		rules = append(rules, e.Rule)
	}
	// The engine admits the rows as one window document: it checks every row
	// and every pair of rows (one row per key, patch ranges never overlap).
	document := struct {
		Schema       string            `json:"schema"`
		Revision     string            `json:"revision"`
		PolicyID     string            `json:"policyId"`
		PolicyDigest string            `json:"policyDigest"`
		Rules        []json.RawMessage `json:"rules"`
	}{constraintengine.RulesSchemaKubernetesWindow, a.pack.Revision, a.pack.PolicyID, a.pack.PolicyDigest, rules}
	raw, err := json.Marshal(document)
	if err != nil {
		return admitted{}, ErrInvalid
	}
	if a.rules, err = constraintengine.ParseRuleSet(raw, constraintengine.EmptyRegistry()); err != nil {
		return admitted{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if a.digest, err = a.rules.Digest(); err != nil {
		return admitted{}, ErrInvalid
	}
	return a, nil
}

func (a admitted) components() []string {
	seen := map[string]struct{}{}
	for _, e := range a.pack.Entries {
		seen[e.Project] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for c := range seen {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// CheckPackFiles admits a pack file exactly as the gate admits it.
func CheckPackFiles(packRaw []byte) (PackReport, error) {
	a, err := load(packRaw)
	if err != nil {
		return PackReport{}, err
	}
	return PackReport{Entries: len(a.pack.Entries), TargetBytes: len(packRaw), MaxTargetBytes: MaxPackBytes, Revision: a.pack.Revision, PackDigest: digest(packRaw), RuleSetDigest: a.digest, Components: a.components()}, nil
}

// BuildAttestationFromFiles returns the corpus attestation of a pack file.
func BuildAttestationFromFiles(packRaw []byte) (Attestation, error) {
	r, err := CheckPackFiles(packRaw)
	if err != nil {
		return Attestation{}, err
	}
	return Attestation{
		Schema: CorpusAttestationSchema, Attestation: constraintengine.CorpusAttestation,
		Revision: r.Revision, PackDigest: r.PackDigest, RuleSetDigest: r.RuleSetDigest,
		RuleCount: r.Entries, Components: r.Components, Limitations: AttestationLimitations(),
	}, nil
}

// ParseAttestation reads an attestation strictly.
func ParseAttestation(raw []byte) (Attestation, error) {
	var a Attestation
	if strictjson.Check(raw) != nil || strict(raw, &a) != nil {
		return Attestation{}, ErrInvalid
	}
	if a.Schema != CorpusAttestationSchema || a.Attestation != constraintengine.CorpusAttestation || a.Revision == "" || a.RuleCount < 0 || a.Components == nil {
		return Attestation{}, ErrInvalid
	}
	if len(a.Components) > a.RuleCount || (a.RuleCount == 0) != (len(a.Components) == 0) {
		return Attestation{}, ErrInvalid
	}
	for i, c := range a.Components {
		if c == "" || i > 0 && a.Components[i-1] >= c {
			return Attestation{}, ErrInvalid
		}
	}
	want := AttestationLimitations()
	if len(a.Limitations) != len(want) {
		return Attestation{}, ErrInvalid
	}
	for i := range want {
		if a.Limitations[i] != want[i] {
			return Attestation{}, ErrInvalid
		}
	}
	return a, nil
}

// EmbeddedRulePack returns a copy of the pack bytes this build carries.
func EmbeddedRulePack() ([]byte, error) {
	raw, err := packaged.ReadFile(RulesPath)
	if err != nil {
		return nil, ErrInvalid
	}
	return append([]byte(nil), raw...), nil
}

// BuildAttestation is the attestation of the embedded pack.
func BuildAttestation() (Attestation, error) {
	raw, err := EmbeddedRulePack()
	if err != nil {
		return Attestation{}, err
	}
	return BuildAttestationFromFiles(raw)
}

// ExternalCapabilityDigest is the engine identity statements for this pack
// are bound to: the window contract, which no other pack shares.
func ExternalCapabilityDigest() (string, error) {
	return constraintengine.EngineContractDigestKubernetesWindow(), nil
}

// AdmittedPackView decodes a pack as admission decodes it and returns every
// top-level member except entries and every entry, each re-encoded.
func AdmittedPackView(packRaw []byte) (map[string]json.RawMessage, []json.RawMessage, error) {
	if len(packRaw) > MaxPackBytes || strictjson.Check(packRaw) != nil {
		return nil, nil, ErrInvalid
	}
	var pack packDocument
	if strict(packRaw, &pack) != nil {
		return nil, nil, ErrInvalid
	}
	entries := make([]json.RawMessage, 0, len(pack.Entries))
	for _, e := range pack.Entries {
		raw, err := json.Marshal(e)
		if err != nil {
			return nil, nil, ErrInvalid
		}
		entries = append(entries, raw)
	}
	pack.Entries = nil
	raw, err := json.Marshal(pack)
	if err != nil {
		return nil, nil, ErrInvalid
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, nil, ErrInvalid
	}
	delete(members, "entries")
	return members, entries, nil
}

// AdmittedEntry re-encodes one pack entry as admission decodes it.
func AdmittedEntry(raw []byte) (json.RawMessage, error) {
	if strictjson.Check(raw) != nil {
		return nil, ErrInvalid
	}
	var e entry
	if strict(raw, &e) != nil {
		return nil, ErrInvalid
	}
	out, err := json.Marshal(e)
	if err != nil {
		return nil, ErrInvalid
	}
	return out, nil
}
