// SPDX-License-Identifier: AGPL-3.0-only

package releasenotes

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strings"
)

// Paths of the data files a snapshot is read from.
const (
	cncfRulesPath     = "cli/internal/cncfcheck/data/rules.json"
	projectRulesPath  = "cli/internal/projectcheck/data/rules.json"
	inventoryPath     = "cli/docs/generated/community-support-inventory.json"
	onboardingDir     = "cli/knowledge/onboarding"
	crdTablePath      = "cli/internal/customresources/table.json"
	readmePath        = "README.md"
	kubernetesPackage = "pkg:github/kubernetes/kubernetes"
	maxFile           = 64 << 20
)

// Catalogue names the rule file a rule comes from.
type Catalogue string

const (
	CNCF      Catalogue = "CNCF"
	Community Catalogue = "community-project"
)

type projectKey struct {
	Catalogue Catalogue
	Project   string
}

// OnboardedProject is one project entry of an owner-approved onboarding batch.
type OnboardedProject struct {
	Batch    string
	Slug     string
	Catalog  string
	Kind     string
	FromTag  string
	ToTag    string
	Decision string
}

// CRDProject is one project of the custom-resource version table.
type CRDProject struct {
	Catalog string
	Groups  int
}

// Attestation is what one line attestation records that the notes compare:
// the versions it covers and how it was derived.
type Attestation struct {
	Versions  map[string]bool
	Extractor string // extractor version
	Digest    string // extractor code digest
	DerivedAt string
}

// Snapshot is what is read from one tree.
type Snapshot struct {
	Counts     map[string]int
	Projects   map[string]string // inventory projectID -> display name
	Executable map[string]bool   // projects with at least one executable check
	Rules      map[projectKey]map[string]bool
	Withdrawn  map[string]bool
	Lines      map[string]map[string]bool // component -> attested lines
	Attested   map[string]map[string]Attestation
	Onboarding map[string][]OnboardedProject
	Decisions  map[string]string     // batchId -> decision
	CRD        map[string]CRDProject // custom-resource table, slug -> entry
	HasCRD     bool                  // the tree has the table file
	Missing    []string              // data files this tree does not have
}

func readOptional(t Tree, name string, s *Snapshot) ([]byte, error) {
	b, err := t.Read(name)
	if errors.Is(err, fs.ErrNotExist) {
		s.Missing = append(s.Missing, name)
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if len(b) > maxFile {
		return nil, fmt.Errorf("%s: larger than %d bytes", name, maxFile)
	}
	return b, nil
}

type ruleFile struct {
	Entries []struct {
		Project string `json:"project"`
		Rule    struct {
			ID string `json:"id"`
		} `json:"rule"`
	} `json:"entries"`
	LineAttestations []struct {
		Component string `json:"component"`
		Line      string `json:"line"`
		Releases  struct {
			From []struct {
				Version string `json:"version"`
			} `json:"from"`
			To []struct {
				Version string `json:"version"`
			} `json:"to"`
		} `json:"releases"`
		Evidence struct {
			Extractor struct {
				Version    string `json:"version"`
				CodeDigest string `json:"codeDigest"`
			} `json:"extractor"`
			DerivedAt string `json:"derivedAt"`
		} `json:"evidence"`
	} `json:"lineAttestations"`
}

type inventoryFile struct {
	Counts   map[string]int `json:"counts"`
	Projects []struct {
		ProjectID    string `json:"projectID"`
		DisplayName  string `json:"displayName"`
		SupportState string `json:"supportState"`
	} `json:"projects"`
	WithdrawnRules []struct {
		RuleID string `json:"ruleID"`
	} `json:"withdrawnRules"`
}

// crdNameRE is the slug rule of cli/internal/customresources (slugRE), also
// applied to the catalog, so a name cannot break the Markdown list.
var crdNameRE = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

type crdTableFile struct {
	Projects []struct {
		Slug    string            `json:"slug"`
		Catalog string            `json:"catalog"`
		Groups  []json.RawMessage `json:"groups"`
	} `json:"projects"`
}

type batchProject struct {
	Slug    string `json:"slug"`
	Catalog string `json:"catalog"`
	Kind    string `json:"kind"`
	Proof   struct {
		Pair struct {
			FromTag string `json:"fromTag"`
			ToTag   string `json:"toTag"`
		} `json:"pair"`
	} `json:"proof"`
}

type batchFile struct {
	Record struct {
		BatchID  string         `json:"batchId"`
		Decision string         `json:"decision"`
		Projects []batchProject `json:"projects"`
	} `json:"record"`
}

// contentFileRE names a content-bound onboarding file, cb-<change digest>.json
// (knowledgegate.contentFileRE). Its record has no batchId: it holds a bundle
// of changes, and the file name says which one belongs to the pull request.
var contentFileRE = regexp.MustCompile(`^cb-([0-9a-f]{64})\.json$`)

type contentFile struct {
	Record struct {
		Decision string `json:"decision"`
		Bundle   []struct {
			ChangeDigest string         `json:"changeDigest"`
			Projects     []batchProject `json:"projects"`
		} `json:"bundle"`
	} `json:"record"`
}

// readContentFile returns the batch label, the decision and the projects of the
// change a content-bound file name names. A file with no change for its name
// is an error, never an empty batch.
func readContentFile(name, digest string, raw []byte) (string, string, []batchProject, error) {
	var c contentFile
	if err := json.Unmarshal(raw, &c); err != nil {
		return "", "", nil, fmt.Errorf("%s: %w", name, err)
	}
	found := -1
	for i, ch := range c.Record.Bundle {
		if ch.ChangeDigest != "sha256:"+digest {
			continue
		}
		if found >= 0 {
			return "", "", nil, fmt.Errorf("%s: two changes in the bundle for the file name", name)
		}
		found = i
	}
	if found < 0 {
		return "", "", nil, fmt.Errorf("%s: no change in the bundle for the file name", name)
	}
	return "cb-" + digest[:12], c.Record.Decision, c.Record.Bundle[found].Projects, nil
}

// ReadSnapshot reads one tree. A data file the tree does not have (an older
// tag) is recorded in Missing and counts as empty.
func ReadSnapshot(t Tree) (*Snapshot, error) {
	s := &Snapshot{
		Counts:     map[string]int{},
		Projects:   map[string]string{},
		Executable: map[string]bool{},
		Rules:      map[projectKey]map[string]bool{},
		Withdrawn:  map[string]bool{},
		Lines:      map[string]map[string]bool{},
		Attested:   map[string]map[string]Attestation{},
		Onboarding: map[string][]OnboardedProject{},
		Decisions:  map[string]string{},
		CRD:        map[string]CRDProject{},
	}
	for _, rf := range []struct {
		path string
		cat  Catalogue
	}{{cncfRulesPath, CNCF}, {projectRulesPath, Community}} {
		raw, err := readOptional(t, rf.path, s)
		if err != nil {
			return nil, err
		}
		if raw == nil {
			continue
		}
		var f ruleFile
		if err := json.Unmarshal(raw, &f); err != nil {
			return nil, fmt.Errorf("%s: %w", rf.path, err)
		}
		for _, e := range f.Entries {
			if e.Project == "" || e.Rule.ID == "" {
				return nil, fmt.Errorf("%s: a rule has no project or id", rf.path)
			}
			k := projectKey{rf.cat, e.Project}
			if s.Rules[k] == nil {
				s.Rules[k] = map[string]bool{}
			}
			s.Rules[k][e.Rule.ID] = true
		}
		for _, a := range f.LineAttestations {
			if s.Lines[a.Component] == nil {
				s.Lines[a.Component] = map[string]bool{}
			}
			s.Lines[a.Component][a.Line] = true
			if s.Attested[a.Component] == nil {
				s.Attested[a.Component] = map[string]Attestation{}
			}
			at := Attestation{
				Versions:  map[string]bool{},
				Extractor: a.Evidence.Extractor.Version,
				Digest:    a.Evidence.Extractor.CodeDigest,
				DerivedAt: a.Evidence.DerivedAt,
			}
			for _, r := range a.Releases.From {
				at.Versions[r.Version] = true
			}
			for _, r := range a.Releases.To {
				at.Versions[r.Version] = true
			}
			s.Attested[a.Component][a.Line] = at
		}
	}
	raw, err := readOptional(t, inventoryPath, s)
	if err != nil {
		return nil, err
	}
	if raw != nil {
		var inv inventoryFile
		if err := json.Unmarshal(raw, &inv); err != nil {
			return nil, fmt.Errorf("%s: %w", inventoryPath, err)
		}
		s.Counts = inv.Counts
		if s.Counts == nil {
			s.Counts = map[string]int{}
		}
		for _, p := range inv.Projects {
			s.Projects[p.ProjectID] = p.DisplayName
			if strings.HasPrefix(p.SupportState, "executable") {
				s.Executable[p.ProjectID] = true
			}
		}
		for _, w := range inv.WithdrawnRules {
			s.Withdrawn[w.RuleID] = true
		}
	}
	names, err := t.List(onboardingDir)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		raw, err := t.Read(name)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		var batchID, decision string
		var projects []batchProject
		if m := contentFileRE.FindStringSubmatch(path.Base(name)); m != nil {
			batchID, decision, projects, err = readContentFile(name, m[1], raw)
			if err != nil {
				return nil, err
			}
		} else {
			var b batchFile
			if err := json.Unmarshal(raw, &b); err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			if b.Record.BatchID == "" {
				return nil, fmt.Errorf("%s: no batchId", name)
			}
			batchID, decision, projects = b.Record.BatchID, b.Record.Decision, b.Record.Projects
		}
		s.Decisions[batchID] = decision
		for _, p := range projects {
			s.Onboarding[batchID] = append(s.Onboarding[batchID], OnboardedProject{
				Batch: batchID, Slug: p.Slug, Catalog: p.Catalog, Kind: p.Kind,
				FromTag: p.Proof.Pair.FromTag, ToTag: p.Proof.Pair.ToTag, Decision: decision,
			})
		}
		if len(projects) == 0 {
			s.Onboarding[batchID] = nil
		}
	}
	// The table file is absent from older tags; report.go says so once, so it
	// is not recorded in Missing.
	if raw, err := t.Read(crdTablePath); err == nil {
		if len(raw) > maxFile {
			return nil, fmt.Errorf("%s: larger than %d bytes", crdTablePath, maxFile)
		}
		var tf crdTableFile
		if err := json.Unmarshal(raw, &tf); err != nil {
			return nil, fmt.Errorf("%s: %w", crdTablePath, err)
		}
		for _, p := range tf.Projects {
			if !crdNameRE.MatchString(p.Slug) {
				return nil, fmt.Errorf("%s: invalid slug %q", crdTablePath, p.Slug)
			}
			if !crdNameRE.MatchString(p.Catalog) {
				return nil, fmt.Errorf("%s: invalid catalog %q for %s", crdTablePath, p.Catalog, p.Slug)
			}
			if _, dup := s.CRD[p.Slug]; dup {
				return nil, fmt.Errorf("%s: duplicate slug %q", crdTablePath, p.Slug)
			}
			s.CRD[p.Slug] = CRDProject{Catalog: p.Catalog, Groups: len(p.Groups)}
		}
		s.HasCRD = true
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%s: %w", crdTablePath, err)
	}
	return s, nil
}
