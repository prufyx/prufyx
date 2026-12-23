// SPDX-License-Identifier: AGPL-3.0-only

package knowledgefixture

import (
	"encoding/json"
	"errors"
	"sort"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
)

// FutureCommunityOptions describes one community project that a client may not
// know, added to a built per-project target set. Every field but Slug is
// optional and exists so a test can break exactly one thing.
type FutureCommunityOptions struct {
	// Slug is the project slug of the index entry.
	Slug string
	// TargetPath is the signed target path; default the community path of Slug.
	TargetPath string
	// EntryPath is the target path the index entry names; default TargetPath.
	EntryPath string
	// EntryCatalog is the catalog marker of the entry; default "community".
	// A caller that wants an entry without it passes NoCatalog.
	EntryCatalog string
	// EntryLength and EntryDigest are the identity the index records; default
	// the identity of the target bytes.
	EntryLength int64
	EntryDigest string
	// Revision is the revision of the entry and of the default Body; default
	// the revision of the index.
	Revision string
	// Body is the target content; default an envelope that carries the
	// identity of the index (capability, revision, purpose) and a pack this
	// build cannot read.
	Body []byte
}

// NoCatalog is the EntryCatalog of an entry without a catalog marker.
const NoCatalog = "-"

type futureIndexDocument struct {
	Schema                 string                         `json:"schema"`
	Revision               string                         `json:"revision"`
	Purpose                string                         `json:"purpose"`
	EngineCapabilityDigest string                         `json:"engineCapabilityDigest"`
	BaseCapabilityDigest   string                         `json:"baseCapabilityDigest,omitempty"`
	Projects               []cncfcheck.ExternalIndexEntry `json:"projects"`
	MinClientVersion       string                         `json:"minClientVersion,omitempty"`
}

// WithFutureCommunityProject returns a copy of targets (index and project
// targets keyed by TUF path) that also lists and carries one more project: the
// index of the copy stays canonical and sorted. It changes nothing else, so
// the engine capability of the copy equals that of the original.
func WithFutureCommunityProject(targets map[string][]byte, o FutureCommunityOptions) (map[string][]byte, error) {
	indexRaw, ok := targets[cncfcheck.ExternalIndexTargetPath]
	if !ok || o.Slug == "" {
		return nil, errors.New("future community fixture: no index or no slug")
	}
	var index futureIndexDocument
	if err := json.Unmarshal(indexRaw, &index); err != nil || len(index.Projects) == 0 {
		return nil, errors.New("future community fixture: unreadable index")
	}
	path := o.TargetPath
	if path == "" {
		path = cncfcheck.ExternalCommunityTargetPrefix + o.Slug + cncfcheck.ExternalProjectTargetSuffix
	}
	entryPath := o.EntryPath
	if entryPath == "" {
		entryPath = path
	}
	revisionOf := o.Revision
	if revisionOf == "" {
		revisionOf = index.Revision
	}
	body := o.Body
	if body == nil {
		var sample map[string]json.RawMessage
		if err := json.Unmarshal(targets[index.Projects[0].TargetPath], &sample); err != nil {
			return nil, errors.New("future community fixture: unreadable sample target")
		}
		revision, err := json.Marshal(revisionOf)
		if err != nil {
			return nil, err
		}
		sample["revision"] = revision
		sample["pack"] = json.RawMessage(`{"entries":[{"unreadable":true}],"schema":"prufyx.io/future-community-pack/v9"}`)
		if body, err = json.Marshal(sample); err != nil {
			return nil, err
		}
	}
	catalog := o.EntryCatalog
	switch catalog {
	case "":
		catalog = cncfcheck.CatalogCommunity
	case NoCatalog:
		catalog = ""
	}
	length, digest := o.EntryLength, o.EntryDigest
	if length == 0 {
		length = int64(len(body))
	}
	if digest == "" {
		digest = cncfcheck.TargetDigest(body)
	}
	index.Projects = append(append([]cncfcheck.ExternalIndexEntry(nil), index.Projects...), cncfcheck.ExternalIndexEntry{
		Project: o.Slug, TargetPath: entryPath, Revision: revisionOf, Length: length, Digest: digest,
		RuleDigest: cncfcheck.TargetDigest([]byte("rule")), EvidenceExpiresAt: "2999-01-01T00:00:00Z", Catalog: catalog,
	})
	sort.Slice(index.Projects, func(i, j int) bool { return index.Projects[i].Project < index.Projects[j].Project })
	if catalog != "" {
		index.Schema = cncfcheck.ExternalIndexSchemaCommunity
	}
	raw, err := json.Marshal(index)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]byte, len(targets)+1)
	for name, value := range targets {
		out[name] = value
	}
	out[cncfcheck.ExternalIndexTargetPath] = raw
	out[path] = body
	return out, nil
}
