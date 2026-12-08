// SPDX-License-Identifier: AGPL-3.0-only

package coveragereport

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
)

// ProjectClassSchema identifies the project-class table.
const ProjectClassSchema = "prufyx.io/coverage-project-class/v1"

// ProjectClassPath is the repository path of the project-class table. A
// change of this file is a reviewed data change: each row is a judgement
// about what a project is, backed by a public link, and it is the only source
// of a declared unknown for a project that no family covers.
const ProjectClassPath = "cli/internal/maintainer/coveragereport/data/project-class.json"

// Project classes: a closed list. Each names why no registered family can
// decide a pair of the project.
const (
	ClassNodeRuntime        = "node-runtime"
	ClassCLIOrLibrary       = "cli-or-library"
	ClassSpecification      = "specification"
	ClassNeedsCloudProvider = "needs-cloud-provider"
)

// classReason and classAction derive the declared reason and the next
// action of a class. One class gives exactly one of each.
var (
	classReason = map[string]string{
		ClassNodeRuntime:        ReasonNoFamilyNodeRuntime,
		ClassCLIOrLibrary:       ReasonNoFamilyCLIOrLibrary,
		ClassSpecification:      ReasonNoFamilySpecification,
		ClassNeedsCloudProvider: ReasonNoFamilyNeedsCloudProvider,
	}
	classAction = map[string]string{
		ClassNodeRuntime:        ActionCustomerRunner,
		ClassCLIOrLibrary:       ActionChangelogRow,
		ClassSpecification:      ActionChangelogRow,
		ClassNeedsCloudProvider: ActionCustomerRunner,
	}
)

// Evidence link classes of a class row: a closed list.
var classLinkClasses = map[string]bool{"upstream-docs": true, "release-page": true, "repository-readme": true}

const (
	maxClassRows   = 1024
	maxClassURLLen = 512
)

//go:embed data/project-class.json
var embeddedProjectClass []byte

// EmbeddedProjectClass returns the reviewed project-class table shipped
// with the tool.
func EmbeddedProjectClass() []byte { return append([]byte(nil), embeddedProjectClass...) }

// ProjectClassEvidence is the public link a class row rests on.
type ProjectClassEvidence struct {
	LinkClass string `json:"linkClass"`
	URL       string `json:"url"`
}

// ProjectClassRow states what one project is. It decides nothing.
type ProjectClassRow struct {
	Project  string               `json:"project"`
	Class    string               `json:"class"`
	Evidence ProjectClassEvidence `json:"evidence"`
}

// ProjectClassFile is the project-class table.
type ProjectClassFile struct {
	Schema string            `json:"schema"`
	Rows   []ProjectClassRow `json:"rows"`
}

// Digest is the sha256 of the row's canonical JSON: the source digest a
// declaration derived from the row carries.
func (r ProjectClassRow) Digest() string {
	raw, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ParseProjectClass strictly decodes and validates the project-class table:
// unknown members are refused, rows are sorted and unique by project, the
// class and link class come from closed lists, the link is a public https
// URL without credentials, query or fragment, and no row names a project
// that a registered family covers.
func ParseProjectClass(raw []byte) (ProjectClassFile, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f ProjectClassFile
	if err := dec.Decode(&f); err != nil {
		return ProjectClassFile{}, fmt.Errorf("%w: project class: %v", ErrInvalid, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return ProjectClassFile{}, fmt.Errorf("%w: project class: trailing data", ErrInvalid)
	}
	if f.Schema != ProjectClassSchema {
		return ProjectClassFile{}, fmt.Errorf("%w: project class: unknown schema", ErrInvalid)
	}
	if f.Rows == nil || len(f.Rows) > maxClassRows {
		return ProjectClassFile{}, fmt.Errorf("%w: project class: rows must be an array of at most %d rows", ErrInvalid, maxClassRows)
	}
	for i, r := range f.Rows {
		bad := func(what string) error {
			return fmt.Errorf("%w: project class: row %d: %s", ErrInvalid, i, what)
		}
		switch {
		case !slugRE.MatchString(r.Project):
			return ProjectClassFile{}, bad("bad project slug")
		case classReason[r.Class] == "":
			return ProjectClassFile{}, bad("class is not in the closed list")
		case !classLinkClasses[r.Evidence.LinkClass]:
			return ProjectClassFile{}, bad("evidence link class is not in the closed list")
		case !publicHTTPSURL(r.Evidence.URL):
			return ProjectClassFile{}, bad("evidence url must be a public https url without credentials, port, query or fragment")
		case len(registrations(r.Project)) > 0:
			return ProjectClassFile{}, bad("the project is covered by a registered family; a class row is only for a project no family covers")
		case i > 0 && f.Rows[i-1].Project >= r.Project:
			return ProjectClassFile{}, bad("rows must be sorted and unique by project")
		}
	}
	return f, nil
}

// publicHTTPSURL reports whether s is an https URL to a named public host,
// with no credentials, port, query, fragment or control characters.
func publicHTTPSURL(s string) bool {
	if s == "" || len(s) > maxClassURLLen || strings.ContainsAny(s, " \t\r\n\"'<>\\|`") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.Port() != "" {
		return false
	}
	host := u.Hostname()
	if host == "" || net.ParseIP(host) != nil || !strings.Contains(host, ".") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") || host == "localhost" {
		return false
	}
	return true
}

// classIndex maps a project to its class row.
func classIndex(f ProjectClassFile) map[string]ProjectClassRow {
	out := make(map[string]ProjectClassRow, len(f.Rows))
	for _, r := range f.Rows {
		out[r.Project] = r
	}
	return out
}
