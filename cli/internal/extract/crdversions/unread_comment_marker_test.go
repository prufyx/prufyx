// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// Reduced from github.com/wasmcloud/wasmcloud at v2.13.0,
// runtime-operator/config/rbac/kustomization.yaml: a kubebuilder scaffold
// kustomization that names no CustomResourceDefinition. Its only template
// marker lies in a full-line comment.
const wasmcloudRBACKustomization = `resources:
- service_account.yaml
- role.yaml
- role_binding.yaml
# For each CRD, "Admin", "Editor" and "Viewer" roles are scaffolded by
# default, aiding admins in cluster management. Those roles are
# not used by the {{ .ProjectName }} itself. You can comment the following lines
# if you do not want those helpers be installed with your Project.
- runtime_artifact_admin_role.yaml
- runtime_host_viewer_role.yaml
`

func TestFullLineCommentMarkerKustomizationIsNotAFinding(t *testing.T) {
	classify := func(data string) (Finding, bool) {
		t.Helper()
		f := scanFile{path: "runtime-operator/config/rbac/kustomization.yaml", kind: kindData}
		fd, found, err := (&Extractor{}).classifyFile(nil, extract.RepoRef{}, "", f, summarize(kindData, []byte(data)), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return fd, found
	}
	// Control: without the marker the same bytes are no finding.
	if fd, found := classify(strings.Replace(wasmcloudRBACKustomization, "{{ .ProjectName }}", "project", 1)); found {
		t.Fatalf("control: class %q reason %q", fd.Class, fd.Reason)
	}
	if fd, found := classify(wasmcloudRBACKustomization); found {
		t.Fatalf("a marker in a full-line comment makes the file a finding: class %q reason %q: %s", fd.Class, fd.Reason, fd.Detail)
	}
}
