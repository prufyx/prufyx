// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// The per-project layout carries a community project's target under its own
// path prefix, and only there.
func TestSplitPackageMemberNamesCarryCommunityTargets(t *testing.T) {
	sha := hexOf("community")
	for _, name := range []string{
		"targets/knowledge/community/projects/" + sha + ".gateway-api.v1.json",
		"targets/knowledge/community/projects/" + sha + ".kueue.v1.json",
	} {
		if !packageMemberName(name, ConstraintsProjectsIndexTargetPath) {
			t.Fatalf("valid community member %q rejected", name)
		}
		if packageMemberName(name, ConstraintsTargetPath) {
			t.Fatalf("community member %q accepted by the single-target layout", name)
		}
	}
	for _, name := range []string{
		"targets/knowledge/community/projects/" + sha + ".Gateway-Api.v1.json",
		"targets/knowledge/community/projects/" + sha + ".gateway_api.v1.json",
		"targets/knowledge/community/projects/x/" + sha + ".gateway-api.v1.json",
		"targets/knowledge/community/projects/../" + sha + ".gateway-api.v1.json",
		"targets/knowledge/community/" + sha + ".gateway-api.v1.json",
		"targets/knowledge/communities/projects/" + sha + ".gateway-api.v1.json",
		"targets/knowledge/other/projects/" + sha + ".gateway-api.v1.json",
	} {
		if packageMemberName(name, ConstraintsProjectsIndexTargetPath) {
			t.Fatalf("odd member %q accepted", name)
		}
	}
}

func TestSplitTargetsRoleAdmitsCommunityTargetsAtTheirOwnPath(t *testing.T) {
	profile := constraintsProjectsProfile()
	hash := metadata.Hashes{"sha256": make([]byte, sha256Size)}
	role := func(paths ...string) *metadata.Metadata[metadata.TargetsType] {
		r := metadata.Targets(time.Now().Add(time.Hour))
		r.Signed.Targets[profile.targetPath] = &metadata.TargetFiles{Length: 10, Hashes: hash, Path: profile.targetPath}
		for _, p := range paths {
			r.Signed.Targets[p] = &metadata.TargetFiles{Length: 10, Hashes: hash, Path: p}
		}
		return r
	}
	if err := validateSplitTargetsRole(role(cncfcheck.ProjectTargetPath("kubernetes"), cncfcheck.ProjectTargetPath("gateway-api")), profile); err != nil {
		t.Fatalf("community target at its path rejected: %v", err)
	}
	// A community project this build does not know is told by the shape of its
	// path (a later release's project), never by a name in a table.
	if err := validateSplitTargetsRole(role(cncfcheck.ProjectTargetPath("kubernetes"), "knowledge/community/projects/not-a-project.v1.json"), profile); err != nil {
		t.Fatalf("a well-formed community path of an unknown project rejected: %v", err)
	}
	for _, wrong := range []string{
		// The community project under the CNCF prefix, a CNCF project under
		// the community prefix, and malformed community paths.
		"knowledge/cncf/projects/gateway-api.v1.json",
		"knowledge/community/projects/kubernetes.v1.json",
		"knowledge/community/projects/Not-A-Project.v1.json",
		"knowledge/community/projects/not-a-project.v2.json",
		"knowledge/community/projects/not_a_project.v1.json",
		"knowledge/community/projects/x/not-a-project.v1.json",
		"knowledge/community/projects/../cncf/projects/not-a-project.v1.json",
		"knowledge/community/projects/" + strings.Repeat("a", 65) + ".v1.json",
		"knowledge/communities/projects/not-a-project.v1.json",
	} {
		if err := validateSplitTargetsRole(role(wrong), profile); !errors.Is(err, ErrIntegrity) {
			t.Fatalf("%s accepted: %v", wrong, err)
		}
	}
	// The limit on the number of project targets holds for them too.
	over := make([]string, 0, cncfcheck.MaxExternalIndexProjects+1)
	for i := 0; i <= cncfcheck.MaxExternalIndexProjects; i++ {
		over = append(over, fmt.Sprintf("knowledge/community/projects/zz-many-%04d.v1.json", i))
	}
	if err := validateSplitTargetsRole(role(over...), profile); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("more project targets than an index may list: %v", err)
	}
}
