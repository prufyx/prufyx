// SPDX-License-Identifier: AGPL-3.0-only

//go:build prufyx_synthetic_knowledge

package scanconfig

import (
	"errors"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/communityidentity"
)

// A project of the community identity list is named by owner/repository, in
// any letter case, and held by the row's spelling; its slug is not a name.
func TestParseNamesListedProjectsByOwnerAndRepository(t *testing.T) {
	repository := "https://github.com/Kube/State-Metrics"
	list, err := communityidentity.NewList([]communityidentity.Identity{{
		Slug: "kube-state-metrics", Repository: repository, RepositoryID: 11, License: "Apache-2.0",
		LicenseSource: repository + "/blob/" + strings.Repeat("a", 40) + "/LICENSE",
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer communityidentity.Use(list)()

	text := head + "current: {kube/state-metrics: 2.10.0}\ntarget: {KUBE/state-metrics: 2.11.0}\n"
	config, err := Parse([]byte(text))
	if err != nil {
		t.Fatalf("the owner/repository name was refused: %v", err)
	}
	if config.Current["Kube/State-Metrics"] != "2.10.0" || config.Target["Kube/State-Metrics"] != "2.11.0" || len(config.Target) != 1 {
		t.Fatalf("config %+v", config)
	}
	for _, refused := range []string{
		"target: {kube-state-metrics: 2.11.0}\n",
		"current: {kube-state-metrics: 2.10.0}\n",
		"target: {kube/other: 2.11.0}\n",
		"target: {kube/state-metrics: 2.11.0, Kube/State-Metrics: 2.12.0}\n",
	} {
		if _, err := Parse([]byte(head + refused)); !errors.Is(err, ErrConfig) {
			t.Errorf("%q accepted: %v", refused, err)
		}
	}
}
