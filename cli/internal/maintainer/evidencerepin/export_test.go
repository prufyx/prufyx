// SPDX-License-Identifier: AGPL-3.0-only

package evidencerepin

import (
	"context"
	"net/http"
)

// TestClassifiedFetcher keeps injected transports confined to tests while
// exercising the production HTTP refusal classification.
type TestClassifiedFetcher struct{ Client *http.Client }

func (f TestClassifiedFetcher) Fetch(ctx context.Context, path string) ([]byte, int, error) {
	return (GitHubAPIFetcher{}).fetchClassified(ctx, path, f.Client)
}
