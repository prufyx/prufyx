# install-source finder

Finds, for a project and two versions (old, new), a published install source
for each version and a digest for it, or says `none_found` with a reason.

It finds addresses and digests only. It never marks a step PASS or BLOCKED,
never writes to a repository, never opens an issue, never uses a token and
never calls the GitHub programming interface (api.github.com): plain
addresses only. Python 3 standard library only.

## Use

    python3 find_source.py --input steps.tsv --out DIR [--workers 6] [--stop-after N]

Input: a TSV with the columns `project`, `old`, `new` and an optional `hints`.
Versions are a full version (`2.12.15`) or a line (`2.12`, taken as the highest
patch of that line). Anything else in project, old or new is refused.

Hints are `key=value` pairs separated by spaces or `;`: `chart_repo=<url>`,
`chart=<name>`, `oci=oci://<registry>/<path>`, `repo=<owner>/<repo>`,
`manifest=<url with {version} or {tag}>`.

Output in DIR: `results.jsonl` (one record per step, also the resume file),
`results.tsv` (the same with the install columns of the kind lane input:
`install_method`, `install_address_old`, `install_address_new`, `digest_old`,
`digest_new`, `evidence`, then every field of each side), `calls.log`.

Exit code: 0 finished, 2 stopped (429 or a secondary limit), 1 not finished.

## States of a side

- `found`: an install source exists and has a digest.
- `found_without_digest`: it exists, the digest could not be had (the index
  entry has no digest field, an asset over 20 MB, a registry that did not
  answer).
- `proposal`: the wanted version was not found; the nearest published one is
  named. A proposal is never found and is never counted as found.
- `none_found`: nothing found, with a reason code.

A step is `found_with_digest` (both sides found), `found_without_digest` (both
found, one without digest), `proposal_only` (no side none, at least one
proposal) or `none_found` (at least one side none).

## Reason codes

`no_repo_known` (no chart repository and no source repository known),
`no_index` (the index cannot be read or has no entries), `no_chart_name` (the
index has no chart of that name), `no_chart_for_version` (no chart fits),
`tag_missing` (the tag list has no tag for the version), `no_release` (the tag
exists, but no release asset under the usual names and no chart or manifest at
the known paths), `refused` (a host answered 403 and is skipped for the rest of
the run), `fetch_error` (network error or 5xx), `over_limit` (more than 20 MB),
`no_registry_token` (the registry gave no anonymous token).

When several fail, the most uncertain is reported first (the order in
`REASON_ORDER`): a refusal outranks a clean negative.

## Source kinds and digests

`chart_index` (digest field of the index), `oci_chart` (registry digest),
`release_manifest` (sha256 computed from the bytes, up to 20 MB),
`git_dir_at_tag` (sha256 of Chart.yaml or of the manifest file at the tag),
`olm_bundle` (sha256 of the bundle manifest at the tag). Images named by a
manifest get a registry digest (ghcr.io, docker.io, quay.io, registry.k8s.io,
gcr.io). `image_only` is a reserved kind and is not produced.

## Order of the strategies

1. hints of the row; 2. Artifact Hub public API for chart repository and name;
3. chart repository `index.yaml` (chart version first, then appVersion, with
and without the v prefix; when the site answers 403 the same index as a raw
file on the gh-pages branch); 4. OCI chart by the anonymous registry token;
then, for a source repository, 6. the tag list by the git smart protocol
address (confirms the tag and its shape: `v`, `chart-`, ...), 5. release assets
at that exact tag under the usual names, 7. raw files at the tag (chart
directory, manifest, OLM bundle manifest), 8. image digests by the anonymous
registry request; 9. the nearest published version as a proposal. The tag list
is read before the assets so that the tag shape is known and no guess with and
without prefix is sent.

## Pace, stops, caches

One request per host every 3 seconds at least (a lower `--pace` is refused);
different hosts are served at once by different workers. The first 429, or a
message of a secondary limit, stops the whole run. A 403 on an index or file
host marks that host refused for the rest of the run; a 401 or 403 on a
registry marks only that repository refused. The run goes on with the rest. Every
request is logged (UTC time, host, status, method, address, bytes). Caches
(index per repository, tag list per repository, registry token per repository,
manifest per address, learned asset names and file paths per repository) keep
a request from being repeated inside a run. The resume file is `results.jsonl`:
a restarted run skips the steps already in it; a step cut by a stop is redone.

## Known weak points

- A project that is not on Artifact Hub under its name and has no hint has no
  source repository known: `no_repo_known`. The source repository is read from
  the links of the Artifact Hub package; no guess from the project name.
- A 403 on an index or file host is a host-wide refusal. A 401 or 403 from a
  registry marks only that repository refused; other repositories of the
  registry are still read. A 429 or secondary-limit text stops the whole run.
- Images named by a chart are not read (only images named by a manifest).
- Release assets and files are looked for under a short list of usual names and
  paths; a layout outside the list is not found. The names learned at one tag
  are tried at the next; after two negative tags of a repository the probes
  stop for that repository.
- Directories cannot be listed without the programming interface, so OLM
  bundles are only found when the manifest has the project or repository name.
- A line is resolved to the highest patch published, not to the patch the lane
  may have meant.

## Tests

    python3 -m unittest -v test_find_source

Offline, with fixtures: index with and without digest, missing version and the
proposal, v-prefix tag, release asset hash, anonymous registry token and
manifest, 403 index with the gh-pages fallback, refused host marker, a 429 stop,
pacing, Artifact Hub choice, resume.
