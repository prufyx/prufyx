# own-env

Looks for the literal name of an environment variable in the files of an old and a new container image, both fetched by digest, and gives a verdict per name: `candidate_gone` (exact name in old, not in new), `not_gone` (exact name in new), `unknown` (in neither). The verdict is a candidate for a person to check, never a block by itself.

How: anonymous registry HTTP API only (docker.io, quay.io, registry.k8s.io, ghcr.io), linux/amd64 manifest of an index, every blob sha256 verified while streaming, every regular file of every layer scanned for the byte string (whiteouts and replaced files are applied; files over 512 MiB are skipped and noted). `exact` means bounded on both sides by a non-identifier byte (not `[A-Za-z0-9_]`); `loose` is any occurrence.

It never starts anything (no daemon, no run, no create), never needs a key, and writes only the two output files you name. Names that are not plain identifiers (placeholders, patterns) are skipped and listed; rows without a resolvable digest are reported as `not_run`; rows are never dropped. It stops at the first 403, 429 or 5xx.

Run (python3 standard library only):

    python3 -I tools/own-env/test_own_env.py
    python3 -I tools/own-env/own_env.py --input tools/own-env/testdata/rows.tsv --set S1 --out out.tsv --summary out.txt

Input columns: set, project, step, name, image, digest_old, digest_new, expected (`image` and the digests may hold `a|b` lists for several images of one step). The tests build fake image layers in memory and use no network.

`testdata/rows.tsv` is synthetic: invented project names (example-app-N), invented digests and a registry host that is not on the allowed list, so running it fetches nothing and every row comes out `not_run` or `skipped`. It only shows the input format. To measure real images, supply your own rows file.
