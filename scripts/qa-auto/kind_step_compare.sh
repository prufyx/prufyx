#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Compares what one kind run showed with our answer for a step ("the upgrade comes ready and no served custom-resource
# version is removed"). Reads two files only; no cluster.
#
#   kind_step_compare.sh RESULTS.json HOP-RUN.json CLAIM-ID [--definitions-only]
#     RESULTS.json  `kindval evaluate` output: the per-claim outcome, with the hop controls applied
#     HOP-RUN.json  `kindval hop` output: the definitions served at from and at to
#     --definitions-only  the run had no sample object, so it can never say "agree"
#
#   last line  "verdict: agree" | "verdict: agree-definitions-only (why)" | "verdict: disagree (why)"
#              | "verdict: could not run (why)"; exit 0 / 4 / 1 / 3, 2 on usage
set -euo pipefail
usage() { echo "usage: kind_step_compare.sh RESULTS.json HOP-RUN.json CLAIM-ID [--definitions-only]" >&2; exit 2; }
[ $# -eq 3 ] || { [ $# -eq 4 ] && [ "$4" = --definitions-only ]; } || usage
exec python3 -I - "$@" <<'PY'
import json, sys

results_path, run_path, claim_id = sys.argv[1:4]

def verdict(word, why=""):
    print("verdict: " + word + (" (%s)" % " ".join(str(why).split()) if why else ""))
    sys.exit({"agree": 0, "agree-definitions-only": 4, "disagree": 1, "could not run": 3}[word])

try:
    with open(results_path) as f:
        results = json.load(f)
    if results["schema"] != "prufyx.io/kind-val-results/v4":
        verdict("could not run", "unknown results schema")
    claims = [c for c in results["claims"] if c["id"] == claim_id]
    if len(claims) != 1:
        verdict("could not run", "the results do not hold the claim once")
    outcome, reason = claims[0]["outcome"], claims[0].get("reason", "")
    print("claim %s: %s %s" % (claim_id, outcome, reason))
    if outcome == "refuted":
        verdict("disagree", reason or "refuted")
    if outcome != "confirmed":
        words = {"chart-digest-mismatch": "hash mismatch", "image-pull-failed": "pull failure", "from-not-installed": "install failed"}
        verdict("could not run", words.get(reason, reason or "outcome " + str(outcome)))
    with open(run_path) as f:
        hops = [h for h in json.load(f)["hops"] if h["id"] == claim_id]
    if len(hops) != 1:
        verdict("could not run", "the run does not hold the claim once")
    crds = hops[0]["crds"]
    if not crds["from"] or not isinstance(crds["removed"], list):
        verdict("could not run", "the run saw no custom-resource definitions")
    if crds["removed"]:
        verdict("disagree", "served version removed: " + ", ".join(map(str, crds["removed"])))
    if len(sys.argv) > 4:
        verdict("agree-definitions-only", "served versions kept, controller ready, no object tested")
    verdict("agree")
except (OSError, ValueError, KeyError, TypeError, AttributeError):
    verdict("could not run", "the results or the run file cannot be read")
PY
