#!/usr/bin/env bash
# One job: controls, baseline/shifted probes, then the full +45d run.
# usage: scripts/clock-forward-run.sh <outdir>
#
# Clock artefacts skipped in the full shifted run (real file mtimes are not
# shifted, or the test needs a network service):
#   TestApprovalSignRulesStagingAndDirectories  stale-staging cleanup compares real mtime to the shifted now
#   TestCIRunnerWatchdog                        needs gh and the network (HTTP 502 seen)
# The knowledgegate package needs more than 40m, so the full run uses 60m.
set -u
export PATH="$PATH:/usr/local/go/bin"
umask 022
here="$(cd "$(dirname "$0")" && pwd)"
d="${1:?outdir}"
mkdir -p "$d/control" "$d/probe" || exit 2
# Files 0644/0755 so permission-sensitive tests see a normal checkout.
chmod -R u+rwX,go+rX,go-w "$here/.." > /dev/null 2>&1
t="$here/clock-forward-test.sh"

# Control: fixed-date fixture checked against the real clock. Must pass at +0, fail at +100d.
ctl='^TestKubernetesLaterRemovalsThroughTheCommandRoute$'
CF_RUN="$ctl" CF_TAG=-ctl "$t" 0 "$d/control" ./internal/communityapp/ > /dev/null 2>&1
CF_RUN="$ctl" CF_TAG=-ctl "$t" 100 "$d/control" ./internal/communityapp/ > /dev/null 2>&1

# kindval with and without the shift, verbose so stderr reaches the log.
CF_EXTRA=-v CF_TAG=-kindval "$t" 0 "$d/probe" ./internal/tools/kindval/ > /dev/null 2>&1
CF_EXTRA=-v CF_TAG=-kindval "$t" 45 "$d/probe" ./internal/tools/kindval/ > /dev/null 2>&1
# knowledgefixture and PublishCI, verbose, shifted.
CF_EXTRA=-v CF_TAG=-knowledgefixture "$t" 45 "$d/probe" ./internal/knowledgefixture/ > /dev/null 2>&1
CF_EXTRA=-v CF_RUN=PublishCI CF_TAG=-publishci "$t" 45 "$d/probe" ./cmd/prufyx-maintainer/ > /dev/null 2>&1

# Full shifted run.
CF_TIMEOUT=60m CF_SKIP='^(TestApprovalSignRulesStagingAndDirectories|TestCIRunnerWatchdog)$' "$t" 45 "$d/run2" ./... > /dev/null 2>&1
echo done > "$d/DONE2"
