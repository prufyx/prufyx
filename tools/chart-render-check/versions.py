#!/usr/bin/env python3
"""Lists what a public chart repository publishes for one chart, signed out."""
import argparse
import fcntl
import json
import os
import re
import subprocess
import sys
import time

import render_check as rc


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--helm", required=True)
    p.add_argument("--work", required=True)
    p.add_argument("--repo", required=True)
    p.add_argument("--chart", required=True)
    p.add_argument("--match", default=".", help="regex on version or appVersion")
    a = p.parse_args(argv)
    _, url, chart, _ = rc.parse_spec("repo:%s#%s@0" % (a.repo, a.chart))
    work = os.path.abspath(a.work)
    host = url.split("//", 1)[1].split("/", 1)[0].lower()
    stop = os.path.join(work, "rate-limited-" + host)
    env = rc.signed_out_env(work)
    alias = re.sub(r"[^a-z0-9]+", "-", url.lower().split("//", 1)[1]).strip("-")
    with open(os.path.join(work, "pull.lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if os.path.exists(stop):
            print("rate limit: host stopped earlier: " + host)
            return 1
        time.sleep(rc.PAUSE)
        r = subprocess.run([a.helm, "repo", "add", "--force-update", alias, url],
                           capture_output=True, text=True, env=env, timeout=300)
        if r.returncode:
            if rc.is_rate_limit(r.stderr):
                open(stop, "w").close()
            print("no index: " + " ".join(r.stderr.split())[:300])
            return 1
    r = subprocess.run([a.helm, "search", "repo", "%s/%s" % (alias, chart), "--versions", "--devel",
                        "-o", "json"], capture_output=True, text=True, env=env, timeout=120)
    if r.returncode:
        print("search failed: " + " ".join(r.stderr.split())[:300])
        return 1
    rows = [x for x in json.loads(r.stdout or "[]") if x["name"] == "%s/%s" % (alias, chart)]
    hits = [x for x in rows if re.search(a.match, x["version"]) or re.search(a.match, x.get("app_version", ""))]
    print("%d published versions of %s, %d match" % (len(rows), chart, len(hits)))
    for x in hits[:16]:
        print("  %s app=%s" % (x["version"], x.get("app_version", "")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
