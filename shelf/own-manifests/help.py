#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pull the official images of the measured releases, record digests, dump the
flag help of each program. Output goes to ../out/help next to the clone."""
import os
import subprocess
import sys

from versions import IMAGES, LINES

SUB = {
    "prometheus": [[]],
    "thanos": [["sidecar"], ["query"], ["query-frontend"], ["store"],
               ["compact"], ["rule"], ["receive"]],
    "cortex": [[]],
}


def run(cmd, timeout=600):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, timeout=timeout)
    return p.returncode, p.stdout


def main(out):
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "digests.txt"), "w") as digests:
        for project, versions in LINES.items():
            for v in versions:
                image = IMAGES[project] + ":v" + v
                rc, text = run(["docker", "pull", "-q", image], 1200)
                if rc:
                    sys.exit("pull failed: " + image + "\n" + text)
                rc, text = run(["docker", "image", "inspect", "--format",
                                "{{index .RepoDigests 0}}", image])
                digests.write(image + " " + text.strip() + "\n")
                digests.flush()
                for sub in SUB[project]:
                    help_flag = "-help" if project == "cortex" else "--help"
                    rc, text = run(["docker", "run", "--rm", "--network", "none",
                                    "--read-only", "--cap-drop", "ALL",
                                    "--user", "65534", image] + sub + [help_flag])
                    name = "-".join([project, v] + sub) + ".txt"
                    with open(os.path.join(out, name), "w") as f:
                        f.write(text)
                print(image, "ok", flush=True)


if __name__ == "__main__":
    main(sys.argv[1])
