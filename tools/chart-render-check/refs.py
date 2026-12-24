#!/usr/bin/env python3
"""Prints the lines of a downloaded chart that name a value key. Reads in memory."""
import glob
import os
import sys
import tarfile


def main(argv):
    work, name, key = argv
    found = glob.glob(os.path.join(glob.escape(work), "charts", "*", name))
    if not found:
        print("no such chart file")
        return 1
    shown = 0
    with tarfile.open(found[0]) as tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue
            text = tar.extractfile(member).read().decode("utf-8", "replace")
            for number, line in enumerate(text.splitlines(), 1):
                if key in line and shown < 25:
                    shown += 1
                    print("%s:%d: %s" % (member.name, number, line.strip()[:150]))
    print("%d lines shown for %s" % (shown, key))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
