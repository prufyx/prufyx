#!/usr/bin/env python3
"""Start test for removed flags and feature gates of Kubernetes components.

A component of the last minor that had a flag (or gate) and of the first one
without it is started in an isolated container. Only the flag parser is judged.
This is a measurement, not proof.
"""
import re

COMPONENTS = ("kube-apiserver", "kube-controller-manager", "kube-scheduler", "kubelet", "kube-proxy")


def explore(argv_list):
    """Print the raw output of chosen starts (used to collect real messages)."""
    import k8s_flag_run as run

    for component, version, extra in argv_list:
        image = run.image_for(component, version)
        out, timed_out = run.start(image, component, extra)
        lines = out.splitlines()
        print("=== %s %s %s timed_out=%s lines=%d" % (component, version, " ".join(extra), timed_out, len(lines)))
        keep = lines[:6] + (["..."] if len(lines) > 14 else []) + lines[6:][-8:]
        print("\n".join(line[:400] for line in keep))
