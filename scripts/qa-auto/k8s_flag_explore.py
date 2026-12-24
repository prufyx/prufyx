#!/usr/bin/env python3
import k8s_flag_start

FAKE = "--zz-invented-flag-prufyx=1"
GATE = "--feature-gates=ZzInventedGatePrufyx=true"
CASES = []
for component in ("kube-apiserver", "kube-controller-manager", "kube-scheduler", "kube-proxy", "kubelet"):
    for version in ("1.21.14", "1.37.0"):
        if component == "kubelet" and version == "1.37.0":
            version = "1.34.0"
        for extra in ([], [FAKE], [GATE]):
            CASES.append((component, version, extra))

k8s_flag_start.explore(CASES)
