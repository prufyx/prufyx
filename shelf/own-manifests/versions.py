# SPDX-License-Identifier: AGPL-3.0-only
"""Newest patch of the last six release lines, read from the projects' public
release lists on 2026-12-23."""

IMAGES = {
    "prometheus": "quay.io/prometheus/prometheus",
    "thanos": "quay.io/thanos/thanos",
    "cortex": "quay.io/cortexproject/cortex",
}

LINES = {
    "prometheus": ["3.12.0", "3.13.7", "3.14.0", "3.15.1", "3.16.0", "3.17.0"],
    "thanos": ["0.37.2", "0.38.0", "0.39.2", "0.40.1", "0.41.0", "0.42.5"],
    "cortex": ["1.17.2", "1.18.1", "1.19.1", "1.20.1", "1.21.1", "1.22.0"],
}
