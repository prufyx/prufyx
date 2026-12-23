### Changed

- The pinned release-line snapshot holds the current tags of cert-manager, Istio and Kuberhealthy, so that the coverage report can count the reviewed upgrades into their newest releases. The decided figure goes from 113 to 115 of 1216 upgrades: Istio 1.31 to 1.32 and Kuberhealthy 3.1 to 3.2 are newly counted, each within custom-resource versions. cert-manager 1.20 to 1.21 is now counted too, but its total does not change: cert-manager 1.22 is released, so the window of the last five upgrades moves forward, 1.16 to 1.17 leaves it, and 1.21 to 1.22 is not decided.
