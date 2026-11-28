### Fixed

- The seven Kyverno rules are withdrawn: the UpdateRequest `v1beta1` removal rule for 1.15.0 to 1.16.0, the `reportsChunkSize` rule for 1.12.5 to 1.13.0, and the five `reportsChunkSize` rules from 1.14.5, 1.15.3, 1.16.4, 1.17.2, and 1.18.2 to 1.19.1. The upstream upgrade guide does not support a direct upgrade from previous versions installed with the YAML manifests, and no input names the install method, so the scoped PASS these rules gave was wrong for a YAML installation. Those transitions now report UNKNOWN, including the cases they used to report as blocked.
