### Changed

- Renewed the 10 Strimzi custom-resource version-removal rules by re-derivation with extractor 2.21.0 (new end 16 March 2027). The remediation advice text of these 10 rules changed to the wording of the current extractor: it now asks to verify a completed storage migration before removing old status.storedVersions, then to migrate manifests and clients to the v1 API, and to follow the supported controller migration or investigate before the upgrade.
- Strimzi lines 0.50, 0.51, 1.2 and 1.3 had been withdrawn earlier; they are attested again by this re-derivation, together with line 1.4 (they are not new release lines), so the four lines leave the withdrawn-line list of the extractor batch and its test table. Strimzi line 1.1 stays withdrawn.
- Renewed 8 line attestations by re-deriving them with the same extractor builds against the same pinned tags: KEDA 2.17 to 2.21 (5) and Antrea 2.3 to 2.5 (3). The new end dates are 16 February 2027 (Antrea) and 23 February 2027 (KEDA).
- Re-derived the 19 Kubernetes served-API lists for lines 1.19 to 1.37 from the pinned OpenAPI specification (new end 18 March 2027).
- Refreshed the pinned coverage snapshot of KEDA to the current upstream tags (releases 2.21.1 and 2.21.2 added to line 2.21); no other project changed. This keeps the KEDA upgrade pairs decided, as the renewed KEDA attestations require.
