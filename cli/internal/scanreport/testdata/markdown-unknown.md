# UNKNOWN: manifests use API versions the target does not serve; migrate them before upgrading (13 other areas were not checked)

## Jump kubernetes

- kubernetes 1.24.17 -> 1.30.4: ATTENTION on the stepwise path (hop 2 lists changes to check); never a pass
- hop 1 1.24.17 -> 1.25: UNDECIDED (DECLARATION\_MISSING, DOCUMENTS\_TEMPLATED, API\_VERSION\_NOT\_SERVED, API\_VERSION\_NOT\_REVIEWED)
- hop 2 1.25 -> 1.26: ATTENTION kubernetes.synthetic-notice.1-25-0-to-1-26-0: Back up etcd before you start; the stored objects are rewritten.
- hop 3 1.26 -> 1.27: UNDECIDED (DECLARATION\_MISSING, DOCUMENTS\_TEMPLATED, API\_VERSION\_NOT\_SERVED, API\_VERSION\_NOT\_REVIEWED)
- hop 4 1.27 -> 1.28: UNDECIDED (LINE\_NOT\_ATTESTED, DECLARATION\_MISSING, DOCUMENTS\_TEMPLATED, API\_VERSION\_NOT\_SERVED, API\_VERSION\_NOT\_REVIEWED)
- hop 5 1.28 -> 1.29: UNDECIDED (DECLARATION\_MISSING, DOCUMENTS\_TEMPLATED, API\_VERSION\_NOT\_SERVED, API\_VERSION\_NOT\_REVIEWED)
- hop 6 1.29 -> 1.30.4: UNDECIDED (DECLARATION\_MISSING, DOCUMENTS\_TEMPLATED, API\_VERSION\_NOT\_SERVED, API\_VERSION\_NOT\_REVIEWED)
- decided by hop 2
- missing for hop 1: DECLARATION\_MISSING, DOCUMENTS\_TEMPLATED, API\_VERSION\_NOT\_SERVED, API\_VERSION\_NOT\_REVIEWED; next: if they are, add resourceScopeComplete: true to prufyx.yaml or pass --resource-scope-complete
- missing for hop 3: DECLARATION\_MISSING, DOCUMENTS\_TEMPLATED, API\_VERSION\_NOT\_SERVED, API\_VERSION\_NOT\_REVIEWED; next: if they are, add resourceScopeComplete: true to prufyx.yaml or pass --resource-scope-complete
- missing for hop 4: LINE\_NOT\_ATTESTED, DECLARATION\_MISSING, DOCUMENTS\_TEMPLATED, API\_VERSION\_NOT\_SERVED, API\_VERSION\_NOT\_REVIEWED; next: if they are, add resourceScopeComplete: true to prufyx.yaml or pass --resource-scope-complete
- missing for hop 5: DECLARATION\_MISSING, DOCUMENTS\_TEMPLATED, API\_VERSION\_NOT\_SERVED, API\_VERSION\_NOT\_REVIEWED; next: if they are, add resourceScopeComplete: true to prufyx.yaml or pass --resource-scope-complete
- missing for hop 6: DECLARATION\_MISSING, DOCUMENTS\_TEMPLATED, API\_VERSION\_NOT\_SERVED, API\_VERSION\_NOT\_REVIEWED; next: if they are, add resourceScopeComplete: true to prufyx.yaml or pass --resource-scope-complete
- scope: composed from the hops of the planned path through the named releases, from the reviewed removed-API rules, line reviews and one-way notices that apply to each hop, for the objects of the manifests as they are today; a direct skip of a release line, other patch releases of an intermediate line, behaviour changes without a removed API, and gaps the report lists outside any hop are not part of a pass; kubelet skew not checked: no kubelet version is declared (--kubelet-version-min, --kubelet-version-max)

## NOT CHECKED (14)

| Area | What | Next step |
| --- | --- | --- |
| etcd | etcd is not evaluated by scan yet | verify its upgrade notes by hand; prufyx catalog cncf --project etcd lists the checks that exist for it |
| kubernetes | 1 manifest(s) use API versions that the review of Kubernetes 1.30 does not list as served | check those API versions against the Kubernetes 1.30 API reference by hand |
| kubernetes | 1 manifest(s) use API versions Kubernetes 1.30 does not serve, removed on a line this upgrade enters | no reviewed rule decided them; migrate them to a served API version before upgrading, and the gaps for the step that enters the line say why |
| kubernetes | it is not declared that these manifests are applied to the target kubernetes API | if they are, add targetApplyRequired: true to prufyx.yaml or pass --target-api-apply-required |
| kubernetes | the kubernetes distribution is not declared | for upstream builds, add distribution: official\_upstream to prufyx.yaml or pass --distribution official\_upstream |
| kubernetes | the kubernetes manifests are not declared to be the complete set you apply | if they are, add resourceScopeComplete: true to prufyx.yaml or pass --resource-scope-complete |
| kubernetes | 1 document(s) may hold unrendered templates or unresolved variables; first: ConfigMap metadata.name (line 1) | render them (for example with helm template, after any variable substitution) and scan the output; if they are already rendered, check those documents by hand |
| kubernetes 1.24.17 -> 1.25 | the kubelet version skew of this step is not checked: the lowest kubelet version is not declared | add --kubelet-version-min X.Y.Z (and --kubelet-version-max for a mixed fleet) or minimumKubeletVersion in prufyx.yaml; declare only what is true |
| kubernetes 1.25 -> 1.26 | the kubelet version skew of this step is not checked: the lowest kubelet version is not declared | add --kubelet-version-min X.Y.Z (and --kubelet-version-max for a mixed fleet) or minimumKubeletVersion in prufyx.yaml; declare only what is true |
| kubernetes 1.26 -> 1.27 | the kubelet version skew of this step is not checked: the lowest kubelet version is not declared | add --kubelet-version-min X.Y.Z (and --kubelet-version-max for a mixed fleet) or minimumKubeletVersion in prufyx.yaml; declare only what is true |
| kubernetes 1.27 -> 1.28 | the kubelet version skew of this step is not checked: the lowest kubelet version is not declared | add --kubelet-version-min X.Y.Z (and --kubelet-version-max for a mixed fleet) or minimumKubeletVersion in prufyx.yaml; declare only what is true |
| kubernetes 1.27 -> 1.28 | no review confirms that the removed-API rules for kubernetes 1.28 name every API that line removes | check the kubernetes 1.28 release notes for other removed APIs by hand, or request a line review |
| kubernetes 1.28 -> 1.29 | the kubelet version skew of this step is not checked: the lowest kubelet version is not declared | add --kubelet-version-min X.Y.Z (and --kubelet-version-max for a mixed fleet) or minimumKubeletVersion in prufyx.yaml; declare only what is true |
| kubernetes 1.29 -> 1.30.4 | the kubelet version skew of this step is not checked: the lowest kubelet version is not declared | add --kubelet-version-min X.Y.Z (and --kubelet-version-max for a mixed fleet) or minimumKubeletVersion in prufyx.yaml; declare only what is true |

## DOCUMENTS NOT READ IN FULL (1)

| Where | Object | What |
| --- | --- | --- |
| sha256:d1f97aec87d2:1 | v1 ConfigMap | partly read: removed-API check only; render it (for example with helm template) and scan the output |

## ONE-WAY CHANGES (1)

| Area | Rule | What |
| --- | --- | --- |
| kubernetes 1.25 -> 1.26 | `kubernetes.synthetic-notice.1-25-0-to-1-26-0` | This is a one-way change that cannot be rolled back. Before you upgrade: Back up etcd before you start; the stored objects are rewritten. |

## SOURCES

| Rules | Source | Lines | Revision |
| --- | --- | --- | --- |
| `kubernetes.synthetic-notice.1-25-0-to-1-26-0` | <https://github.com/kubernetes/website/blob/9f1af2971c32124bff0a1f42255ba5a2f3c8a16f/content/en/releases/version-skew-policy.md> | 189-193 | `9f1af2971c32` |

Read 2 documents over 6 hops; 1 of 2 components have rules (partially evaluated).

Scope limits: node and kubelet version skew not evaluated; Kubernetes: only API versions in the supplied manifests are evaluated; live cluster objects, CRDs, stored versions, admission and component configuration are not.

note: 1 input file is readable by other users; use --input-permissions strict to refuse them

Evidence: every finding cites pinned upstream source (--verbose). No network used.

<details>
<summary>Evidence and provenance</summary>

```
evaluated at: 2001-01-01T00:00:00Z
input: sha256:e82ec12fddc5793f21b09d3c46f07b142b8bd96ab4ea1c1e338133948dd8a07d
knowledge: embedded cncf-0000-00-00.0 sha256:0000000000000000000000000000000000000000000000000000000000000000
engine contract: sha256:0d46478e7a818c192fa57367bf17bf5a066ec7e414d0b745e0f900fd319fd463
build: development
network used: no
```

</details>
