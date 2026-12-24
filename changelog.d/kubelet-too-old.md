### Fixed

- The Kubernetes kubelet version-skew policy now applies to every upgrade step, also where no published skew rule covers it (targets 1.32 and below, and patch steps). A declared kubelet older than the limit (three minor versions, two for a kubelet below 1.25) is BLOCKED; before, `scan` and `check cncf --input` could answer PASS.
- A declared kubelet exactly three minor versions behind the target (1.25 and newer) is UNKNOWN on every step, because the policy says two things there: "up to three minor versions older" and, before upgrading kube-apiserver, "within 2 minor versions of the new API server version". Before, a published rule could pass it.
- With no kubelet version declared, a step is UNKNOWN for every target. Declare it with `--kubelet-version-min`; `check cncf --input` needs the skew fact stated as true or false.
- With signed knowledge (`--knowledge-db`, also in `check batch` and replay) the same answers apply as with the built-in knowledge; before, a kubelet skew declared unsupported or not stated could exit 0.
- `check cncf --project kubernetes --native-resource` takes no kubelet version, so a step its rules pass is now UNKNOWN (exit 11); it names `prufyx scan --kubelet-version-min` and `--kubelet-version-max`. A blocker is still BLOCKED (exit 10).
- The report says kubelet skew was evaluated only when a declared version was compared.
