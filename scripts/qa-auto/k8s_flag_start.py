#!/usr/bin/env python3
"""Start test for removed flags and feature gates of Kubernetes components.

A component of the last minor that had a flag (or gate) and of the first one
without it is started in an isolated container, with no cluster. Only the flag
parser is judged:

  refused   the component's own message names the tested flag or gate as unknown
  accepted  no such message, and the start reached a later step that fails for
            lack of a cluster (see PAST_PARSING)
  locked    the gate is known but this value is not allowed (locked, or another
            gate it depends on is off); the other value is tried
  unclear  anything else

A row counts as seen removed only when the old version accepts, the new one
refuses, and the controls of both starts hold. This is a measurement, not proof.

Run (in an isolated box with docker): k8s_flag_start.py run | cleanup
"""
import concurrent.futures
import json
import os
import re
import sys

APISERVER = "kube-apiserver"
KCM = "kube-controller-manager"
SCHEDULER = "kube-scheduler"
KUBELET = "kubelet"
PROXY = "kube-proxy"
COMPONENTS = (APISERVER, KCM, SCHEDULER, KUBELET, PROXY)

FAKE_FLAG = "zz-invented-flag-prufyx"
FAKE_GATE = "ZzInventedGatePrufyx"

# The last step each component reaches without a cluster. All come after the
# flags are parsed and the feature gates are set.
PAST_PARSING = {
    APISERVER: (r"Unable to find suitable network address",),
    KCM: (r"invalid configuration: no configuration has been provided",),
    SCHEDULER: (r"invalid configuration: no configuration has been provided",),
    PROXY: (r"unable to load in-cluster configuration, KUBERNETES_SERVICE_HOST",),
    KUBELET: (r"mkdir /var/lib/kubelet: read-only file system",
              # 1.26 has no default endpoint and stops one step earlier, after
              # the feature gates are set.
              r"failed to validate kubelet flags: the container runtime endpoint address was not specified"),
}
OLDEST_MINOR = 20

KLOG_PREFIX = re.compile(r"^[IWEF]\d{4} [\d:.]+\s+\d+ [\w./-]+:\d+\] ")


def message_at(out, position):
    begin = out.rfind("\n", 0, position) + 1
    end = out.find("\n", position)
    line = out[begin:] if end < 0 else out[begin:end]
    return KLOG_PREFIX.sub("", line).strip()


def judge(out, component, kind, name):
    """Return (verdict, message) for one start. kind is flag, gate or none."""
    escaped = re.escape(name) if name else ""
    if kind == "flag":
        found = re.search(r"(?:unknown flag: --|flag provided but not defined: --?)%s(?![\w-])" % escaped, out)
        if found:
            return "refused", message_at(out, found.start())
    if kind == "gate":
        found = re.search(r"unrecognized feature[- ]gate: %s(?![\w])" % escaped, out)
        if found:
            return "refused", message_at(out, found.start())
        found = re.search(r"cannot set feature gate %s to (?:true|false), feature is locked to"
                          r"|(?<!\w)%s is enabled, but depends on features that are disabled" % (escaped, escaped), out)
        if found:
            return "locked", message_at(out, found.start())
    # A complaint about something else, or about the value, decides nothing.
    other = re.search(
        r"unknown (?:shorthand )?flag|flag provided but not defined|unrecognized feature[- ]gate"
        r"|invalid argument .* for \"|cannot set feature gate", out)
    if other:
        return "unclear", message_at(out, other.start())
    for marker in PAST_PARSING[component]:
        found = re.search(marker, out)
        if found:
            return "accepted", message_at(out, found.start())
    lines = [line for line in out.splitlines() if line.strip() and "running command: exit status" not in line]
    return "unclear", KLOG_PREFIX.sub("", lines[-1])[:300] if lines else "no output"


def controls_hold(baseline, fake_flag, fake_gate):
    return baseline == "accepted" and fake_flag == "refused" and fake_gate == "refused"


def outcome(old_controls, new_controls, old, new):
    if not (old_controls and new_controls):
        return "not decided (controls)"
    if old == "accepted" and new == "refused":
        return "seen removed"
    if old == "accepted" and new == "accepted":
        return "still accepted"
    if old == "refused":
        return "old version already refuses"
    return "not decided"


def flag_rows():
    """(table row, first minor without it, component, flag, a value once valid)."""
    rows = []

    def add(row, minor, component, *flags):
        for text in flags:
            name, _, value = text.partition("=")
            rows.append({"row": row, "minor": minor, "component": component, "name": name, "value": value})

    add("scheduler 1.22", 22, SCHEDULER, "hard-pod-affinity-symmetric-weight=1",
        "scheduler-name=default-scheduler", "algorithm-provider=DefaultProvider")
    add("HPA/SSH 1.22", 22, KCM, "horizontal-pod-autoscaler-use-rest-clients=true")
    add("HPA/SSH 1.22", 22, APISERVER, "ssh-user=admin", "ssh-keyfile=/tmp/k", "ssh-key=/tmp/k")
    add("chaos 1.22", 22, KUBELET, "chaos-chance=0.0")
    add("scheduler policy 1.23", 23, SCHEDULER, "policy-config-file=/tmp/p", "policy-configmap=p",
        "policy-configmap-namespace=kube-system", "use-legacy-policy-config=false")
    add("kubelet 1.23", 23, KUBELET, "experimental-bootstrap-kubeconfig=/tmp/k", "seccomp-profile-root=/tmp/s")
    add("dockershim 1.24", 24, KUBELET, "network-plugin=cni", "cni-bin-dir=/opt/cni/bin",
        "cni-conf-dir=/etc/cni/net.d", "cni-cache-dir=/tmp/c", "network-plugin-mtu=1500",
        "docker-endpoint=unix:///var/run/docker.sock", "image-pull-progress-deadline=1m",
        "experimental-dockershim-root-directory=/tmp/d",
        "experimental-check-node-capabilities-before-mount=false", "non-masquerade-cidr=10.0.0.0/8")
    add("insecure 1.24", 24, APISERVER, "insecure-port=0", "port=0", "address=127.0.0.1",
        "insecure-bind-address=127.0.0.1")
    add("insecure 1.24", 24, KCM, "port=0", "address=127.0.0.1")
    add("insecure 1.24", 24, SCHEDULER, "port=0", "address=127.0.0.1")
    add("apiserver/KCM 1.24", 24, APISERVER, "experimental-encryption-provider-config=/tmp/e",
        "target-ram-mb=1000", "deserialization-cache-size=100", "really-crash-for-testing=false")
    add("apiserver/KCM 1.24", 24, KCM, "deployment-controller-sync-period=30s")
    add("apiserver/KCM 1.24", 24, KUBELET, "really-crash-for-testing=false")
    add("apiserver/KCM 1.25", 25, APISERVER, "service-account-api-audiences=a")
    add("apiserver/KCM 1.25", 25, KCM, "deleting-pods-qps=0.1", "deleting-pods-burst=10",
        "register-retry-count=10", "experimental-cluster-signing-duration=8760h")
    add("memcg 1.25", 25, KUBELET, "experimental-kernel-memcg-notification=false")
    for component in COMPONENTS:
        add("klog 1.26", 26, component, "logtostderr=true", "log-dir=/tmp", "log-file=/tmp/l",
            "alsologtostderr=false", "stderrthreshold=2", "log-backtrace-at=a.go:1", "add-dir-header=false",
            "log-file-max-size=1800", "one-output=false", "skip-headers=false", "skip-log-headers=false")
    add("KCM 1.27", 27, KCM, "enable-taint-manager=true", "pod-eviction-timeout=5m",
        "master-service-namespace=default")
    add("KCM 1.27", 27, APISERVER, "master-service-namespace=default")
    add("container-runtime 1.27", 27, KUBELET, "container-runtime=remote")
    add("lock-object 1.28", 28, SCHEDULER, "lock-object-namespace=kube-system",
        "lock-object-name=kube-scheduler")
    add("kubelet 1.31", 31, KUBELET, "keep-terminated-pod-volumes=false", "iptables-masquerade-bit=14",
        "iptables-drop-bit=15")
    add("KCM 1.31", 31, KCM, "horizontal-pod-autoscaler-upscale-delay=3m",
        "horizontal-pod-autoscaler-downscale-delay=5m", "volume-host-cidr-denylist=127.0.0.0/8")
    add("proxy-port-range 1.31", 31, PROXY, "proxy-port-range=30000-32000")
    add("runonce 1.32", 32, KUBELET, "runonce=false")
    add("apiserver cloud 1.33", 33, APISERVER, "cloud-provider=external", "cloud-config=/tmp/c")
    add("kubelet 1.34", 34, KUBELET, "cloud-config=/tmp/c", "register-schedulable=true")
    add("pause image 1.35", 35, KUBELET, "pod-infra-container-image=registry.k8s.io/pause:3.9")
    add("cAdvisor 1.37", 37, KUBELET, "application-metrics-count-limit=100",
        "boot-id-file=/proc/sys/kernel/random/boot_id", "container-hints=/tmp/h",
        "containerd=/run/containerd/containerd.sock", "containerd-namespace=k8s.io",
        "enable-load-reader=false", "event-storage-age-limit=default=0", "event-storage-event-limit=default=0",
        "global-housekeeping-interval=1m", "log-cadvisor-usage=false", "machine-id-file=/etc/machine-id",
        "storage-driver-buffer-duration=1m", "storage-driver-db=cadvisor", "storage-driver-host=localhost:8086",
        "storage-driver-password=root", "storage-driver-secure=false", "storage-driver-table=stats",
        "storage-driver-user=root")
    add("KCM 1.37", 37, KCM, "concurrent-service-syncs=1")
    return rows


GATES = {
    22: "AttachVolumeLimit BlockVolume CSIBlockVolume CSIDriverRegistry CSIMigrationAWSComplete "
        "CSIMigrationAzureDiskComplete CSIMigrationAzureFileComplete CSIMigrationGCEComplete "
        "CSIMigrationOpenStackComplete EvenPodsSpread RotateKubeletClientCertificate TokenRequest "
        "TokenRequestProjection VolumePVCDataSource",
    23: "BalanceAttachedNodeVolumes CRIContainerLogRotation CSIMigrationvSphereComplete CSINodeInfo "
        "ExternalPolicyForExternalIP LegacyNodeRoleBehavior NodeDisruptionExclusion RootCAConfigMap "
        "RunAsGroup SCTPSupport ServiceAppProtocol ServiceNodeExclusion ServiceTopology Sysctls "
        "VolumeSnapshotDataSource",
    24: "BoundServiceAccountTokenVolume CronJobControllerV2 EnableEquivalenceClassCache "
        "NamespaceDefaultLabelName NodeLease ServiceAccountIssuerDiscovery StartupProbe "
        "SupportNodePidsLimit SupportPodPidsLimit",
    25: "CSIServiceAccountToken EndpointSlice EndpointSliceNodeName EndpointSliceProxying "
        "GenericEphemeralVolume HugePageStorageMediumSize IPv6DualStack ImmutableEphemeralVolumes "
        "IngressClassNamespacedParams RuntimeClass SetHostnameAsFQDN StorageObjectInUseProtection "
        "StreamingProxyRedirects TTLAfterFinished ValidateProxyRedirects VolumeSubpath "
        "VolumeSubpathEnvExpansion WarningHeaders WindowsEndpointSliceProxying",
    26: "AllowInsecureBackendProxy CSIMigrationOpenStack CSIVolumeFSGroupPolicy CSRDuration "
        "ConfigurableFSGroupPolicy DefaultPodTopologySpread DynamicKubeletConfig IndexedJob "
        "NonPreemptingPriority PodAffinityNamespaceSelector PodDisruptionBudget PodOverhead "
        "PreferNominatedNode SelectorIndex ServiceLBNodePortControl ServiceLoadBalancerClass SuspendJob",
    27: "CSIInlineVolume CSIMigration CSIMigrationAWS CSIMigrationAzureDisk ControllerManagerLeaderMigration "
        "DaemonSetUpdateSurge EphemeralContainers ExpandCSIVolumes ExpandInUsePersistentVolumes "
        "ExpandPersistentVolumes IdentifyPodOS LocalStorageCapacityIsolation NetworkPolicyEndPort "
        "StatefulSetMinReadySeconds",
    28: "AdvancedAuditing CSIMigrationGCE CSIStorageCapacity DelegateFSGroupToCSIDriver DevicePlugins "
        "DisableAcceleratorUsageMetrics DryRun EndpointSliceTerminatingCondition MixedProtocolLBService "
        "NetworkPolicyStatus PodHasNetworkCondition PodSecurity ServiceIPStaticSubrange "
        "ServiceInternalTrafficPolicy UserNamespacesStatelessPodsSupport WindowsHostProcessContainers",
    29: "CSIMigrationvSphere CronJobTimeZone DownwardAPIHugePages GRPCContainerProbe "
        "JobMutableNodeSchedulingDirectives JobTrackingWithFinalizers KubeletCredentialProviders "
        "LegacyServiceAccountTokenNoAutoGeneration MultiCIDRRangeAllocator OpenAPIV3 "
        "ProbeTerminationGracePeriod RetroactiveDefaultStorageClass SeccompDefault TopologyManager",
    30: "APISelfSubjectReview CSIMigrationAzureFile ExpandedDNSConfig ExperimentalHostUserNamespaceDefaulting "
        "IPTablesOwnershipCleanup KubeletPodResources KubeletPodResourcesGetAllocatable "
        "LegacyServiceAccountTokenTracking MinimizeIPTablesRestore ProxyTerminatingEndpoints "
        "RemoveSelfLink SecurityContextDeny",
    31: "APIPriorityAndFairness CSIMigrationRBD CSINodeExpandSecret ConsistentHTTPGetHandlers "
        "CustomResourceValidationExpressions DefaultHostNetworkHostPortsInPodTemplates "
        "InTreePluginAWSUnregister InTreePluginAzureDiskUnregister InTreePluginAzureFileUnregister "
        "InTreePluginGCEUnregister InTreePluginOpenStackUnregister InTreePluginRBDUnregister "
        "InTreePluginvSphereUnregister JobReadyPods ReadWriteOncePod ServiceNodePortStaticSubrange "
        "SkipReadOnlyValidationGCE",
    32: "CloudDualStackNodeIPs DRAControlPlaneController HPAContainerMetrics KMSv2 KMSv2KDF "
        "LegacyServiceAccountTokenCleanUp MinDomainsInPodTopologySpread NewVolumeManagerReconstruction "
        "NodeOutOfServiceVolumeDetach PodHostIPs ServerSideApply ServerSideFieldValidation "
        "StableLoadBalancerNodeSet ValidatingAdmissionPolicy ZeroLimitedNominalConcurrencyShares",
    33: "APIListChunking AdmissionWebhookMatchConditions AggregatedDiscoveryEndpoint AppArmor AppArmorFields "
        "CPUManager DisableCloudProviders DisableKubeletCloudCredentialProviders EfficientWatchResumption "
        "JobPodFailurePolicy KubeProxyDrainingTerminatingNodes PDBUnhealthyPodEvictionPolicy "
        "PersistentVolumeLastPhaseTransitionTime RemainingItemCount VolumeCapacityPriority WatchBookmark",
    34: "DevicePluginCDIDevices PodDisruptionConditions",
    35: "AllowServiceLBStatusOnNonLB ComponentSLIs LoadBalancerIPMode SizeMemoryBackedVolumes "
        "UserNamespacesPodSecurityStandards",
    36: "CSIMigrationPortworx HonorPVReclaimPolicy InTreePluginPortworxUnregister TopologyAwareHints",
    37: "GangScheduling RelaxedDNSSearchValidation WorkloadAwarePreemption",
}


def gate_rows():
    return [{"minor": minor, "component": component, "name": name}
            for minor, names in sorted(GATES.items())
            for name in names.split()
            for component in COMPONENTS]


def extra_args(kind, name, value):
    if kind == "flag":
        return ["--%s=%s" % (name, value)]
    if kind == "gate":
        return ["--feature-gates=%s=%s" % (name, value)]
    return []


def flag_names(out):
    return set(re.findall(r'FLAG: --([\w-]+)=', out))


class Lab:
    """Starts one component version and remembers what it answered."""

    def __init__(self, record, component, start):
        self.record, self.component, self.start = record, component, start
        base_out, _ = start(record, component, [])
        self.flags = flag_names(base_out)
        self.baseline = judge(base_out, component, "none", "")
        self.fake_flag = self.probe("flag", FAKE_FLAG, "1")
        self.fake_gate = self.probe("gate", FAKE_GATE, "true")
        self.ok = controls_hold(self.baseline[0], self.fake_flag[0], self.fake_gate[0])

    def probe(self, kind, name, value):
        out, timed_out = self.start(self.record, self.component, extra_args(kind, name, value))
        verdict, message = judge(out, self.component, kind, name)
        if timed_out and verdict == "accepted":
            return "unclear", "time limit"
        return verdict, message


def measure(row, kind, old_lab, new_lab):
    value = row.get("value", "true")
    old = old_lab.probe(kind, row["name"], value)
    if kind == "gate" and old[0] == "locked":
        value = "false"
        old = old_lab.probe(kind, row["name"], value)
    new = new_lab.probe(kind, row["name"], value)
    return dict(row, kind=kind, value=value,
                old_version=old_lab.record["version"], new_version=new_lab.record["version"],
                old=old[0], old_message=old[1], new=new[0], new_message=new[1],
                outcome=outcome(old_lab.ok, new_lab.ok, old[0], new[0]))


def versions_needed(run, state, minors):
    wanted = set()
    for minor in minors:
        wanted.add((minor - 1, run.latest_patch(state, minor - 1)))
        wanted.add((minor, "1.%d.0" % minor))
    return sorted(wanted)


def main_run():
    import k8s_flag_run as run

    state = run.load_state()
    minors = sorted(GATES)
    wanted = versions_needed(run, state, minors)
    run.save_state(state)
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=6)

    images = {}
    jobs = {pool.submit(run.registry_image, state, component, version): (component, minor, version)
            for minor, version in wanted for component in COMPONENTS if component != KUBELET}
    for job in concurrent.futures.as_completed(jobs):
        component, minor, version = jobs[job]
        try:
            images[component, minor, version] = job.result()
        except RuntimeError as error:
            print("no image %s %s: %s" % (component, version, error))
    run.save_state(state)

    flags = flag_rows()
    kubelet_minors = {m for row in flags if row["component"] == KUBELET for m in (row["minor"] - 1, row["minor"])}
    nodes = run.node_images(state, kubelet_minors)
    labs = {}
    by_image = {}

    def lookup(component, minor, new):
        if component == KUBELET:
            if minor not in nodes:
                nodes.update(run.node_images(state, set(nodes) | {minor}))
            return nodes.get(minor)
        version = "1.%d.0" % minor if new else run.latest_patch(state, minor)
        if (component, minor, version) not in images:
            try:
                images[component, minor, version] = run.registry_image(state, component, version)
            except RuntimeError as error:
                print("no image %s %s: %s" % (component, version, error))
                return None
            run.save_state(state)
        return images[component, minor, version]

    def prepare(keys):
        jobs = {}
        for component, minor, new in sorted(keys):
            record = lookup(component, minor, new)
            if record is None:
                continue
            ident = (component, record["run"])
            if ident not in by_image:
                by_image[ident] = pool.submit(Lab, record, component, run.start)
            jobs[component, minor, new] = by_image[ident]
        for key, job in jobs.items():
            labs[key] = job.result()

    def keys_of(rows):
        return {key for row in rows for key in ((row["component"], row["minor"] - 1, False),
                                                (row["component"], row["minor"], True))}

    # The proxy row does not name its flag, so read it off the two flag dumps.
    prepare(keys_of(flags + gate_rows()) | {(PROXY, 33, False), (PROXY, 34, True)})
    gone = []
    if (PROXY, 33, False) in labs and (PROXY, 34, True) in labs:
        gone = sorted(labs[PROXY, 33, False].flags - labs[PROXY, 34, True].flags)
        for name in gone:
            flags.append({"row": "proxy wait 1.34 (name from flag dumps)", "minor": 34,
                          "component": PROXY, "name": name, "value": "1s"})

    def one(row, kind):
        old_lab = labs.get((row["component"], row["minor"] - 1, False))
        new_lab = labs.get((row["component"], row["minor"], True))
        if old_lab is None or new_lab is None:
            return dict(row, kind=kind, value=row.get("value", "true"), outcome="not tested (no image)")
        return measure(row, kind, old_lab, new_lab)

    results = list(pool.map(lambda row: one(row, "flag"), flags))
    gates = list(pool.map(lambda row: one(row, "gate"), gate_rows()))
    results += gates

    # A gate the old version already refuses left earlier than the table says:
    # step back one minor at a time until a version still takes it.
    pending = gates
    while True:
        rows = [{"minor": item["minor"] - 1, "component": item["component"], "name": item["name"],
                 "table_minor": item.get("table_minor", item["minor"])}
                for item in pending
                if item["outcome"] == "old version already refuses" and item["minor"] - 2 >= OLDEST_MINOR]
        if not rows:
            break
        prepare(keys_of(rows))
        pending = list(pool.map(lambda row: one(row, "gate"), rows))
        results += pending

    controls = [{"component": c, "version": lab.record["version"], "image": lab.record["digest"],
                 "binary_sha256": lab.record.get("binary_sha256"), "ok": lab.ok, "baseline": lab.baseline,
                 "fake_flag": lab.fake_flag, "fake_gate": lab.fake_gate}
                for (c, _), job in sorted(by_image.items()) for lab in [job.result()]]
    report = {"hub_pulls": state["hub_pulls"], "proxy_flags_gone_1_34": gone,
              "controls": controls, "results": results}
    path = os.path.join(run.WORK, "results.json")
    with open(path, "w") as handle:
        json.dump(report, handle, indent=1)
    summary = os.path.join(run.WORK, "summary.txt")
    with open(summary, "w") as handle:
        handle.write(render(report))
    print("wrote %s and %s" % (path, summary))


def render(report):
    results = report["results"]
    lines = []
    for kind in ("flag", "gate"):
        counts = {}
        for item in results:
            if item["kind"] == kind:
                counts[item["outcome"]] = counts.get(item["outcome"], 0) + 1
        lines.append("counts %s (component, name): %s" % (kind, json.dumps(counts, sort_keys=True)))
    lines.append("hub pulls: %d; proxy flags gone at 1.34: %s" % (report["hub_pulls"], report["proxy_flags_gone_1_34"]))
    lines.append("controls failed:")
    for item in report["controls"]:
        if not item["ok"]:
            lines.append("  %s %s baseline=%s flag=%s gate=%s" % (
                item["component"], item["version"], item["baseline"], item["fake_flag"], item["fake_gate"]))
    lines.append("")
    lines.append("flags: component | flag=value | old version result | new version result | outcome | new message")
    for item in results:
        if item["kind"] != "flag":
            continue
        detail = item.get("new_message", "")
        if item["outcome"] not in ("seen removed", "still accepted"):
            detail = "old: %s || new: %s" % (item.get("old_message", ""), item.get("new_message", ""))
        elif item["outcome"] == "still accepted":
            detail = "-"
        lines.append("%s | %s=%s | %s %s | %s %s | %s | %s" % (
            item["component"], item["name"], item["value"], item.get("old_version", "-"), item.get("old", "-"),
            item.get("new_version", "-"), item.get("new", "-"), item["outcome"], detail))
    lines.append("")
    lines.append("gates seen removed, one line per message form (GATE stands for the name):")
    forms = {}
    other = {}
    for item in results:
        if item["kind"] != "gate":
            continue
        where = "1.%d %s %s->%s" % (item["minor"], item["component"], item.get("old_version"), item.get("new_version"))
        if "table_minor" in item:
            where += " (table says 1.%d)" % item["table_minor"]
        if item["outcome"] == "seen removed":
            form = item["new_message"].replace(item["name"], "GATE")
            name = item["name"] + ("(=false)" if item["value"] == "false" else "")
            forms.setdefault((where, form), []).append(name)
        else:
            why = "%s [old %s, new %s]" % (item["outcome"], item.get("old", "-"), item.get("new", "-"))
            other.setdefault((where, why), []).append(item["name"])
    for (where, form), names in sorted(forms.items()):
        lines.append("%s | %s | %s" % (where, form, " ".join(names)))
    lines.append("")
    lines.append("gates, everything else:")
    for (where, why), names in sorted(other.items()):
        lines.append("%s | %s | %s" % (where, why, " ".join(names)))
    lines.append("")
    lines.append("images (version: component digest):")
    by_version = {}
    for item in report["controls"]:
        text = "%s %s" % (item["component"], item["image"].split("@")[1])
        if item["binary_sha256"]:
            text += " (run without file capability, binary sha256 %s)" % item["binary_sha256"]
        by_version.setdefault(item["version"], []).append(text)
    for version, texts in sorted(by_version.items(), key=lambda pair: [int(p) for p in pair[0].split(".")]):
        lines.append("%s: %s" % (version, "; ".join(texts)))
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    command = sys.argv[1:]
    if command == ["run"]:
        main_run()
    elif command == ["cleanup"]:
        import k8s_flag_run
        k8s_flag_run.cleanup()
    else:
        sys.exit("usage: k8s_flag_start.py run | cleanup")
