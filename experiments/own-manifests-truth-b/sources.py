"""Where every option of these manifests comes from, and a check that each release has it.

usage: python3 -I sources.py CLONES

CLONES holds shallow clones of the release tags named argo-cd-vX, wf-vX and
vault-vX. Prints one line per option and release: project, version, option,
file:line or MISSING. Exit status 1 if anything is missing.
"""
import os
import sys

VERSIONS = {
    "argo-cd": ["3.1.16", "3.2.12", "3.3.19", "3.4.19", "3.5.13", "3.6.7"],
    "wf": ["3.4.18", "3.5.15", "3.6.19", "3.7.18", "4.0.17", "4.1.8"],
    "vault": ["1.19.5", "1.20.4", "1.21.4", "2.0.4", "2.1.2", "2.2.3"],
}
CD = "docs/operator-manual/"


def keys(project, path, names):
    return [(project, n, path, "  %s:" % n) for n in names.split()]


def flags(project, path, names):
    return [(project, "--" + n, path, "--%s " % n) for n in names.split()]


def words(project, path, names, form="%s"):
    return [(project, n, path, form % n) for n in names.split()]


OPTIONS = (
    keys("argo-cd", CD + "argocd-cm.yaml",
         "url statusbadge.enabled users.session.duration passwordPattern admin.enabled accounts.alice "
         "timeout.reconciliation timeout.reconciliation.jitter application.instanceLabelKey "
         "application.resourceTrackingMethod resource.exclusions resource.customizations.ignoreDifferences.all "
         "resource.customizations.health.cert-manager.io_Certificate resource.compareoptions "
         "kustomize.buildOptions helm.valuesFileSchemes exec.enabled server.maxPodLogsToRender ui.bannercontent "
         "ui.bannerurl help.chatUrl application.links dex.config application.sync.impersonation.enabled")
    + keys("argo-cd", CD + "argocd-cmd-params-cm.yaml",
           "server.insecure redis.compression log.format.timestamp hydrator.enabled otlp.insecure "
           "controller.sharding.algorithm controller.resource.health.persist controller.diff.server.side "
           "controller.self.heal.timeout.seconds reposerver.enable.git.submodule reposerver.git.request.timeout "
           "reposerver.max.combined.directory.manifests.size server.enable.proxy.extension "
           "server.api.content.types applicationsetcontroller.policy "
           "applicationsetcontroller.enable.progressive.syncs notificationscontroller.log.level")
    + keys("argo-cd", CD + "argocd-rbac-cm.yaml", "policy.default scopes policy.csv policy.overlay.csv")
    + words("argo-cd", CD + "argocd-rbac-cm.yaml", "policy.matchMode")
    + flags("argo-cd", CD + "server-commands/argocd-server.md",
            "loglevel logformat enable-gzip repo-server-timeout-seconds x-frame-options "
            "connection-status-cache-expiration")
    + flags("argo-cd", CD + "server-commands/argocd-repo-server.md",
            "loglevel logformat parallelismlimit repo-cache-expiration default-cache-expiration")
    + flags("argo-cd", CD + "server-commands/argocd-application-controller.md",
            "loglevel logformat status-processors operation-processors app-resync repo-server-timeout-seconds "
            "kubectl-parallelism-limit app-state-cache-expiration")
    + flags("argo-cd", CD + "server-commands/argocd-applicationset-controller.md",
            "loglevel logformat concurrent-reconciliations")
    + words("argo-cd", "cmd/argocd-notification/commands/controller.go", "loglevel logformat", '"%s"')
    + words("argo-cd", CD + "high_availability.md",
            "ARGOCD_ENABLE_GRPC_TIME_HISTOGRAM ARGOCD_EXEC_TIMEOUT ARGOCD_GIT_ATTEMPTS_COUNT "
            "ARGOCD_K8SCLIENT_RETRY_MAX ARGOCD_RECONCILIATION_JITTER")
    + keys("wf", "docs/workflow-controller-configmap.yaml",
           "parallelism namespaceParallelism resourceRateLimit nodeEvents links artifactRepository "
           "images mainContainer executor metricsConfig telemetryConfig persistence workflowDefaults")
    + words("wf", "docs/workflow-controller-configmap.yaml", "navColor", "%s:")
    + words("wf", "docs/cli/argo_server.md", "secure", "--%s")
    + words("wf", "cmd/workflow-controller/main.go",
            "configmap executor-image loglevel gloglevel log-format workflow-workers workflow-ttl-workers "
            "pod-cleanup-workers qps burst", '"%s"')
    + flags("wf", "docs/cli/argo_server.md",
            "auth-mode x-frame-options api-rate-limit event-worker-count event-operation-queue-size "
            "log-format loglevel")
    + words("wf", "docs/environment-variables.md", "DEFAULT_REQUEUE_TIME WORKFLOW_GC_PERIOD ARGO_TRACE", "`%s`")
    + words("vault", "command/server,helper/serverconfig,internalshared/configutil",
            "ui cluster_name disable_mlock log_level log_format log_requests_level default_lease_ttl max_lease_ttl "
            "default_max_request_duration pid_file plugin_directory raw_storage_endpoint introspection_endpoint "
            "enable_response_header_hostname enable_response_header_raft_node_id", 'hcl:"%s')
    + words("vault", "internalshared/configutil,command/server,helper/serverconfig",
            "address cluster_address tls_disable max_request_size max_request_duration "
            "unauthenticated_metrics_access custom_response_headers prometheus_retention_time disable_hostname "
            "lockout_threshold lockout_duration lockout_counter_reset", '"%s')
    + words("vault", "physical/raft,command/server,helper/serverconfig",
            "path performance_multiplier autopilot_reconcile_interval max_entry_size", '"%s"')
    + words("vault", "api,command,helper,serviceregistration,physical/raft,scripts,.release",
            "VAULT_ADDR VAULT_API_ADDR VAULT_CLUSTER_ADDR VAULT_LOG_LEVEL VAULT_RAFT_NODE_ID "
            "VAULT_K8S_POD_NAME VAULT_K8S_NAMESPACE SKIP_CHOWN SKIP_SETCAP")
)


def files(path):
    if os.path.isfile(path):
        yield path
        return
    for top, _, names in os.walk(path):
        for name in sorted(names):
            if not name.endswith("_test.go"):
                yield os.path.join(top, name)


def find(root, paths, token):
    for part in paths.split(","):
        for name in files(os.path.join(root, part)):
            with open(name, errors="replace") as handle:
                for number, line in enumerate(handle, 1):
                    if token in line:
                        return "%s:%d" % (os.path.relpath(name, root), number)
    return None


def main(argv):
    if len(argv) != 1:
        sys.exit(__doc__)
    missing = 0
    for project, option, paths, token in OPTIONS:
        for version in VERSIONS[project]:
            root = os.path.join(argv[0], "%s-v%s" % (project, version))
            if not os.path.isdir(root):
                sys.exit("no clone: " + root)
            where = find(root, paths, token)
            missing += where is None
            print("\t".join((project, version, option, where or "MISSING")))
    print("options %d, missing %d" % (len(OPTIONS), missing), file=sys.stderr)
    sys.exit(1 if missing else 0)


if __name__ == "__main__":
    main(sys.argv[1:])
