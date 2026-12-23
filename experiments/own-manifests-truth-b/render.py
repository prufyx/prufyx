"""Write the manifests of one step X -> Y into OUT/old and OUT/new.

usage: python3 -I render.py {argo-cd|argo-workflows|vault} X Y OUT

old and new differ only in application image tags. Nothing is applied: build
with "kubectl kustomize OUT/old". Versions carry no leading "v".
"""
import os
import re
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CD_URL = "https://raw.githubusercontent.com/argoproj/argo-cd/v{x}/manifests/install.yaml"
WF_URL = "https://github.com/argoproj/argo-workflows/releases/download/v{x}/install.yaml"
CD_ARGS = [
    ("Deployment", "argocd-server", "args-server.yaml"),
    ("Deployment", "argocd-repo-server", "args-repo-server.yaml"),
    ("StatefulSet", "argocd-application-controller", "args-application-controller.yaml"),
    ("Deployment", "argocd-applicationset-controller", "args-applicationset-controller.yaml"),
    ("Deployment", "argocd-notifications-controller", "args-notifications-controller.yaml"),
]


def patch(kind, name, path):
    return "- path: %s\n  target: {kind: %s, name: %s}\n" % (path, kind, name)


def image(name, tag):
    return "- {name: %s, newTag: %s}\n" % (name, tag)


def argo_cd(x, tag, out):
    for f in ("argocd-cm.yaml", "argocd-cmd-params-cm.yaml", "argocd-rbac-cm.yaml"):
        shutil.copy(os.path.join(HERE, "argo-cd", f), out)
    body = "namespace: argocd\nresources:\n- %s\npatches:\n" % CD_URL.format(x=x)
    body += "- path: argocd-cm.yaml\n- path: argocd-cmd-params-cm.yaml\n- path: argocd-rbac-cm.yaml\n"
    for kind, name, f in CD_ARGS:
        shutil.copy(os.path.join(HERE, "argo-cd", f), out)
        body += patch(kind, name, f)
    return body + "images:\n" + image("quay.io/argoproj/argocd", "v" + tag)


def argo_workflows(x, tag, out):
    src = os.path.join(HERE, "argo-workflows")
    for f in ("workflow-controller-configmap.yaml", "postgres.yaml", "workflow-rbac.yaml", "args-server.yaml"):
        shutil.copy(os.path.join(src, f), out)
    with open(os.path.join(src, "args-controller.yaml")) as h:
        args = h.read()
    for value in ("--executor-image", "quay.io/argoproj/argoexec:v" + tag):
        args += "- {op: add, path: /spec/template/spec/containers/0/args/-, value: '%s'}\n" % value
    with open(os.path.join(out, "args-controller.yaml"), "w") as h:
        h.write(args)
    body = "namespace: argo\nresources:\n- %s\n- postgres.yaml\n- workflow-rbac.yaml\n" % WF_URL.format(x=x)
    body += "patches:\n- path: workflow-controller-configmap.yaml\n"
    body += patch("Deployment", "workflow-controller", "args-controller.yaml")
    body += patch("Deployment", "argo-server", "args-server.yaml")
    body += "images:\n"
    for name in ("quay.io/argoproj/workflow-controller", "quay.io/argoproj/argocli"):
        body += image(name, "v" + tag)
    return body


def vault(x, tag, out):
    shutil.copy(os.path.join(HERE, "vault", "config.hcl"), out)
    with open(os.path.join(HERE, "vault", "vault.yaml")) as h:
        text = h.read()
    with open(os.path.join(out, "vault.yaml"), "w") as h:
        h.write(text.replace("vault:VERSION", "vault:" + tag))
    return ("namespace: vault\nresources:\n- vault.yaml\nconfigMapGenerator:\n"
            "- {name: vault-config, files: [config.hcl]}\ngeneratorOptions: {disableNameSuffixHash: true}\n")


def main(argv):
    builders = {"argo-cd": argo_cd, "argo-workflows": argo_workflows, "vault": vault}
    if len(argv) != 4 or argv[0] not in builders:
        sys.exit(__doc__)
    project, x, y, out = argv
    for v in (x, y):
        if not re.fullmatch(r"\d+\.\d+\.\d+", v):
            sys.exit("not a version: %r" % v)
    for side, tag in (("old", x), ("new", y)):
        d = os.path.join(out, side)
        os.makedirs(d)
        body = builders[project](x, tag, d)
        with open(os.path.join(d, "kustomization.yaml"), "w") as h:
            h.write("apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\n" + body)


if __name__ == "__main__":
    main(sys.argv[1:])
