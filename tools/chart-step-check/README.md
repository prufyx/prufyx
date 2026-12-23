# Chart step check (experiment)

Seven checks on one chart upgrade step, from the old and the new chart package and, when given, renders of both.
It is not part of the `prufyx` command and gives no verdict on an upgrade.

1. default values keys that are gone and no template can be seen to read
2. keys the old values set that the new `values.schema.json` refuses
3. fields the API server does not let an update change
4. definitions: a served version lost, or files in `crds/` changed (an upgrade does not apply them)
5. `kubeVersion` excludes versions the old chart allowed
6. API versions removed from Kubernetes
7. `appVersion` (information only)

Each check ends as `done-found`, `done-nothing` or `not-done` with a reason. Any doubt is `not-done`.

Check 3 is about the built-in kinds. A changed custom resource is named in the same line as `not covered` and does
not by itself make the check `not-done`; validation rules in its definition are not read.

Needs Python 3 and PyYAML.

    python3 test_chart_step.py
    python3 chart_step.py STEPS OUT [--renders DIR --kube 1.34] [--fixedfields BINARY]

`STEPS/<step>/{old,new}/` holds a chart directory or one `.tgz`. `DIR/<step>/` holds `old-1.yaml`, `old-2.yaml`,
`new.yaml` and, for a failed render, `new.error.txt`. A `values.yaml` there says the renders used those values.

Limits: the application's behaviour is not checked; a values key that no default names, and fields of list
items, are not proven; the schema check reads refused keys, not types or required fields.
