# chart-render-check

Measures whether a chart value that a source reading calls removed still has an
effect in the published charts. Rendering only (`helm template`).

    python3 -I render_check.py --helm /path/helm --work DIR --id NAME \
      --path a.b --value 'true' \
      --old 'repo:https://host/charts#name@1.0.0' \
      --new 'repo:https://host/charts#name@2.0.0'

| verdict | when |
|---|---|
| `CONFIRMED` | the value changes the old render and not the new one, or the new chart refuses it (schema or fail message) |
| `NOT_CONFIRMED` | the value changes the new render |
| `NOT_MEASURABLE` | it changes neither, a chart is not found, or a render fails |

Lines that differ between renders of the same input are masked. `locate.py`
prints what a repository says about its chart at two commits.

Tests: `python3 -m unittest` in this folder; set `HELM` to include the render test.
