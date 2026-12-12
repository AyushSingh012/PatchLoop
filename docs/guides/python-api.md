# Use it from Python

Everything the command line does is also available from Python code, for your own scripts,
bots or dashboards.

```sh
pip install patchloop
```

## Scan

```python
from patchloop import scan

result = scan("path/to/project", min_severity="MEDIUM")
for f in result.shown:  # findings at or above MEDIUM
    print(f.severity, f.package, f.installed_version, f.advisory_id)
```

## Fix

```python
from patchloop import fix

outcome = fix("path/to/project", push=False)  # commit to a local branch only
for r in outcome.report.results:
    print(r.finding_key, r.status, r.note)
print(outcome.exit_code, outcome.report.pr_url)
```

`push=True` (the default) opens or updates the pull request, like `patchloop fix`.

## Options

Both functions take the same settings as [patchloop.yml](../configuration.md), either read
from the project folder or passed as `config=` (a dict or a `Config`), plus:

| Argument | Meaning |
|---|---|
| `min_severity` | `"LOW"`, `"MEDIUM"`, `"HIGH"` or `"CRITICAL"` |
| `imports` | Trivy / Wiz JSON report files to merge in |
| `images` | container images to scan |
| `scanners` | `"trivy"`, `"wiz"` or `"trivy,wiz"` |
| `build` | `True` to build and scan the project's image |
| `build_args` | build-arg names (values from the environment); needs `build=True` |
| `dry_run` | `fix` only: plan, change nothing |

They return the objects the CLI works with, and print nothing. To get the
[`--json` document](../results.md) from them:

```python
from patchloop import scan
from patchloop.report.console import ScanRow
from patchloop.results import scan_results, to_json

result = scan("path/to/project")
print(to_json(scan_results([ScanRow("project", result)])))
```

## Example: a nightly report over many repos

```python
from patchloop import fix

for repo in ["~/code/web-app", "~/code/billing", "~/code/frontend"]:
    outcome = fix(repo, min_severity="HIGH")
    pr = outcome.report.pr_url if outcome.report else None
    print(repo, outcome.exit_code.name, pr or "no PR needed")
```
