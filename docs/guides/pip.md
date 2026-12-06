# pip projects (requirements.txt)

A folder with `requirements.txt` and no `uv.lock` / `poetry.lock` is a **pip project**.
PatchLoop fixes it the same way as any other: the lowest version that fixes each problem,
your tests, a rescan, one pull request.

```sh
cd my-flask-app
patchloop scan
patchloop fix --no-push
```

## How it finds what is installed

`requirements.txt` often lists only the packages you use directly, sometimes without exact
versions (`flask>=2.2`). PatchLoop asks uv to work out the **full set a fresh
`pip install -r requirements.txt` would get today**, including packages pulled in by
other packages, without installing anything. That full set is what gets scanned.

Files included with `-r other.txt` or `-c constraints.txt` are followed (inside the
project folder).

## What a fix changes

Only your requirements files, in their own style:

| Before | After |
|---|---|
| `requests==2.31.0` | `requests==2.33.0` |
| `requests>=2.25,<2.32` | `requests>=2.32.4,<2.33` |
| `urllib3` (no version) | `urllib3>=2.5.0` |
| `Django==4.0 ; python_version>='3.8'  # web` | `Django==4.2.16 ; python_version>='3.8'  # web` |

A vulnerable package **none of your files list** (it comes in through another package) gets
a minimum version at the end of `requirements.txt`, under a comment:

```text
# Added by PatchLoop: minimum safe versions of indirect dependencies
urllib3>=2.6.0
```

PatchLoop then works out the install again to confirm the fixed version is really the
one installed.

## When a parent package holds it back

Sometimes the package you list pins an old version of something it uses. For example,
`fastapi==0.110.0` only allows `starlette` below 0.37, so starlette can't be fixed on its
own. PatchLoop then upgrades **the parent** instead, to the **lowest** release that allows
the fixed version, and keeps your line's style:

```text
fastapi==0.110.0   →   fastapi==0.120.1
```

The PR shows it as "upgraded with fastapi", with the exact line change, so a reviewer can
check the bigger upgrade. A parent upgrade that would cross a major version (say 1.x → 2.x)
is refused unless you set `allow_major_upgrades: true`.

## pip-tools (`requirements.in`)

If `requirements.txt` is compiled from `requirements.in` by pip-tools, it pins every
package, including indirect ones. PatchLoop edits those pins directly, so the compiled
file is fixed and the PR is small. The next time you run `pip-compile`, keep the fix by
running it with `--upgrade-package <name>`, or loosen the pin in `requirements.in`.

## Tests

PatchLoop creates a fresh virtual environment for each run, installs
`requirements.txt` plus any `requirements-dev.txt` / `requirements-test.txt` next to it,
and runs `python -m pytest -q` if `pytest` is in those files. Without pytest, fixes are
marked "not tested". Use your own commands in [patchloop.yml](../configuration.md):

```yaml
validate:
  install: uv pip install -r requirements.txt -r requirements-ci.txt
  test: python -m pytest tests/unit -q
```

## Good to know

- **uv** is needed (`brew install uv`); it does the resolving and installing.
- Resolving asks the package index (pypi.org, or the one set with `UV_INDEX_URL`) for
  version information, like any `pip install` would.
- The set is worked out for the Python version uv picks on your machine; packages that only
  install on other Python versions aren't checked.
- A folder with both `pyproject.toml` + `uv.lock` / `poetry.lock` and a
  `requirements.txt` is treated as a uv / Poetry project.
