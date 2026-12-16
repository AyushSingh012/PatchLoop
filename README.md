# PatchLoop

📖 **[Documentation](https://ayushsingh012.github.io/PatchLoop/)** ·
**[Which command do I run?](https://ayushsingh012.github.io/PatchLoop/commands/)** ·
[PyPI](https://pypi.org/project/patchloop/)

Finds vulnerable dependencies in a Python project (uv, Poetry or `requirements.txt`) or a JavaScript project
(npm, pnpm or yarn: Next.js, React, Node), upgrades them to the
lowest safe version, runs your tests, rescans to confirm each fix, and opens **one** GitHub
pull request with everything that is confirmed. Nothing counts as fixed without a clean
rescan, and nothing counts as tested without passing tests.

PatchLoop was called VulnPilot up to v0.1.2.

## Install

You need Python 3.12+.

```sh
pipx install patchloop        # or: uv tool install patchloop
patchloop --version
```

Upgrade with the same tool you installed with: `pipx upgrade patchloop`,
`uv tool upgrade patchloop`, or `pip install --upgrade patchloop` (there is no
`pip upgrade`).

To get the latest unreleased code instead:
`uv tool install "git+https://github.com/AyushSingh012/PatchLoop"`.

PatchLoop drives these tools; install any that are missing:

| Tool | Needed for | Install |
|---|---|---|
| `osv-scanner` v2 | finding vulnerabilities | `brew install osv-scanner` or the [releases page](https://github.com/google/osv-scanner/releases) |
| `uv` | uv projects | `brew install uv`, or [docs.astral.sh/uv](https://docs.astral.sh/uv/getting-started/installation/) |
| `poetry` | Poetry projects only | [python-poetry.org](https://python-poetry.org/docs/#installation) |
| `node` + `npm` / `pnpm` | JavaScript projects only (yarn comes through Node's `corepack`) | [nodejs.org](https://nodejs.org) |
| `git` | `fix` | `brew install git` |
| `gh` (logged in) | opening the PR | `brew install gh`, then `gh auth login` |
| `trivy` | image scans with `--scanner trivy` (the default) | `brew install trivy`; Linux: [apt / rpm repositories](https://trivy.dev/latest/getting-started/installation/) |
| `wizcli` (logged in) | image scans with `--scanner wiz` | needs a Wiz account: get `wizcli` and credentials from your Wiz admin, then `wizcli auth` |
| `docker` | `--build`, and multi-platform images | [Docker](https://docs.docker.com/get-docker/) |

The commands above are for macOS; on Linux use your distribution's packages or the linked
pages. On Windows (PowerShell):

| Tool | Windows install |
|---|---|
| `osv-scanner` v2 | download `osv-scanner_windows_amd64.exe` from the [releases page](https://github.com/google/osv-scanner/releases), rename it `osv-scanner.exe`, put it in a folder on `PATH` |
| `uv` | `winget install astral-sh.uv` |
| `git` | `winget install Git.Git` |
| `gh` | `winget install GitHub.cli`, then `gh auth login` |
| `node` + npm | `winget install OpenJS.NodeJS.LTS` (pnpm: `corepack enable pnpm`) |
| `poetry` | `pipx install poetry` |

Step-by-step guides: [macOS](setup-guides/patchloop-mac-setup-guide.md) ·
[Windows](setup-guides/patchloop-windows-setup-guide.md).

Then check everything at once (it shows the install command for anything missing):

```sh
patchloop doctor
```

## First run

Run these from the project folder (the one with `pyproject.toml` and `uv.lock` / `poetry.lock`,
or `package.json` and its lockfile).

```sh
patchloop scan                 # what is vulnerable; changes nothing
patchloop fix --dry-run        # which upgrades it would make; changes nothing
patchloop fix --no-push        # the whole loop, committed to a local branch only
patchloop fix                  # the whole loop, then opens or updates the PR
patchloop fix --pick           # choose which vulnerable packages to fix this time
patchloop fix --only requests  # fix only these packages (comma-separated), no questions
```

`--no-push` is the safe way to try it: it commits to the local branch
`patchloop/security-fixes`, writes the PR text to a file in the run folder, and pushes
nothing. Look at the result with `git log -p patchloop/security-fixes`.

### What `fix` does

1. Makes a temporary copy (git worktree) of `origin/main`, so your checkout is never touched.
2. Scans the lockfile and picks, for each vulnerable package, the lowest release that fixes it.
3. Runs your tests once before changing anything, and stops if they already fail.
4. Upgrades the packages (only `pyproject.toml` and the lockfile change), runs the tests, and
   if they fail, finds the upgrade that breaks them and leaves just that one out.
5. Rescans; only what the rescan no longer finds counts as fixed.
6. Commits to `patchloop/security-fixes`, rebuilt from the base branch on every run, and
   opens the PR, or updates the one already open. There is never more than one.

The PR lists every finding: fixed, fixed but not tested, and not fixed with the reason
(breaks tests, needs a major upgrade, no fix released, …). Failing tests are named, never
copied in. PatchLoop opens no PR if an upgrade brings in a new vulnerability, and never
overwrites the branch if someone else has committed to it.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Nothing at or above the threshold remains |
| 1 | Findings remain (listed with the reason), or an upgrade brought in a new one |
| 2 | Something stopped the run; the message ends with a `Fix:` line saying what to do |

## Which vulnerabilities get fixed

By default **HIGH and CRITICAL**, plus:

- findings with no severity rating (they count as HIGH until a source rates them);
- findings on CISA's Known Exploited (KEV) list, or with an EPSS score of 0.1 or more, at
  any severity;
- lower-severity advisories on a package that is being upgraded anyway, when a release in
  the same major version fixes them too.

Everything else is listed in the PR under "Skipped". To include more:

```sh
patchloop fix --min-severity MEDIUM      # this run only; LOW includes everything
patchloop fix --severity MEDIUM,HIGH     # an exact set
```

or set `severity_threshold` in `patchloop.yml` (below).

## Scanning container images

PatchLoop can run Trivy or Wiz on an image itself and merge the result:

```sh
patchloop scan --image myapp:latest                      # Trivy (default)
patchloop scan --image myapp:latest --scanner wiz        # Wiz (needs `wizcli auth`)
patchloop fix  --image myapp:latest --scanner trivy,wiz  # both
```

The image must be local (`docker image ls`) or pullable by the scanner. For a
multi-platform image of which only one platform was pulled, PatchLoop saves that platform
and scans it (`--platform linux/amd64` to choose). Or set it in `patchloop.yml`:

```yaml
images: [myapp:latest]
image_scanners: [trivy]       # trivy, wiz, or both
```

Results are matched to the lockfile exactly like imported reports (below).

### Building the image

For a repo with a Dockerfile, `--build` builds the image and scans it. With `fix`,
PatchLoop then rebuilds the image from the fixed lockfile and scans it again: the PR gets an
"Image check" section with before / after counts, and findings only count as fixed in the
image once the rebuilt image no longer has them. Both images are removed afterwards.

```sh
patchloop fix --build                                   # ./Dockerfile, Trivy
patchloop fix --build --dockerfile docker/Dockerfile --scanner trivy,wiz
patchloop fix --build --build-arg FEED_URL              # value taken from $FEED_URL
```

Build-arg values never appear on a command line, in PatchLoop's logs, reports or the PR:
Docker reads them from the environment. In `patchloop.yml` list names only:

```yaml
build:
  dockerfile: Dockerfile
  context: .
  args: [FEED_URL]          # values come from the environment
```

Docker itself stores the values of build args used by `RUN` steps in the image's history,
where anyone who can pull the image can read them; PatchLoop warns when it finds one there.
Use BuildKit secrets (`RUN --mount=type=secret`) for credentials instead.

## Trivy and Wiz reports

If you also scan with Trivy or Wiz (for example the container image in CI), pass their JSON
reports and PatchLoop merges them with its own scan. The same CVE from several tools shows
once, with every source listed.

```sh
trivy image --scanners vuln --format json -o trivy.json <image>
wizcli scan container-image <image> --by-policy-hits DISABLED --json-output-file wiz.json
patchloop fix --import trivy.json --import wiz.json
```

Each finding is matched to the lockfile:

| Finding | Result |
|---|---|
| Package in the lockfile, at an affected version | Fixed like any other finding |
| Package in the lockfile, already fixed there (the image was built earlier) | FIXED_IN_SOURCE: rebuild the image |
| OS package, or a package the lockfile doesn't have | OUT_OF_SCOPE: needs a base-image or Dockerfile change |

A project needs no Dockerfile: the lockfile scan covers every Python package it uses.
Secret findings in an imported report are never read, printed or stored.

## Configuration: `patchloop.yml`

Optional, in the project folder. Every key is optional; unknown keys are an error.

```yaml
severity_threshold: HIGH        # LOW | MEDIUM | HIGH | CRITICAL
allow_major_upgrades: false     # true lets a fix move to a new major version
imports: []                     # Trivy / Wiz JSON files, relative to the project
images: []                      # container images to scan on every run
image_scanners: [trivy]         # trivy, wiz, or both
image_platform: null            # e.g. linux/amd64 for multi-platform images
build: null                     # or {dockerfile: Dockerfile, context: ., args: [NAME]}
osv_offline: true               # match against a local OSV database (see below)
enrich: true                    # look up KEV and EPSS for each CVE

validate:
  install: null                 # default: uv sync --frozen / poetry sync
  test: null                    # default: uv run pytest -q / poetry run pytest -q; "none" = no tests
  timeout_minutes: 15
  retries: 1                    # re-run failing tests before blaming an upgrade
  isolate_breakers: true        # find and drop only the upgrade that breaks tests

ignore:                         # hide a finding until a date, with a reason
  - id: CVE-2024-12345
    reason: not reachable; tracked in SEC-42
    expires: 2026-12-31

pr:
  base_branch: main
  branch: patchloop/security-fixes
  labels: [security, dependencies]   # labels missing from the repo are skipped with a warning
  reviewers: []
  gh_user: null                 # open the PR as this gh account (must be logged in)
  repo: null                    # owner/name; default: read from the origin remote
```

`gh_user` lets you keep your usual account active in `gh`: PatchLoop uses that account's
token for its own `gh` and `git push` calls only.

## What leaves your machine

| Where | What is sent | When |
|---|---|---|
| osv-vulnerabilities.storage.googleapis.com | nothing about the project: the PyPI vulnerability database (about 36 MB) is downloaded and matched locally | every scan (`osv_offline: true`) |
| api.osv.dev | the name and version of every package in the lockfile | only with `osv_offline: false` |
| PyPI | names of the packages being upgraded, to list their releases | `fix` |
| CISA | nothing (the KEV catalog is downloaded, at most daily) | `enrich: true` |
| FIRST (EPSS) | CVE IDs | `enrich: true` |
| GitHub | the branch and the PR | `fix` without `--no-push` |

Run data (raw scanner output, test logs, the report) stays in
`~/.cache/patchloop/runs/<run-id>/`.

## JavaScript projects (Next.js, React, Node)

A folder with `package.json` and a lockfile (`package-lock.json`, `pnpm-lock.yaml` or
`yarn.lock`, classic or Berry) is fixed the same way as a Python project: the lowest
release that fixes each advisory, tests, rescan, one PR. Only `package.json` and the
lockfile change.

- In-range fixes change only the lockfile. npm and pnpm get there by pinning the target,
  locking, removing the pin and locking again; yarn keys its lockfile by range, so the
  entry is pinned in `yarn.lock` directly (Berry: `yarn set resolution`).
- A direct dependency whose range excludes the fix gets the smallest edit in the same
  style (`"4.17.20"` → `"4.17.21"`, `^1.6.0` → `^2.0.1`).
- When a parent package caps a vulnerable one, PatchLoop first upgrades the parent (npm,
  pnpm). If the parent still caps it, the version is forced with `overrides` (npm),
  `pnpm.overrides` or `resolutions` (yarn), the tests are run, and the PR marks it
  **forced via override** so a reviewer checks it works with that parent.
- Tests: the `test` script in package.json (`npm test`, `pnpm test`, `yarn test`); a
  project without one gets its fixes marked "not tested". Install: `npm ci`,
  `pnpm install --frozen-lockfile`, `yarn install --frozen-lockfile` / `--immutable`.
- yarn is run through `corepack` when it is not installed.

The npm vulnerability database used for offline matching is about 213 MB, downloaded once
and refreshed only when it changes.

## Workspaces and monorepos

**Workspaces** (several packages sharing one lockfile at the root) work for npm, pnpm, yarn
(classic and Berry) and uv. Run PatchLoop on the workspace root:

- Members come from `workspaces` in package.json, `packages` in pnpm-workspace.yaml, or
  `[tool.uv.workspace]` in pyproject.toml (globs, with `!` / `exclude` honoured).
- A dependency counts as direct when any member lists it. A range that blocks a fix is
  widened in each member that has it; the PR names the file (`packages/web/package.json`).
- Tests: the root's `test` script when there is one; otherwise each member's own `test`
  script, run in that member's folder. uv runs `uv sync --frozen --all-packages` and
  `uv run --all-packages pytest -q`. Set `validate.test` to use your own command.
- npm does not apply new `overrides` to packages under workspace members once they are
  locked, so a vulnerable package capped by its parent in an npm workspace is reported as
  blocked instead of forced. pnpm and yarn force it as usual.
- Running it on a member folder says which workspace root to use instead.

**Several projects at once** (a folder of repos, or a repo with `backend/` and `web/`):

```sh
patchloop scan                          # in a folder that isn't a project: scans every one
patchloop scan backend web              # just these folders
patchloop fix --all --no-push           # fix every project, local branches only
patchloop fix --all --skip legacy       # all but some; one branch and PR per project
```

A summary table lists each project's findings (or fixes and PR link). If one project
fails, the rest still run; the exit code is 2 if any failed, else 1 if findings remain.
Details: [Many projects at once](https://ayushsingh012.github.io/PatchLoop/guides/many-projects/).

## pip projects (requirements.txt)

A folder with `requirements.txt` (and no uv.lock / poetry.lock) works too. PatchLoop asks
uv what a fresh `pip install -r requirements.txt` would get, dependencies of dependencies
included, scans that, and fixes by editing the requirement lines in their own style
(`requests==2.31.0` → `requests==2.33.0`). A vulnerable package no file lists gets a
`name>=version` line under a comment; when a listed parent pins an old version of it
(`fastapi` holding back `starlette`), the parent is upgraded to the lowest release that
allows the fix. `-r` / `-c` includes and pip-tools compiled files are handled; tests run in a fresh virtualenv with `python -m pytest -q` when pytest is in
the requirements. Details: [pip projects](https://ayushsingh012.github.io/PatchLoop/guides/pip/).

## Poetry projects

Poetry projects get the same exact versions as uv projects, not the newest version the
range allows: each target is pinned in a temporary dependency group, locked, then unpinned
and locked again, and Poetry keeps the locked versions. A constraint that blocks a fix gets
the smallest edit in Poetry's own style (`"2.31.0"` → `"2.33.0"`, `^2.31` → `^3.0.1`).
Poetry 1.x and 2.x both work.

Poetry rejects any version that declares `python <4` when the project's range is open-ended
(`>=3.12`), so bound it (`>=3.12,<4` or `^3.12`), as most Poetry projects already do.

## Use it from the browser

The **PatchLoop dashboard** (<https://patchloop-ui.vercel.app>) runs PatchLoop on your
GitHub repositories without the command line: start a scan or a fix, watch each step, stop
it, see what was fixed and why, and follow each repository's open findings over time. Runs
happen in your own GitHub Actions; the dashboard starts them through a GitHub App
(Actions and Metadata permissions only) and shows what they send back.

[Try the demo](https://patchloop-ui.vercel.app/demo) (sample data, no sign-in), or see
[Use it from the browser](https://ayushsingh012.github.io/PatchLoop/guides/dashboard/) to
set it up.

## Run it on a schedule (GitHub Action)

GitHub can run PatchLoop on a schedule on its own servers (your computer can be off). Each
run opens one PR, or updates the open one. The quickest way to set it up:

```sh
patchloop schedule                                   # every Monday at 06:00 UTC
patchloop schedule --every day --at 22:00            # or --every week --day fri, --every month
patchloop schedule apps/web --cron "0 6 * * 1-5"     # a project in a subfolder, any cron line
patchloop schedule --manual                          # no schedule: only when started by hand
```

Started by hand (the Actions tab's **Run workflow**, `gh workflow run patchloop.yml -f
command=scan`, or a dashboard), the workflow asks **fix or scan** and the **lowest
severity** (default HIGH: critical and high). Scheduled runs fix, at `--min-severity` (or
patchloop.yml's threshold, else HIGH). Only one PatchLoop run happens at a time; another
one waits.

It writes `.github/workflows/patchloop.yml` (or `patchloop-<folder>.yml`) and prints the
next steps: commit and push the file, and allow Actions to open PRs (below). The file it
writes looks like this, if you'd rather write it yourself:

```yaml
# Written by `patchloop schedule`. Runs PatchLoop on GitHub's servers every Monday at 06:00 UTC,
# and when started by hand (Actions tab > Run workflow, or the PatchLoop dashboard).
# A fix upgrades, tests and opens one PR (or updates the open one); a scan only reports.
name: "PatchLoop"

on:
  schedule:
    - cron: "0 6 * * 1"
  workflow_dispatch:
    inputs:
      command:
        description: "fix: upgrade, test and open or update one PR. scan: only report."
        type: choice
        options: [fix, scan]
        default: fix
      severity:
        description: "Lowest severity to include (HIGH means critical and high)"
        type: choice
        options: [CRITICAL, HIGH, MEDIUM, LOW]
        default: HIGH
      packages:
        description: "fix only these packages (comma-separated), at any severity; empty: all"
        type: string
        default: ""

permissions:
  contents: write
  pull-requests: write

concurrency:  # one PatchLoop run at a time; a new one waits for the running one
  group: ${{ github.workflow }}
  cancel-in-progress: false

jobs:
  fix:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - uses: AyushSingh012/PatchLoop@v0
        with:
          command: ${{ inputs.command || 'fix' }}
          min-severity: ${{ inputs.severity }}
          packages: ${{ inputs.packages }}```

One-time repo setting: **Settings → Actions → General → Workflow permissions → "Allow
GitHub Actions to create and approve pull requests"**. Without it GitHub refuses the PR.

Inputs (all optional):

| Input | Default | What it does |
|---|---|---|
| `command` | `fix` | `fix` opens or updates the PR; `scan` only reports |
| `path` | `.` | the project folder |
| `all-projects` | `auto` | when `path` holds several projects (say `frontend/` and `backend/`) rather than being one, run on each, one PR each; `true` adds projects inside projects, `false` only `path` |
| `min-severity` | from patchloop.yml, else `HIGH` | `LOW`, `MEDIUM`, `HIGH` or `CRITICAL` |
| `packages` | | with `command: fix`, fix only these packages (comma-separated), at any severity |
| `args` | | extra arguments, e.g. `--sarif patchloop.sarif` |
| `version` | this action's release | PatchLoop version from PyPI |
| `token` | `GITHUB_TOKEN` | see below |
| `fail-on-findings` | `false` | fail the job when vulnerabilities remain |
| `summary` | `true` | show the results on the workflow run's page |
| `results-url` | | send live progress and the results (JSON) to this https URL; needs `permissions: id-token: write` ([details](https://ayushsingh012.github.io/PatchLoop/results/)) |

The job installs PatchLoop, osv-scanner, and Poetry or pnpm/yarn when a project needs
them; uv, Node and git are already on GitHub's runners. Your tests run as usual
(`validation.test` in patchloop.yml sets the command).

PRs opened with the default `GITHUB_TOKEN` don't start your other workflows (GitHub's
rule), so CI won't run on the PR by itself. To get CI on it, pass a personal access token
or a GitHub App token with `contents` and `pull-requests` write access:
`token: ${{ secrets.PATCHLOOP_TOKEN }}`.

## Output files

`scan` and `fix` take:

- `--html FILE`: one self-contained page to read in a browser or share: counts by severity,
  every finding with a link to its advisory, and after `fix` what happened to each one and
  why. No scripts and nothing loaded from the internet; failing tests by name only.
- `--summary FILE`: adds a Markdown summary to FILE. In GitHub Actions,
  `--summary "$GITHUB_STEP_SUMMARY"` shows it on the run's page (the action does this by
  default).
- `--json FILE`: the results as one JSON document with the same layout for `scan` and
  `fix`, one project or many (`schema_version: 1`,
  [JSON Schema](schema/results-v1.schema.json)). See
  [Results as JSON](https://ayushsingh012.github.io/PatchLoop/results/).
- `--sarif FILE`: SARIF 2.1.0, pointing each finding at the package's line in the lockfile,
  for GitHub code scanning; after `fix` it lists only what is still open.
- `--send-results URL`: sends live progress and then the `--json` document to a web service
  from GitHub Actions, proving where they came from with the job's OIDC token (no secret to
  set up).

## Using it from Python

```python
from patchloop import scan, fix

result = scan("path/to/project", min_severity="MEDIUM")
for f in result.shown:
    print(f.package, f.installed_version, f.advisory_id, f.severity)

outcome = fix("path/to/project", push=False)  # commit to a local branch only
print(outcome.exit_code, [r.status for r in outcome.report.results])
```

Both accept the same settings as `patchloop.yml` (`config=` a dict or `Config`), plus
`imports=`, `images=`, `scanners=`, `build=` and `build_args=`, and return the models
the CLI works with (`patchloop.results` turns them into the `--json` document). Nothing is
printed.

## Limits

- macOS, Linux and Windows 10 / 11. CI tests Linux and Windows on every change (Windows
  with the real package managers too); macOS is tested by hand. `--build` is not yet tested
  on Windows.
- PyPI and npm packages only; OS packages in images are reported, not fixed.
- Python projects need uv.lock, poetry.lock or requirements.txt (a `setup.py`-only project
  is not supported); JavaScript projects need package-lock.json, pnpm-lock.yaml or yarn.lock.
- Advisories come from public databases (OSV), and fix versions are looked up on the
  public pypi.org and registry.npmjs.org (falling back to the advisory's fixed versions
  when that fails). Public packages served through a private mirror work; packages that
  exist only in a private registry have no public advisories, so they are not checked.
- Poetry has no workspaces, so a Poetry monorepo is fixed one project folder at a time.
- GitHub only. Scheduling comes from GitHub Actions (above) or cron; re-runs update the
  one open PR instead of opening another.

## Releasing

`.github/workflows/release.yml` publishes to PyPI when a `v*` tag is pushed, through PyPI
Trusted Publishing (no token stored). It is off until the repository variable
`PUBLISH_TO_PYPI` is set to `true`. One-time setup:

1. On pypi.org, add a pending trusted publisher for the project `patchloop`: this
   repository, workflow `release.yml`, environment `pypi`.
2. In the repository settings, create the environment `pypi` and set the repository
   variable `PUBLISH_TO_PYPI=true`.
3. Bump `version` in `pyproject.toml`, tag `v<version>`, push the tag.

The same tag publishes the docs site (`.github/workflows/docs.yml`), so the site matches the
version on PyPI. Changes on `main` wait for the next release; CI only checks that the docs
build. To republish by hand, run the Docs workflow (it builds the latest release tag unless
given another ref).

## Development

```sh
uv sync            # install
make check         # ruff + mypy (strict) + offline tests
make integration   # live scan + fix on every fixture (uv, Poetry, osv-scanner, PyPI, pytest)
make github-test   # real PRs on a throwaway repo; see tests/test_github_live.py
make osv-data      # refresh saved osv-scanner output used by the offline tests
make fixtures      # regenerate fixture lockfiles at their seeded vulnerable versions
scripts/capture_imports.sh   # rebuild the sample Trivy / Wiz files in tests/data/imports
uv run python scripts/fixture_repo.py tests-break /tmp/tb   # a fixture as its own git repo
```

`tests/fixtures/{uv,poetry}/<name>/` are small projects pinned to known-vulnerable versions.
Each has a `fixture.yaml` with its seed versions and the expected `scan` and `fix` results,
which the integration tests check.

## License

MIT; see [LICENSE](https://github.com/AyushSingh012/PatchLoop/blob/main/LICENSE).
