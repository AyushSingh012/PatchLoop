# Many projects at once

PatchLoop can work through a whole folder of projects in one command: a folder holding
several repos, or a repo holding several projects (say `backend/` and `web/`, or a root
project plus `client/` and `server/`).

## Scan them all

Run `scan` on a folder that isn't itself a project, and it scans every project inside:

```sh
cd folder-with-repos
patchloop scan
```

```text
8 projects
 Project                      Type  Findings  Critical  High  Medium  Low  Note
 Interview_Prep-Agent         npm         29         1    28
 PrepTracker                  npm         11         2     9
 PrepTracker/client           npm         11               11
 PrepTracker/server           npm          7         1     6
 WinterQuestion               npm          0                               clean
 …
7 with findings · 1 clean
```

For the full list of one project's findings, name it: `patchloop scan PrepTracker/server`.

## Fix them all

`fix` needs `--all`, because it can open a pull request per project:

```sh
patchloop fix --all --dry-run     # the plan for every project; changes nothing
patchloop fix --all --no-push     # fix all, on local branches only
patchloop fix --all               # fix all and open the pull requests
```

Projects are fixed one after another. Each prints its usual result, and a summary table
at the end shows what was fixed, what is left, and the PR (or local branch) for each:

```text
 Project              Fixed  Left  Result
 PrepTracker              9     2  PR #12 opened: https://github.com/…/pull/12
 PrepTracker/client      11     0  PR #13 opened: https://github.com/…/pull/13
 QUIZ_api/API-2                 tests already fail on origin/main before any change …
```

If one project fails, the others still run.

!!! note "`scan` reads your files, `fix` reads `origin/main`"
    `scan` checks the project as it is on your disk. `fix` always starts from the latest
    `origin/main`. So after a PatchLoop PR is merged, `fix` may find nothing to do while an
    old local checkout still shows findings in `scan`. Run `git pull` to bring it up to date.

## Pick which projects

| Run | Does |
|---|---|
| `patchloop scan` | every project in this folder (if it isn't a project itself) |
| `patchloop scan --all` | this project **and** every project inside it |
| `patchloop scan backend web` | just these folders |
| `patchloop fix --all --skip legacy` | all, except `legacy` |
| `patchloop fix --all --skip apps/old --skip docs` | all, except several |

`--skip a/b` leaves out that folder and everything below it. `--skip name` (no slash) also
matches a project folder with that name anywhere.

## What counts as a project

A folder with `pyproject.toml` and `uv.lock` / `poetry.lock`, a `requirements.txt`, or
`package.json` and a lockfile. PatchLoop looks up to four folders deep and never inside `node_modules`,
`.venv`, `.git` or build folders.

Workspace members have no lockfile of their own, so they aren't separate projects: the
workspace root covers them (see [Workspaces and monorepos](workspaces.md)).

## Reports and exit code

- `--json report.json` writes one file listing every project (the same [format](../results.md) as for one project).
- `--sarif report.sarif` writes one SARIF file with a run per project.
- `--html report.html` writes one page: an overview table, then a section per project.
- `--summary FILE` adds the same overview, with details per project, as Markdown.
- Exit code: **2** if any project failed, else **1** if findings remain anywhere, else **0**.
- `--image`, `--build` and `--import` work on one project at a time.

## On a schedule

Each GitHub repo needs its own workflow, so run `patchloop schedule` in each repo. For a
repo holding several projects, either:

- run it once at the root (`patchloop schedule`): each run scans every project, and a fix
  fixes each one, with a PR each (the Action's `all-projects` input, `auto` by default); or
- run it once per project folder (`patchloop schedule backend`, `patchloop schedule web`),
  to give each its own schedule, severity and runs.
