# Changelog

## 0.9.2 (2026-12-24)

> **Upgrading:** nothing to do. Workflows using `AyushSingh012/PatchLoop@v0` get this on
> their next run; no workflow file needs writing again.

- **Packages fixed along with another one are reported as fixed.** Upgrading one package can
  move a second one past its vulnerable version, even when the second one's own upgrade
  couldn't be applied. The rescan showed those findings gone, but the PR, the reports and the
  commit message still said "still present: npm could not move …", with the version that was
  planned. They now count as fixed, with the version really installed and the upgrade that
  moved it. This also covers findings below the threshold or not picked. A finding only
  counts when the vulnerable version is gone from the lockfile **and** from the rescan.
- **One PR row per installed copy.** When npm holds a package at two versions, the PR lists
  each copy's own version change instead of showing the first one for both.

## 0.9.1 (2026-12-17)

> **Upgrading:** nothing to do. Workflows using `AyushSingh012/PatchLoop@v0` get this on
> their next run; no workflow file needs writing again.

- **One workflow for a repo with several projects.** At a folder that holds several projects
  (say `frontend/` and `backend/`) rather than being one, the GitHub Action now fixes each of
  them, one PR each, as a scan already covered each; before, a fix there stopped and asked
  for `--all`. The new `all-projects` input says what to do: `auto` (the default), `true`
  (also projects inside projects, `--all`) or `false`. No change for a folder that is a
  project. The Action also installs Poetry or pnpm/yarn when a project inside the folder
  needs them.

## 0.9.0 (2026-12-16)

> **Upgrading:** to fix only chosen packages from the Actions tab or the PatchLoop
> dashboard, run `patchloop schedule --force` again (with your usual options) and commit the
> new workflow file. Old workflow files keep working as before.

- **`patchloop fix --only requests,jinja2`**: fix only the packages named, at any severity,
  without the terminal `--pick` needs. In CI, scripts and dashboards.
- **Choose packages when starting a run by hand.** Workflows written by `patchloop
  schedule` take a `packages` input (the Action's `packages`): `gh workflow run
  patchloop.yml -f packages=requests`, or **Fix selected** on the dashboard.
- **Docs: Use it from the browser.** A guide to the PatchLoop dashboard
  (<https://patchloop-ui.vercel.app>): what it does, how it starts runs and receives
  results, setting it up, and what it keeps, with screenshots of runs, results and trends.
  Linked from the README, the home page, the schedule guide and the privacy page.

## 0.8.0 (2026-12-13)

> **Upgrading:** to start runs by hand with a choice of fix or scan and severity (from the
> Actions tab or the PatchLoop dashboard), run `patchloop schedule --force` again (with your
> usual options) and commit the new workflow file. Old workflow files keep working as before.

- **Start a run by hand, and choose what it does.** Workflows written by `patchloop
  schedule` now ask, when started by hand (the Actions tab's **Run workflow**, `gh workflow
  run … -f command=scan`, or a dashboard), whether to **fix or scan** and the **lowest
  severity** (default HIGH: critical and high). Scheduled runs behave as before. **To get
  this, run `patchloop schedule` again (with `--force`) and commit the new file.**
- **`patchloop schedule --manual`**: a workflow with no schedule, that runs only when
  started by hand.
- **One run at a time.** The workflow now has a `concurrency` group: starting a run while
  another is going makes it wait instead of racing it for the same branch and PR.

## 0.7.0 (2026-12-13)

> **Upgrading:** if a script reads PatchLoop's `--json` output, update it. Every run now
> writes one versioned layout (see "Changed: one JSON format" below and
> [Results as JSON](https://ayushsingh012.github.io/PatchLoop/results/)). Nothing else
> needs changing.

- **See each step as it happens.** `fix` used to print nothing until the end. It now shows
  each step: scanning, how many findings and upgrades, each test run, the rescan,
  committing. The Action's log shows them too.
- **Live progress for a dashboard.** With `--send-results` (`results-url` in the Action),
  each step is also sent as a small progress event (stage, message and numbers such as the
  test attempt), before the results. Best effort: a slow or failing receiver never slows or
  fails the run. The format is in `schema/progress-v1.schema.json`. From Python,
  `fix(..., progress=callback)` hears the same steps.
- **Failed runs are reported too.** When a project stops with an error, `--json` and
  `--send-results` still write or send the results, with the project's `error` filled in.
  Before, the run stopped without writing them.
- **`patchloop schedule --results-url URL`** writes a workflow that sends results, with the
  `id-token: write` permission it needs.
- **Changed: one JSON format for every run (`--json`).** `scan` and `fix`, with one project
  or many, now write the same versioned document: `schema_version: 1`, `kind`, the
  PatchLoop version, the overall exit code, the GitHub Actions run it came from (if any),
  and a `projects` list. Each project has its scan, and for `fix` the plan, what happened
  to each finding, the tests and the PR. `fix --dry-run` writes the plan too (it wrote
  nothing before). Log paths are relative to the run folder and the home folder is written
  as `~`. The format is published as a JSON Schema (`schema/results-v1.schema.json`), with
  rules for how it may change. **If you read the old `--json` output, update your reader:**
  the old layout differed between `scan` and `fix` and between one project and several.
- **Send results to a web service.** `--send-results URL` (the Action's `results-url`
  input) sends the same document to a dashboard or other service from GitHub Actions. It
  needs no secret: the job's GitHub OIDC token proves which repository and run the results
  come from (the workflow needs `permissions: id-token: write`). A failed send is a warning
  and doesn't change the exit code. How to receive and check them:
  [Results as JSON](https://ayushsingh012.github.io/PatchLoop/results/).
- **Results on the workflow run's page.** The GitHub Action now writes a job summary: the
  PR, what was fixed, what is still open and why, and test results. On by default; turn it
  off with `summary: false`. Outside the action, `--summary FILE` writes the same Markdown.
- **HTML report.** `scan --html report.html` and `fix --html report.html` write one page to
  read in a browser or share: counts by severity, every finding with a link to its
  advisory, and after `fix` what happened to each one and why. Self-contained (no scripts,
  nothing loaded from the internet), light and dark mode. With several projects it starts
  with an overview.
- **Choose what to fix.** `fix --pick` (or `-i`) lists the vulnerable packages after the
  scan and asks which to fix (`1,3-5`, Enter for all). The rest are listed as skipped in
  the PR and still count as open (exit code 1).
- **Fix: very slow runs on networks with broken IPv6.** PatchLoop's own calls to PyPI,
  the npm registry and the KEV / EPSS feeds tried each IPv6 address of a host in turn and
  waited the full timeout on each before trying IPv4: over a minute per connection to the
  npm registry. Now, before the first request to a host, PatchLoop races IPv6 against IPv4
  (IPv6 gets a 250 ms head start, as browsers and curl do) and uses whichever answers.
  Requests through a proxy are unchanged.
- **Fix:** `patchloop doctor` on Windows still said Windows was not supported.

## 0.6.0 (2026-12-12)

- **Windows support.** PatchLoop now runs natively on Windows 10 / 11 (PowerShell), no
  WSL needed; the test suite, real tools included (uv, pip, Poetry, npm, pnpm, yarn, and
  Trivy for `--image`), runs on Windows in CI. Lockfiles and manifests keep their line
  endings, `npm` / `pnpm` / `yarn` `.cmd` tools run safely, a command that times out is
  ended with everything it started (instead of PatchLoop waiting forever), test commands
  can use Windows paths, and `patchloop doctor` shows `winget` install commands. Not yet
  tested on Windows: `--build` (needs Docker Desktop with Linux containers). One limit:
  Yarn Berry projects with local `file:` packages (see Limits). The GitHub Action still
  needs a Linux runner, and now says so instead of failing oddly.
- **pip projects: parent upgrades.** When a listed package pins an old version of
  something it uses (`fastapi==0.110.0` holding back `starlette`), PatchLoop upgrades the
  parent to the lowest release that allows the fix, in the line's own style; never across a
  major version unless `allow_major_upgrades` is on.
- **A second try when a fix brings in a new problem.** If the chosen version has another
  known advisory that the old version was too old to have, PatchLoop plans again with that
  one included (one extra round), instead of giving up on the PR.
- **Fix: npm 10 undid fixes of indirect packages.** npm 10 (Node 22) applies an override
  only when its key matches the range a parent asks for, so PatchLoop's temporary
  `minimist@1.2.5` override was ignored and the package reported "Still present". Overrides
  are now also keyed by those ranges (`minimist@^1.2.5`), which works on npm 10 and 11.

## 0.5.0 (2026-12-06)

- **pip projects (`requirements.txt`)**: scanned as a fresh install would resolve them
  (dependencies of dependencies included, via `uv pip compile`), fixed by editing the
  requirement lines in their own style, tested in a fresh virtualenv. Follows `-r` / `-c`
  includes and pip-tools compiled files; an unlisted vulnerable package gets a minimum
  version line.

## 0.4.0 (2026-12-06)

- **Many projects in one command**: `patchloop scan` on a folder of repos scans every
  project in it and prints a summary table; `patchloop fix --all` fixes them all (one PR
  each, one failure doesn't stop the rest); name several folders (`patchloop scan a b`) or
  leave some out (`--skip legacy`). Projects inside projects (a root app plus `client/` and
  `server/`) are found too.
- **Documentation site**: https://ayushsingh012.github.io/PatchLoop/, starting with
  "Which command do I run?". The command reference there is generated from the CLI.
- `patchloop --help` starts with a "What do you want to do?" list, and each command's help
  shows examples.

## 0.3.0 (2026-12-06)

- **Scheduled runs**: `patchloop schedule --every week --day mon --at 06:00` writes a GitHub
  Actions workflow, so GitHub runs PatchLoop on that schedule and opens one PR.
- **GitHub Action** (`uses: AyushSingh012/PatchLoop@v0`), which that workflow uses; it can
  also be added to any workflow by hand. It installs the PatchLoop code of its own
  release and works with the workflow's built-in token.
- The project's CI and release workflows use current GitHub action versions.

## 0.2.0 (2026-12-05)

First release on PyPI: `pipx install patchloop`.

- **Renamed** from VulnPilot to PatchLoop: the command, the Python package, `patchloop.yml`,
  the `PATCHLOOP_*` variables, the PR branch and the cache folder.
- **JavaScript projects**: npm, pnpm, yarn classic and yarn Berry (Next.js, React, Node).
  When a parent package caps a fix, PatchLoop upgrades the parent, or forces the version
  with overrides / resolutions and marks it in the PR.
- **Workspaces**: npm, pnpm, yarn and uv workspaces are fixed in one run at the root, with
  each member's tests. Repos holding separate projects get one branch and PR per folder.
- **Container images**: `--image` scans an image with Trivy, Wiz or both; `--build` builds
  the project's image, fixes, rebuilds and scans again. Build-arg values are masked in
  every saved report.
- **Python API**: `from patchloop import scan, fix`.
- yarn Berry: fixing a dependency pinned to an exact version no longer fails.
- Fixed from a pre-release code review: uv `dev-dependencies` and Poetry's legacy
  `dev-dependencies` / optional dependencies are now edited; `~=` requirements and odd
  npm ranges no longer crash a run; image reports stay valid JSON when build args are
  masked; Wiz "informational" findings count as LOW, not HIGH.
- Old run folders (over 7 days) and each run's virtualenvs are deleted automatically.
- Licensed under MIT.

## 0.1.2 (2026-11-16)

- Calendar versions (`2024.1` → `2025.1`) are not treated as major upgrades.
- Worktrees left behind by an interrupted run are cleaned up.

## 0.1.1 (2026-11-15)

- Wiz EPSS scores are read as percentages.
- `--config FILE` for settings kept outside the repo.

## 0.1.0 (2026-11-15)

First release, as VulnPilot: scan uv and Poetry projects with OSV-Scanner, upgrade each
vulnerable package to the lowest fixing version, run the tests and drop upgrades that break
them, rescan, and open one GitHub PR. HIGH and CRITICAL by default (`--min-severity` to
widen), KEV and EPSS prioritization, Trivy / Wiz report imports, JSON and SARIF output.
