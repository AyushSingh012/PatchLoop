# Run it on a schedule

GitHub can run PatchLoop for you, for example every Monday morning, on GitHub's own
servers. Your computer can be off. Each run opens one pull request with the fixes, or
updates the one already open.

## Set it up with one command

From your project folder:

```sh
patchloop schedule
```

That writes `.github/workflows/patchloop.yml` (a GitHub Actions workflow) that runs every
Monday at 06:00 UTC. Other schedules:

```sh
patchloop schedule --every day --at 22:00          # every day at 22:00 UTC
patchloop schedule --every week --day fri          # every Friday at 06:00 UTC
patchloop schedule --every month                   # the 1st of every month
patchloop schedule --cron "0 6 * * 1-5"            # any cron line (UTC)
patchloop schedule --min-severity MEDIUM           # include MEDIUM findings too
patchloop schedule apps/web                        # a project in a subfolder
patchloop schedule --results-url https://dash.example.com/api/results   # also send results
patchloop schedule --manual                        # no schedule: only when started by hand
```

Times are in UTC. A project in a subfolder gets its own file
(`patchloop-apps-web.yml`), so a repo with several projects can schedule each one. Or
schedule the root once: when the root holds several projects rather than being one, each
run covers all of them, one PR each.
`--results-url` adds the `results-url` input and the `id-token: write` permission it needs
(see [Results as JSON](../results.md)).

## Run it by hand

Every PatchLoop workflow can also be started by hand: the **Run workflow** button on the
repository's Actions tab, `gh workflow run patchloop.yml`, or a dashboard that sends results
(through GitHub's API), such as the [PatchLoop dashboard](dashboard.md). It then asks:

| Input | Choices | Default |
|---|---|---|
| `command` | `fix` (upgrade, test, open or update one PR) or `scan` (only report) | `fix` |
| `severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`: the lowest severity to include | `HIGH` (critical and high), or `--min-severity` |
| `packages` | fix only these packages (comma-separated), at any severity | empty: every vulnerable package |

```sh
gh workflow run patchloop.yml -f command=scan -f severity=MEDIUM
gh workflow run patchloop.yml -f packages=requests,jinja2   # fix just these two
```

Scheduled runs ask nothing: they fix, at `--min-severity` (or patchloop.yml's
`severity_threshold`, else HIGH). With `--manual` there's no schedule at all.

Only one PatchLoop run happens at a time (the workflow's `concurrency`): starting another
while one runs makes it wait its turn.

## Then do these two things (once)

**1. Commit and push the file.**

```sh
git add .github/workflows/patchloop.yml
git commit -m "Run PatchLoop on a schedule"
git push
```

**2. Let GitHub Actions open pull requests.** In your repo on GitHub:
**Settings → Actions → General → Workflow permissions →** tick **"Allow GitHub Actions to
create and approve pull requests"** → Save. Without it, GitHub refuses to open the PR.

Or from the terminal, if you are a repo admin:

```sh
gh api -X PUT repos/OWNER/REPO/actions/permissions/workflow -F can_approve_pull_request_reviews=true
```

## Run it now instead of waiting

```sh
gh workflow run patchloop.yml
```

or open the **Actions** tab on GitHub, pick **PatchLoop**, and click **Run workflow**.

## Good to know

- **Your CI won't start on the PR by itself.** GitHub doesn't let a PR opened with the
  built-in workflow token start other workflows. If you want your CI to run on PatchLoop's
  PRs, create a fine-grained personal access token (or a GitHub App token) with *Contents*
  and *Pull requests* write access, save it as a repository secret named
  `PATCHLOOP_TOKEN`, and add `token: ${{ secrets.PATCHLOOP_TOKEN }}` to the workflow (below).
- Each run's page on GitHub (**Actions** tab → the run) shows a summary: the PR, what was
  fixed, and what is still open and why. Turn it off with `summary: false`.
- A job ends green when PatchLoop ran fine, even if some findings couldn't be fixed (they
  are listed in the PR and in a notice). Set `fail-on-findings: true` to make it red instead.
- Tests run as on your machine: the default test command, or `validate.test` from
  [patchloop.yml](../configuration.md).

## The workflow file, and its options

This is what `patchloop schedule` writes. You can also write it yourself:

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

Options for `AyushSingh012/PatchLoop@v0` (all optional):

| Option | Default | What it does |
|---|---|---|
| `command` | `fix` | `fix` opens or updates the PR; `scan` only reports |
| `path` | `.` | the project folder |
| `min-severity` | from patchloop.yml, else `HIGH` | `LOW`, `MEDIUM`, `HIGH` or `CRITICAL` |
| `packages` | | with `command: fix`, fix only these packages (comma-separated), at any severity |
| `args` | | extra arguments, e.g. `--sarif patchloop.sarif` |
| `version` | this action's release | a PatchLoop version from PyPI |
| `token` | the workflow's token | a token that can push and open PRs (see above) |
| `fail-on-findings` | `false` | fail the job when vulnerabilities remain |
| `summary` | `true` | show the results on the workflow run's page |
| `results-url` | | send live progress and the results (JSON) to this https URL; needs `permissions: id-token: write` ([details](../results.md)) |
| `osv-scanner-version` | `2.7.1` | the osv-scanner release to install |

The job installs PatchLoop and osv-scanner, plus Poetry or pnpm/yarn when the project needs
them. uv, Node and git are already on GitHub's runners.

!!! question "Can it run on my own computer instead?"
    Not built in. A schedule on your computer only runs while it is on and awake, so runs
    get missed. GitHub's servers are always on. If you still want that, a cron job running
    `patchloop fix /path/to/project` works.
