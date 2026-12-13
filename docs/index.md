# PatchLoop

PatchLoop fixes vulnerable dependencies for you. It finds the packages in your project that
have known security problems, upgrades each one to the **lowest version that fixes it**,
runs **your tests**, checks again that the problem is really gone, and opens **one pull
request** with everything that worked.

It works with **Python** (uv, Poetry, pip / `requirements.txt`) and **JavaScript** (npm, pnpm, yarn: Next.js, React,
Node) projects, including monorepos.

```sh
pipx install patchloop
cd my-project
patchloop scan        # what is vulnerable? (changes nothing)
patchloop fix         # fix it, test it, open one pull request
```

[Which command do I run? :material-arrow-right:](commands.md){ .md-button .md-button--primary }
[Getting started :material-arrow-right:](getting-started.md){ .md-button }

## Why PatchLoop

- **Nothing counts as fixed until a fresh scan agrees.** Every upgrade is checked again
  after it is made.
- **Your tests decide.** If one upgrade breaks a test, PatchLoop finds that one and leaves
  it out; the rest still go in.
- **Small, safe changes.** The lowest version that fixes the problem, never "latest", and no
  jump to a new major version unless you allow it.
- **One pull request.** Re-runs update the same PR instead of opening new ones.
- **Your checkout is never touched.** The work happens in a temporary copy of your repo.
- **Private by default.** The vulnerability database is downloaded and matched on your
  machine; your package list is not sent anywhere. No AI, no API keys, no telemetry.

## What it can do

| | |
|---|---|
| Python | uv, Poetry and pip (`requirements.txt`, pip-tools) projects, uv workspaces |
| JavaScript | npm, pnpm, yarn classic and yarn Berry; npm, pnpm and yarn workspaces |
| Many projects | a whole folder of repos or projects in one command (`--all`), one PR each |
| Container images | scan an image with Trivy or Wiz, or build it, fix, rebuild and scan again |
| Schedules | `patchloop schedule` sets up a weekly (or daily) run on GitHub |
| From the browser | a [dashboard](guides/dashboard.md) to start scans and fixes, watch them, and follow each repository over time ([demo](https://patchloop-ui.vercel.app/demo)) |
| Reports | console table, JSON, and SARIF for GitHub code scanning |
| Python API | `from patchloop import scan, fix` |
