# What leaves your machine

PatchLoop uses no AI and no API keys, and sends no telemetry. This is everything it
contacts:

| Where | What is sent | When |
|---|---|---|
| osv-vulnerabilities.storage.googleapis.com | Nothing about your project: the vulnerability database (about 36 MB for Python, 213 MB for npm) is downloaded and matched on your machine | every scan (`osv_offline: true`, the default) |
| api.osv.dev | the name and version of every package in the lockfile | only with `osv_offline: false` |
| pypi.org / registry.npmjs.org | names of the packages being upgraded, to list their releases | `fix` |
| pypi.org (or your `UV_INDEX_URL`) | the package names in `requirements.txt`, to work out what a fresh install gets | pip projects only, every run |
| CISA | nothing (the KEV list is downloaded, at most daily) | `enrich: true` |
| FIRST (EPSS) | CVE IDs | `enrich: true` |
| GitHub | the branch and the pull request | `fix` without `--no-push` |
| the URL you give to `--send-results` (`results-url` in the Action) | the results document: findings, upgrades, test outcomes, the PR link, and the repository and run it came from (for what the [PatchLoop dashboard](guides/dashboard.md#what-the-dashboard-keeps) keeps, see its guide) | only when you set it |

Run data (scanner output, test logs, the report) stays in
`~/.cache/patchloop/runs/<run-id>/` and is deleted after 7 days.

## Secrets

- Build-arg values for `--build` are passed to Docker through the environment. They never
  appear on a command line, and they are masked in PatchLoop's logs and saved reports.
- Failing tests are named in the PR; their output, which can contain secrets, is never
  copied in.
- Secret findings in imported Trivy / Wiz reports are never read, printed or stored.
- With `pr.gh_user`, that account's token is kept in memory and passed only to `gh` and
  `git`, never logged or written anywhere.
