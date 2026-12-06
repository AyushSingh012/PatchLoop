# Settings: `patchloop.yml`

PatchLoop works without any settings. To change its defaults, add a `patchloop.yml` file
to your project folder (next to `pyproject.toml` or `package.json`). Every key is
optional; a misspelled key is reported as an error, so typos don't go unnoticed.

To keep the settings outside the repo, pass `--config path/to/file.yml`.

## Everything, with the defaults

```yaml
severity_threshold: HIGH        # LOW | MEDIUM | HIGH | CRITICAL
allow_major_upgrades: false     # true lets a fix move to a new major version
imports: []                     # Trivy / Wiz JSON reports to merge in, relative to the project
images: []                      # container images to scan on every run
image_scanners: [trivy]         # trivy, wiz, or both
image_platform: null            # e.g. linux/amd64, for multi-platform images
build: null                     # or {dockerfile: Dockerfile, context: ., args: [NAME]}
osv_offline: true               # match against a local copy of the vulnerability database
enrich: true                    # look up KEV and EPSS (how likely exploitation is) per CVE

validate:
  install: null                 # default: uv sync --frozen / poetry sync / uv pip install -r requirements.txt / npm ci / …
  test: null                    # default: uv run pytest -q / poetry run pytest -q / python -m pytest -q / npm test; "none" = no tests
  timeout_minutes: 15
  retries: 1                    # re-run failing tests once before blaming an upgrade
  isolate_breakers: true        # find and drop only the upgrade that breaks tests

ignore:                         # hide a finding until a date, with a reason
  - id: CVE-2024-12345
    reason: not reachable; tracked in SEC-42
    expires: 2026-12-31

pr:
  base_branch: main
  branch: patchloop/security-fixes   # projects in subfolders add -<folder>
  labels: [security, dependencies]   # labels missing from the repo are skipped with a warning
  reviewers: []
  gh_user: null                 # open the PR as this gh account (must be logged in)
  repo: null                    # owner/name; default: read from the origin remote
```

## The ones people change most

| I want to… | Set |
|---|---|
| Fix MEDIUM findings too | `severity_threshold: MEDIUM` |
| Allow major-version upgrades | `allow_major_upgrades: true` |
| Use my own test command | `validate.test: make test` |
| Skip tests | `validate.test: none` (fixes are then marked "not tested") |
| Give slow tests more time | `validate.timeout_minutes: 40` |
| Hide a finding for now | an `ignore` entry with a reason and an expiry date |
| Use a different main branch | `pr.base_branch: master` |
| Ask someone to review the PR | `pr.reviewers: [alice]` |
| Open the PR as another GitHub account | `pr.gh_user: my-bot-account` |

## Notes

- **Test and install commands only come from this file**, never from the repo being
  scanned or from the internet.
- **`ignore`** entries stop hiding the finding once `expires` has passed, and the run says so.
- **`gh_user`** lets you keep your usual account active in `gh`: PatchLoop uses that
  account's token for its own `gh` and `git push` calls only.
- **`osv_offline: false`** sends your package names and versions to osv.dev instead of
  using the local database; see [What leaves your machine](privacy.md).
