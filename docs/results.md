# Results as JSON, and sending them to a service

`scan` and `fix` can write their results as one JSON document (`--json FILE`), and send the
same document to a web service from GitHub Actions (`--send-results URL`), with live progress
while the run goes on. This page is
for anyone reading those results with their own tool, or receiving them.

## The document

Every run writes the same envelope, whether it's `scan` or `fix`, and one project or many:

```json
{
  "schema_version": 1,
  "kind": "scan",
  "patchloop_version": "0.7.0",
  "generated_at": "2026-12-12T09:48:21Z",
  "exit_code": 1,
  "github": null,
  "projects": [
    {
      "label": "backend",
      "manager": "uv",
      "lockfile": "uv.lock",
      "run_id": "20261212T094821Z-b5f4e2",
      "commit_sha": "d822ea20…",
      "exit_code": 1,
      "error": null,
      "tool_versions": {"osv-scanner": "2.7.1"},
      "scan": {
        "findings": [],
        "below_threshold": [],
        "ignored": [],
        "not_picked": [],
        "expired_ignore_rules": [],
        "warnings": []
      },
      "fix": null
    }
  ]
}
```

- **`exit_code`** at the top is the run's exit code: 0 nothing at or above the threshold
  remains, 1 findings remain, 2 a project failed. Each project has its own as well.
- **`github`** is filled in when the run happens in GitHub Actions: repository, repository ID,
  run ID and attempt, workflow, ref and commit. Otherwise it's `null`.
- **`projects[].error`** says why a project stopped. The rest of that project may then be
  empty.
- **`projects[].scan`** holds the scan: for `fix`, the scan before any change. `findings` are
  those at or above the threshold and not ignored, most severe first. `below_threshold`
  holds the rest.
- **`projects[].fix`** (only for `fix`):
  - `plan`: the upgrades it tries, what's blocked and why, and findings with no fix.
  - `report`: what happened to each finding (`results[].status`, such as
    `FIXED_AND_VALIDATED` or `STILL_PRESENT`, with a note), the findings before and after,
    and the test runs. It's `null` for `--dry-run`.
  - `pull_request`: `created`, `updated`, `unchanged` or `local` (for `--no-push`), with the
    URL, branch and commit.
- **Paths:** test logs are given relative to the run folder (`logs/try-01.log`), and the home
  folder is written as `~`, so the document carries no local user name.

The full format is a JSON Schema: [`schema/results-v1.schema.json`](https://github.com/AyushSingh012/PatchLoop/blob/main/schema/results-v1.schema.json).
From Python, `patchloop.results.Results.model_validate_json(text)` reads a document into
typed objects.

### Versioning

- New optional fields can appear in any release, and `schema_version` stays `1`. **Ignore
  fields you don't know.**
- Removing or renaming a field, or changing what one means, raises `schema_version`. The
  change is announced in the changelog.
- The schema file is generated from the code, and a test fails if they differ, so the format
  never changes by accident.

## Sending results to a service

```sh
patchloop fix --send-results https://dashboard.example.com/api/results
```

With the [GitHub Action](guides/schedule.md), use the `results-url` input, and allow the job
to request an OIDC token:

```yaml
permissions:
  contents: write
  pull-requests: write
  id-token: write          # lets PatchLoop prove where the results come from

jobs:
  fix:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - uses: AyushSingh012/PatchLoop@v0
        with:
          results-url: https://dashboard.example.com/api/results
```

Things to know:

- **GitHub Actions only.** There is no shared secret to set up. Instead, the job asks GitHub
  for a signed token that names the repository and the run, and sends it along. A service
  can check it, so results can't be faked for a repository they didn't come from.
- **It fails early.** Without `id-token: write`, or outside Actions, PatchLoop stops before
  the run with a message saying what's missing.
- **Sending doesn't change the result.** If the service is down or refuses the results,
  PatchLoop prints a warning (shown on the workflow run's page) and keeps the run's exit code.
- **HTTPS only.** `http://` is allowed only for `localhost` and `127.0.0.1`, for testing.
- **Size limit:** the compressed document can be up to 4 MB, which fits common serverless
  hosts.
- **A failed project is still sent.** If a project stops with an error, its entry in the
  results has `error` set, so a service learns about failed runs too.
- **`patchloop schedule --results-url URL`** writes a workflow with the input and the
  permission already in place.

## Live progress

While the run goes on, the same URL also receives small **progress events**, one per step,
so a service can show what's happening. The terminal (and the Action's log) shows the same
steps:

```
Scanning uv.lock…
2 findings to fix
3 upgrades to try
Running the tests before any change…
Test run 1, with 3 upgrades…
Test run 2, with 1 upgrade…
Scanning again to confirm the fixes…
Committing and opening the pull request…
```

An event looks like this:

```json
{
  "schema_version": 1,
  "kind": "progress",
  "command": "fix",
  "patchloop_version": "0.7.0",
  "at": "2026-12-13T06:00:41Z",
  "sequence": 5,
  "github": {"repository": "owner/repo", "run_id": "1234", "...": "..."},
  "project": null,
  "stage": "testing",
  "message": "Test run 1, with 3 upgrades",
  "detail": {"attempt": 1, "upgrades": 3}
}
```

- **Stages,** in order:
  - `started`: once per run, with `detail.projects`;
  - then per project: `scanning`, `scanned` (`findings`, `below_threshold`, `ignored`),
    `planned` (`upgrades`, `blocked`, `round`), `testing` (`attempt` 0 is the run before any
    change, then 1, 2…; and `upgrades`), `rescanning`, `publishing`;
  - last, `finished` or `failed` (`exit_code`; for `failed` the message is the error).

  `scan` sends only `started`, `scanning`, and `finished` or `failed`.
- **`project`** is the project's label as in the results' `projects[].label`. It's `null`
  for `started`, and in a run with only one project.
- **`sequence`** counts from 1 within the run, so you can order events and spot a missing
  one. The results document, sent last, marks the end of the run.
- **Best effort:** events aren't retried, and each waits at most 5 seconds. After the first
  failure PatchLoop stops sending events, warns once at the end, and still sends the
  results. A slow or broken receiver never slows or fails the run.
- **Schema:** [`schema/progress-v1.schema.json`](https://github.com/AyushSingh012/PatchLoop/blob/main/schema/progress-v1.schema.json),
  with the same versioning rules as the results.

## Receiving results

PatchLoop sends the progress events, then the results document, each as its own request
to your URL:

```
POST <your URL>
Authorization: Bearer <GitHub OIDC token>
Content-Type: application/json
Content-Encoding: gzip            (results only; progress events are plain JSON)
X-PatchLoop-Schema-Version: 1

<the document>
```

Tell them apart by `kind`: `progress`, or `scan` / `fix` for the results. Every request
carries a fresh token.

For the results, PatchLoop treats any 2xx answer as success. It retries once on a 5xx answer or a connection error,
and never on a 4xx. Send a short plain-text reason with a 4xx; PatchLoop shows it in the
warning.

To trust a request, the receiver checks the token. It's a JWT signed by GitHub:

1. **Verify the signature** with GitHub's public keys:
   `https://token.actions.githubusercontent.com/.well-known/jwks` (algorithm RS256).
2. **`iss`** is `https://token.actions.githubusercontent.com`.
3. **`aud`** is your own origin: the scheme, host and port of the URL PatchLoop posted to,
   such as `https://dashboard.example.com`. A token made for another service is refused.
4. **`exp`** hasn't passed (tokens last a few minutes). Store each `jti` and refuse one seen
   before, to stop replays.
5. **`repository`** (and `repository_id`) is a repository you expect: for example one where
   your GitHub App is installed. Take the repository from the token, never from the
   document.
6. **The document matches the token:** `github.run_id` and `github.repository` in the
   document equal the token's `run_id` and `repository` claims.

Then decompress the body (results only), read `schema_version` and `kind`, and refuse
versions you don't support.

`scripts/results_receiver.py` in the PatchLoop repo is a small receiver used by CI to test
this end to end, progress events included. It checks the claims but **not** the signature, because it uses only the
Python standard library. A real receiver must verify the signature.
