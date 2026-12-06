# How it works

## What `fix` does, step by step

1. **Copies your repo.** It makes a temporary copy (a git worktree) of `origin/main`, so the
   folder you are working in is never touched.
2. **Finds the problems.** It scans the lockfile and picks, for each vulnerable package, the
   **lowest release that fixes it**. It won't move to a new major version unless you allow it.
3. **Checks your tests first.** It installs the project and runs your tests once before
   changing anything. If they already fail, it stops and tells you.
4. **Upgrades and tests.** It applies the upgrades (only the lockfile and, when needed,
   `pyproject.toml` / `package.json` change) and runs the tests. If they fail, it finds the
   upgrade that breaks them and leaves just that one out.
5. **Scans again.** Only what the new scan no longer finds counts as fixed. If the version
   it picked turns out to have a *different* known problem (one the old version was too old
   to have), it picks again, aiming past that one too, and repeats the test and scan once.
6. **Opens one pull request.** It commits to the branch `patchloop/security-fixes`
   (rebuilt from the base branch every run) and opens the PR, or updates the one already
   open. There is never more than one.

It opens no PR if an upgrade brings in a *new* vulnerability, and it never overwrites the
branch if someone else has committed to it.

## Which vulnerabilities get fixed

By default **HIGH and CRITICAL**, plus:

- findings with **no severity rating** (they count as HIGH until a source rates them);
- findings on CISA's **Known Exploited Vulnerabilities** list, or with an **EPSS** score of
  0.1 or more (likely to be exploited), at any severity;
- lower-severity advisories on a package that is being upgraded anyway, when a release in
  the same major version fixes them too.

Everything else is listed in the PR under "Skipped". To include more:

```sh
patchloop fix --min-severity MEDIUM      # this run only; LOW includes everything
patchloop fix --severity MEDIUM,HIGH     # an exact set
```

or set `severity_threshold` in [patchloop.yml](configuration.md).

## What the pull request says

Each finding gets exactly one status:

| Status | Meaning |
|---|---|
| Fixed (tests passed) | Upgraded, your tests passed, and the rescan no longer finds it |
| Fixed, not tested | Upgraded and gone from the rescan, but the project has no tests (or they are turned off) |
| Needs code changes | The fixing version breaks a test; the failing test names are listed |
| No safe fix | No fixed release yet, or only a new major version fixes it |
| Still present | The upgrade didn't remove it (for example a parent package caps the version) |
| Skipped | Below the severity threshold |
| Fixed in source | Found in a container image, but the lockfile is already fixed: rebuild the image |
| Out of scope | An operating-system package in an image: needs a base-image change |

Failing tests are named, never copied in, so no test output (which may hold secrets) ends up
in the PR.

## Exit codes

Useful in scripts and CI:

| Code | Meaning |
|---|---|
| 0 | Nothing at or above the threshold remains |
| 1 | Findings remain (listed with the reason), or an upgrade brought in a new one |
| 2 | Something stopped the run; the message ends with a `Fix:` line saying what to do |
