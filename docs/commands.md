# Which command do I run?

Find what you want to do, and run the command next to it from your project folder.

| I want to… | Run | Changes anything? |
|---|---|---|
| Check PatchLoop has the tools it needs | `patchloop doctor` | No |
| See which packages are vulnerable | `patchloop scan` | No |
| See **every** finding, not just serious ones | `patchloop scan --min-severity LOW` | No |
| See what PatchLoop **would** upgrade | `patchloop fix --dry-run` | No |
| Try the fixes safely, on my machine only | `patchloop fix --no-push` | A local git branch |
| Fix everything and open a pull request | `patchloop fix` | A branch + PR on GitHub |
| Run it automatically every week | `patchloop schedule` | Writes one workflow file |
| Fix a project inside a subfolder | `patchloop fix backend` | A branch + PR for that folder |
| Also check a container image | `patchloop scan --image myapp:latest` | No |
| Build my Docker image and check it too | `patchloop fix --build` | A branch + PR |
| Save a report for CI or code scanning | `patchloop scan --json report.json --sarif report.sarif` | Writes the files |

!!! tip "The safe order to try it"
    `doctor` → `scan` → `fix --dry-run` → `fix --no-push` → `fix`.
    Each step does a little more than the one before, and only the last one touches GitHub.

## The four commands

### `patchloop doctor`
Checks that the tools PatchLoop uses are installed (osv-scanner, git, gh, and uv, Poetry
or Node for your kind of project) and shows the install command for anything missing.
Run it once on a new machine.

### `patchloop scan`
Lists the vulnerable packages: name, installed version, the security advisory, how serious
it is, and the version that fixes it. **It never changes anything**, so it is always safe
to run.

### `patchloop fix`
Does the whole job:

1. makes a temporary copy of your repo,
2. upgrades each vulnerable package to the lowest version that fixes it,
3. runs your tests and drops any upgrade that breaks them,
4. scans again to confirm each fix,
5. commits the result and opens one pull request (or updates the one already open).

Two flags make it safer to try:

- `--dry-run` only shows the plan.
- `--no-push` does everything but keeps the result on a local branch
  (`patchloop/security-fixes`) instead of pushing it. Look at it with
  `git log -p patchloop/security-fixes`.

### `patchloop schedule`
Writes a GitHub Actions workflow so GitHub runs `patchloop fix` for you on a schedule,
every Monday by default, even when your computer is off. See
[Run it on a schedule](guides/schedule.md).

Every option of every command is in the [command reference](reference.md). In the terminal,
`patchloop --help` and `patchloop fix --help` show the same.
