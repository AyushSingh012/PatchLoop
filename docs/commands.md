# Which command do I run?

Find what you want to do, and run the command next to it from your project folder. To
work on a project in another folder, put its path after the command; see
[Choosing the project folder](#choosing-the-project-folder).

| I want to… | Run | Changes anything? |
|---|---|---|
| Check PatchLoop has the tools it needs | `patchloop doctor` | No |
| See which packages are vulnerable | `patchloop scan` | No |
| See **every** finding, not just serious ones | `patchloop scan --min-severity LOW` | No |
| See what PatchLoop **would** upgrade | `patchloop fix --dry-run` | No |
| Try the fixes safely, on my machine only | `patchloop fix --no-push` | A local git branch |
| Choose which packages to fix this time | `patchloop fix --pick` | A branch + PR with just those |
| Fix named packages, without questions | `patchloop fix --only requests,jinja2` | A branch + PR with just those |
| Fix everything and open a pull request | `patchloop fix` | A branch + PR on GitHub |
| Run it automatically every week | `patchloop schedule` | Writes one workflow file |
| Fix a project inside a subfolder | `patchloop fix backend` | A branch + PR for that folder |
| Scan **every** project in a folder of repos | `patchloop scan` (in that folder) | No |
| Fix every project in a folder | `patchloop fix --all` | A branch + PR per project |
| Fix all but some | `patchloop fix --all --skip legacy` | A branch + PR per project |
| Also check a container image | `patchloop scan --image myapp:latest` | No |
| Build my Docker image and check it too | `patchloop fix --build` | A branch + PR |
| Get a report to read in a browser or share | `patchloop scan --html report.html` | Writes the file |
| Save a report for CI or code scanning | `patchloop scan --json report.json --sarif report.sarif` | Writes the files |

!!! tip "The safe order to try it"
    `doctor` → `scan` → `fix --dry-run` → `fix --no-push` → `fix`.
    Each step does a little more than the one before, and only the last one touches GitHub.

## Choosing the project folder

Every command takes an optional **folder** after it: the project to work on. Leave it out
and PatchLoop uses the folder you are in.

```text
patchloop fix  server
          ───  ──────
        command  folder (optional; default "." = the folder you are in)
```

The folder is just a path, named after **your** repo's folders. For example, in a repo
laid out like this:

```text
my-repo/
├── package.json + package-lock.json     ← a project
├── client/   package.json + package-lock.json
└── server/   package.json + package-lock.json
```

| Run (from `my-repo/`) | Works on |
|---|---|
| `patchloop fix` or `patchloop fix .` | the project in `my-repo/` itself |
| `patchloop fix server` | the project in `server/` |
| `patchloop fix client` | the project in `client/` |
| `patchloop scan apps/web` | a deeper folder, `apps/web/` |
| `patchloop scan ../other-repo` | a project somewhere else on your disk |

You can name several folders at once (`patchloop scan server client`), or use `--all` for
every project inside a folder; see [Many projects at once](guides/many-projects.md).

Each folder gets its own branch (`patchloop/security-fixes-server`) and its own pull
request. A project is a folder with `pyproject.toml` + `uv.lock` / `poetry.lock`, a
`requirements.txt`, or `package.json` + a lockfile. `scan` on a folder that holds several projects scans them all;
`fix` asks for `--all` first. Workspaces (one lockfile shared by several packages) are different: run
PatchLoop once on the workspace root; see [Workspaces and monorepos](guides/workspaces.md).

## Looking at the result of `--no-push`

`patchloop fix --no-push` commits the fixes to a local branch and pushes nothing. These are
ordinary **git** commands (not PatchLoop ones) to look at it:

```sh
git log -p patchloop/security-fixes              # the commit and every change in it
git log --stat patchloop/security-fixes -1       # just which files changed
git diff main patchloop/security-fixes           # compared with your main branch
git log -p patchloop/security-fixes-server       # for a project in a subfolder
```

The pull request text PatchLoop would have posted is saved to a file; its path is printed
at the end of the run as `PR body: …`. To throw the result
away: `git branch -D patchloop/security-fixes`.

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

To fix only some packages, add `--pick` (or `-i`). After the scan, PatchLoop lists the
vulnerable packages, most serious first, and asks which to fix:

```text
Fix which? (e.g. 1,3-5; Enter = all; none = stop): 1,3
```

The packages you leave out are listed as *skipped* in the PR, and the run ends with exit
code 1 because they are still open. `--pick` needs a terminal, so it doesn't work in CI.

To choose without a terminal (in CI, a script, or a dashboard), name the packages with
`--only`:

```sh
patchloop fix --only requests,jinja2
```

It fixes every vulnerable version of those packages, at any severity (add `--min-severity`
to limit it). Names match as the package manager does: for Python, `Jinja2` and `jinja2`
are the same. A name that isn't vulnerable is reported and left out.

### Reports

`scan` and `fix` can also write a report:

- `--html report.html`: one page to open in a browser or send to someone. It has the
  counts by severity, every finding with a link to its advisory, and after `fix` what
  happened to each one and why. It works offline (no scripts, nothing loaded from the
  internet). Failing tests appear by name only, never their output.
- `--summary FILE` adds a Markdown summary to FILE. In GitHub Actions use
  `--summary "$GITHUB_STEP_SUMMARY"` to show it on the workflow run's page; the PatchLoop
  action does this for you.
- `--json` and `--sarif` are for other tools; see the [reference](reference.md).

### `patchloop schedule`
Writes a GitHub Actions workflow so GitHub runs `patchloop fix` for you on a schedule,
every Monday by default, even when your computer is off. See
[Run it on a schedule](guides/schedule.md).

Every option of every command is in the [command reference](reference.md). In the terminal,
`patchloop --help` and `patchloop fix --help` show the same.
