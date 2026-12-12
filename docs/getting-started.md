# Getting started

This takes about 10 minutes the first time.

## 1. Install PatchLoop

You need Python 3.12 or newer.

```sh
pipx install patchloop          # or: uv tool install patchloop
patchloop --version
```

### Upgrading later

Use the same tool you installed with (there is no `pip upgrade` command):

| Installed with | Upgrade with |
|---|---|
| `pipx install patchloop` | `pipx upgrade patchloop` |
| `uv tool install patchloop` | `uv tool upgrade patchloop` |
| `pip install patchloop` | `pip install --upgrade patchloop` |

Mixing them (for example `pip install --upgrade` after a pipx install) adds a second copy
instead of upgrading the first. `patchloop --version` shows which version runs.

## 2. Install the tools it uses

PatchLoop drives a few common tools. Install the ones you need (macOS commands shown; on
Linux use your package manager or the linked pages):

| Tool | Needed for | Install |
|---|---|---|
| `osv-scanner` v2 | finding vulnerabilities (always) | `brew install osv-scanner` |
| `git` | `fix` | `xcode-select --install` or `brew install git` |
| `gh`, logged in | opening the pull request | `brew install gh`, then `gh auth login` |
| `uv` | uv and pip (`requirements.txt`) projects | `brew install uv` |
| `poetry` | Poetry projects | `pipx install poetry` |
| `node` + npm / pnpm | JavaScript projects (yarn comes through Node's `corepack`) | `brew install node` |
| `trivy`, `wizcli`, `docker` | only for [container images](guides/images.md) | see that page |

Then check:

```sh
patchloop doctor
```

Anything missing is listed with the command that installs it.

### On Windows

Use PowerShell. Install PatchLoop the same way (`pipx install patchloop` or
`uv tool install patchloop`), then the tools:

| Tool | Windows install |
|---|---|
| `osv-scanner` v2 | download `osv-scanner_windows_amd64.exe` from the [releases page](https://github.com/google/osv-scanner/releases), rename it `osv-scanner.exe`, put it in a folder on `PATH` |
| `uv` | `winget install astral-sh.uv` |
| `git` | `winget install Git.Git` |
| `gh` | `winget install GitHub.cli`, then `gh auth login` |
| `node` + npm | `winget install OpenJS.NodeJS.LTS` (pnpm: `corepack enable pnpm`) |
| `poetry` | `pipx install poetry` |

Your test commands in `patchloop.yml` can use Windows paths (`pytest tests\unit`).
[WSL](https://learn.microsoft.com/windows/wsl/install) works too, the same as Linux.

Step-by-step guides, from installing the tools to a first safe run:
[macOS](https://github.com/AyushSingh012/PatchLoop/blob/main/setup-guides/patchloop-mac-setup-guide.md) ·
[Windows](https://github.com/AyushSingh012/PatchLoop/blob/main/setup-guides/patchloop-windows-setup-guide.md).

## 3. Look before you fix

Go to your project folder: the one with `pyproject.toml` and `uv.lock` / `poetry.lock`,
`requirements.txt`, or `package.json` and its lockfile.

```sh
cd my-project
patchloop scan
```

You get a table of vulnerable packages. By default it shows the **HIGH** and **CRITICAL**
ones (plus a few always-important ones; see [How it works](how-it-works.md#which-vulnerabilities-get-fixed)).
Add `--min-severity LOW` to see everything.

!!! info "The first scan is slower"
    The first run downloads the vulnerability database: about 36 MB for Python and about
    213 MB for JavaScript. After that it only downloads changes.

## 4. Preview, then try it locally

```sh
patchloop fix --dry-run      # the planned upgrades; nothing changes
patchloop fix --no-push      # do it all, but only commit to a local branch
git log -p patchloop/security-fixes
```

`--no-push` runs the whole loop (upgrade, your tests, rescan) in a temporary copy, then
commits the result to the local branch `patchloop/security-fixes`. Nothing is pushed.

## 5. Open the pull request

```sh
patchloop fix
```

The PR lists every finding: fixed and tested, fixed but not tested (if the project has no
tests), and not fixed with the reason. Run it again later and it updates the same PR.

## Next steps

- Have it run every week: [Run it on a schedule](guides/schedule.md)
- Several projects in one repo: [Workspaces and monorepos](guides/workspaces.md)
- Change the defaults (severity, tests, branch name…): [Settings](configuration.md)
- Something went wrong: [Troubleshooting](troubleshooting.md)
