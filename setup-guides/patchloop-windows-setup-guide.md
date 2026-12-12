# PatchLoop on Windows: setup and use

PatchLoop finds vulnerable dependencies in a project, upgrades each one to the lowest
version that fixes it, runs your tests, scans again, and opens one pull request.

This guide covers Windows 10 / 11. Run every command in **PowerShell**.

> **Which version?** Windows is supported from **PatchLoop 0.6.0**. Check with
> `patchloop --version`.

---

## 1. Install the tools PatchLoop uses (once)

```powershell
winget install astral-sh.uv          # Python projects, and installs PatchLoop itself
winget install Git.Git               # needed for fix
winget install GitHub.cli            # opens the pull request
winget install OpenJS.NodeJS.LTS     # only for JavaScript projects (npm included)
```

**osv-scanner** (always needed: it finds the vulnerabilities). It has no winget package,
so download it into a folder of your own and add that folder to PATH:

```powershell
$bin = "$env:USERPROFILE\bin"
New-Item -ItemType Directory -Force $bin | Out-Null
Invoke-WebRequest https://github.com/google/osv-scanner/releases/latest/download/osv-scanner_windows_amd64.exe -OutFile "$bin\osv-scanner.exe"
[Environment]::SetEnvironmentVariable("Path", [Environment]::GetEnvironmentVariable("Path","User") + ";$bin", "User")
```

Only if you need them:

| For | Install |
|---|---|
| pnpm projects | `corepack enable pnpm` (in a PowerShell opened **as Administrator**), or `npm install -g pnpm` |
| yarn projects | `corepack enable yarn` (as Administrator) |
| Poetry projects | `uv tool install poetry` |
| Scanning container images (`--image`) | `winget install AquaSecurity.Trivy` |

**Close PowerShell and open a new window.** Windows applies PATH changes only to
new windows.

Log in to GitHub (needed to open pull requests):

```powershell
gh auth login
```

---

## 2. Install PatchLoop

```powershell
uv tool install patchloop
```

If `patchloop` is then "not recognized", run this and open a new window:

```powershell
uv tool update-shell
```

Check it:

```powershell
patchloop --version
patchloop doctor
```

`doctor` lists every tool, and for anything missing it shows the command that installs it.

---

## 3. Use it

Go to your project folder: the one with `pyproject.toml` + `uv.lock` / `poetry.lock`,
`requirements.txt`, or `package.json` + its lockfile.

```powershell
cd C:\code\my-project

patchloop scan              # what's vulnerable (changes nothing)
patchloop fix --dry-run     # what it would upgrade (changes nothing)
patchloop fix --no-push     # upgrade, test, rescan; commit to a local branch only
patchloop fix               # the same, then open (or update) the pull request
```

Start with `--no-push`. It commits to a local branch, `patchloop/security-fixes`, and
pushes nothing. See what changed:

```powershell
git diff main patchloop/security-fixes
```

### Everyday commands

| Goal | Command |
|---|---|
| Show HIGH and CRITICAL problems | `patchloop scan` |
| Show every severity | `patchloop scan --min-severity LOW` |
| Fix MEDIUM too | `patchloop fix --min-severity MEDIUM` |
| A project in a subfolder | `patchloop fix backend` |
| Every project in a folder of repos | `patchloop scan` (in that folder), `patchloop fix --all` |
| All but some | `patchloop fix --all --skip legacy` |
| Save a report | `patchloop scan --json report.json` or `--sarif report.sarif` |
| Also scan a container image | `patchloop scan --image myapp:latest` (needs Trivy) |
| Run weekly on GitHub's servers | `patchloop schedule` (writes a workflow file; commit and push it) |
| Keep the temporary copy to inspect it | `patchloop fix --no-push --keep-worktree` |

### Exit codes (for scripts)

| Code | Meaning |
|---|---|
| 0 | Nothing at or above the threshold remains |
| 1 | Findings remain (each listed with the reason) |
| 2 | Something stopped the run; the message ends with a `Fix:` line |

---

## 4. Settings (optional): `patchloop.yml` in the project folder

```yaml
severity_threshold: MEDIUM
validate:
  install: uv pip install -r requirements.txt
  test: python -m pytest tests\unit -q     # Windows paths are fine
```

Without it, PatchLoop picks the install and test commands from the project type.

---

## 5. Try it safely on sample projects

PatchLoop ships small sample projects with known problems. These commands turn them into
throwaway git repos in your user folder:

```powershell
git clone https://github.com/AyushSingh012/PatchLoop "$env:USERPROFILE\pl-src"
cd "$env:USERPROFILE\pl-src"
foreach ($f in "npm-transitive","pnpm-transitive","pip-parent","direct-pinned","poetry-direct-pinned") {
  uv run python scripts/fixture_repo.py $f "$env:USERPROFILE\pl-test\$f"
}

cd "$env:USERPROFILE\pl-test\npm-transitive"
patchloop scan
patchloop fix --no-push
```

Do the same in the other folders under `pl-test`. (`pnpm-transitive` needs pnpm;
`poetry-direct-pinned` needs Poetry.)

**A good result:**
- `scan` lists the vulnerable package.
- `fix --no-push` ends with *committed … on local branch 'patchloop/security-fixes';
  nothing pushed*.
- `git diff main patchloop/security-fixes` shows only the lockfile or manifest lines that
  changed. It should not show every line of the file changed, which would mean a
  line-ending problem.
- Press **Ctrl+C** in the middle of a `fix`. It should stop cleanly, with no leftover
  `node` / `python` processes in Task Manager.

To delete the samples afterwards:

```powershell
Remove-Item -Recurse -Force "$env:USERPROFILE\pl-test", "$env:USERPROFILE\pl-src"
```

---

## 6. Upgrade, uninstall, where files go

```powershell
uv tool upgrade patchloop        # to the latest release
uv tool install --force "git+https://github.com/AyushSingh012/PatchLoop"   # unreleased code from GitHub
uv tool uninstall patchloop
```

- **Run logs and reports** go to `%LOCALAPPDATA%\patchloop\runs\` and are deleted after
  7 days. When an install or test step fails, the message names its log file.
- **The vulnerability database** is cached in `%LOCALAPPDATA%\patchloop\osv-db\`. The
  first run downloads it, which takes a few minutes. After that, no package names are
  sent anywhere for scanning.

---

## 7. Troubleshooting

| Problem | What to do |
|---|---|
| `'npm' (or uv, osv-scanner) was not found on PATH` | Open a **new** PowerShell window after installing, then run `patchloop doctor` |
| `patchloop` is not recognized | `uv tool update-shell`, then open a new window |
| `corepack enable` fails with "permission denied" | Run PowerShell as Administrator, or use `npm install -g pnpm` |
| "tests already fail on main before any change" | Your tests fail without any change from PatchLoop. Fix them first, or set `validate.test` in `patchloop.yml` |
| Yarn: "The lockfile would have been modified" (Windows only) | Yarn Berry hashes local `file:` packages differently on Windows. Run that project on macOS, Linux or WSL |
| Anything else | Send the last lines of the output and the `Log:` file it names |

## Known limits on Windows

- `--build` (build the image, then scan it) hasn't been tested on Windows. It needs
  Docker Desktop running Linux containers.
- The PatchLoop GitHub Action (used by `patchloop schedule`) runs on Linux runners
  (`ubuntu-latest`), which is what the generated workflow uses.

Full docs: https://ayushsingh012.github.io/PatchLoop/ · macOS guide: [patchloop-mac-setup-guide.md](patchloop-mac-setup-guide.md)
