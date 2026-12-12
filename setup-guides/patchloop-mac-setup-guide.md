# PatchLoop on macOS: setup and use

PatchLoop finds vulnerable dependencies in a project, upgrades each one to the lowest
version that fixes it, runs your tests, scans again, and opens one pull request.

This guide covers macOS on Apple Silicon and Intel. Run every command in **Terminal**.

> **Which version?** Check with `patchloop --version`. The latest release is on
> [PyPI](https://pypi.org/project/patchloop/).

---

## 1. Install the tools PatchLoop uses (once)

You need [Homebrew](https://brew.sh). If `brew --version` says "command not found",
install it with the command on brew.sh first.

```sh
brew install uv            # Python projects, and installs PatchLoop itself
brew install osv-scanner   # always needed: it finds the vulnerabilities
brew install git           # needed for fix (or use Apple's: xcode-select --install)
brew install gh            # opens the pull request
brew install node          # only for JavaScript projects (npm included)
```

Only if you need them:

| For | Install |
|---|---|
| pnpm projects | `brew install pnpm` |
| yarn projects | `brew install corepack`, then `corepack enable yarn` (newer Node versions no longer include corepack) |
| Poetry projects | `uv tool install poetry` |
| Scanning container images (`--image`) | `brew install trivy` |
| Building the image first (`--build`) | [Docker Desktop](https://docs.docker.com/desktop/setup/install/mac-install/), and keep it running |

Log in to GitHub (needed to open pull requests):

```sh
gh auth login
```

---

## 2. Install PatchLoop

```sh
uv tool install patchloop
```

uv downloads a suitable Python (3.12 or newer) by itself if your Mac doesn't have one.

If `patchloop` is then "command not found", run this and open a new Terminal window:

```sh
uv tool update-shell
```

Check it:

```sh
patchloop --version
patchloop doctor
```

`doctor` lists every tool, and for anything missing it shows the command that installs it.

---

## 3. Use it

Go to your project folder: the one with `pyproject.toml` + `uv.lock` / `poetry.lock`,
`requirements.txt`, or `package.json` + its lockfile.

```sh
cd ~/code/my-project

patchloop scan              # what's vulnerable (changes nothing)
patchloop fix --dry-run     # what it would upgrade (changes nothing)
patchloop fix --no-push     # upgrade, test, rescan; commit to a local branch only
patchloop fix               # the same, then open (or update) the pull request
```

Start with `--no-push`. It commits to a local branch, `patchloop/security-fixes`, and
pushes nothing. See what changed:

```sh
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
| Build the image from the Dockerfile, fix, rebuild and rescan | `patchloop fix --build` (needs Docker and Trivy) |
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
  test: python -m pytest tests/unit -q
```

Without it, PatchLoop picks the install and test commands from the project type.

---

## 5. Try it safely on sample projects

PatchLoop ships small sample projects with known problems. These commands turn them into
throwaway git repos in your home folder:

```sh
git clone https://github.com/AyushSingh012/PatchLoop ~/pl-src
cd ~/pl-src
for f in npm-transitive pnpm-transitive pip-parent direct-pinned poetry-direct-pinned; do
  uv run python scripts/fixture_repo.py "$f" ~/pl-test/"$f"
done

cd ~/pl-test/npm-transitive
patchloop scan
patchloop fix --no-push
```

Do the same in the other folders under `~/pl-test`. (`pnpm-transitive` needs pnpm;
`poetry-direct-pinned` needs Poetry.)

**A good result:**
- `scan` lists the vulnerable package.
- `fix --no-push` ends with *committed … on local branch 'patchloop/security-fixes';
  nothing pushed*.
- `git diff main patchloop/security-fixes` shows only the lockfile or manifest lines that
  changed.
- Press **Ctrl+C** in the middle of a `fix`. It should stop cleanly, with no leftover
  `node` / `python` processes in Activity Monitor.

To delete the samples afterwards:

```sh
rm -rf ~/pl-test ~/pl-src
```

---

## 6. Upgrade, uninstall, where files go

```sh
uv tool upgrade patchloop        # to the latest release
uv tool install --force "git+https://github.com/AyushSingh012/PatchLoop"   # unreleased code from GitHub
uv tool uninstall patchloop
```

- **Run logs and reports** go to `~/.cache/patchloop/runs/` (or `$XDG_CACHE_HOME/patchloop/runs/`
  if you set it) and are deleted after 7 days. When an install or test step fails, the
  message names its log file.
- **The vulnerability database** is cached in `~/.cache/patchloop/osv-db/`. The first run
  downloads it, which takes a few minutes. After that, no package names are sent anywhere
  for scanning.

---

## 7. Troubleshooting

| Problem | What to do |
|---|---|
| `patchloop: command not found` | `uv tool update-shell`, then open a new Terminal window |
| `osv-scanner` (or uv, npm) was not found on PATH | Install it with `brew install …`, open a new window, then run `patchloop doctor` |
| `brew: command not found` right after installing Homebrew | Run the two "Next steps" lines the Homebrew installer printed (they add `/opt/homebrew/bin` to PATH on Apple Silicon), then open a new window |
| `xcrun: error: invalid active developer path` when running git | `xcode-select --install`, or `brew install git` |
| `corepack: command not found` (yarn projects) | `brew install corepack`, then `corepack enable yarn` |
| `Cannot connect to the Docker daemon` with `--build` | Start Docker Desktop and wait until it says it's running |
| "tests already fail on main before any change" | Your tests fail without any change from PatchLoop. Fix them first, or set `validate.test` in `patchloop.yml` |
| Anything else | Send the last lines of the output and the `Log:` file it names, if any |

Full docs: https://ayushsingh012.github.io/PatchLoop/ · Windows guide: [patchloop-windows-setup-guide.md](patchloop-windows-setup-guide.md)
