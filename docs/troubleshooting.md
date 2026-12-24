# Troubleshooting

When PatchLoop stops, its message ends with a **`Fix:`** line saying what to do. The most
common cases:

## Setup

??? question "osv-scanner is not installed"
    Install osv-scanner v2: `brew install osv-scanner` (or download it from its
    [releases page](https://github.com/google/osv-scanner/releases)), then run
    `patchloop doctor`.

??? question "gh is not logged in / cannot push to the repo"
    Run `gh auth login`. If your usual `gh` account can't push to this repo, set
    `pr.gh_user` in [patchloop.yml](configuration.md) to an account that can; PatchLoop
    uses it for its own commands without switching your active account.

??? question "git has no user.name / user.email"
    `git config user.name "Your Name"` and `git config user.email you@example.com`.

??? question "pip: unknown command \"upgrade\" / how do I upgrade?"
    Upgrade with the tool you installed with:

    | Installed with | Upgrade with |
    |---|---|
    | `pipx install patchloop` | `pipx upgrade patchloop` |
    | `uv tool install patchloop` | `uv tool upgrade patchloop` |
    | `pip install patchloop` | `pip install --upgrade patchloop` |

    Mixing tools installs a second copy instead of upgrading. Check with
    `patchloop --version`.

??? question "I'm on Windows"
    PatchLoop runs on Windows: see [Getting started](getting-started.md#on-windows) for
    the tools. If `npm`, `uv` or `osv-scanner` "was not found on PATH", open a new
    PowerShell window after installing (PATH changes only reach new windows), then run
    `patchloop doctor`.

??? question "Yarn: \"The lockfile would have been modified\" on Windows only"
    Yarn Berry hashes a local `file:` package differently on Windows, so a `yarn.lock`
    made on macOS or Linux fails `yarn install --immutable` on Windows before PatchLoop
    changes anything. Run PatchLoop for that project on macOS, Linux or WSL.

## Finding the project

??? question "no pyproject.toml or package.json … it holds separate projects: backend, web"
    You ran `fix` on a folder that holds several projects. Use `patchloop fix --all` to fix
    them all (one PR each), or name one: `patchloop fix backend`. See
    [Many projects at once](guides/many-projects.md).

??? question "… is a member of the workspace at …"
    Run it on the workspace root instead. One run there fixes every member.

??? question "no uv.lock, poetry.lock or requirements.txt / no package-lock.json, pnpm-lock.yaml or yarn.lock"
    PatchLoop needs a lockfile or a `requirements.txt`. Create one and commit it:
    `uv lock`, `poetry lock`, `pip freeze > requirements.txt`, `npm install`,
    `pnpm install` or `yarn install`.

??? question "uv pip compile … No solution found (pip projects)"
    The requirements can't be installed together as written (a version conflict), or a
    package is on a private index. Run `uv pip compile requirements.txt` to see the full
    message; for a private index, set `UV_INDEX_URL`.

## During `fix`

??? question "tests already fail on origin/main before any change"
    PatchLoop runs your tests before changing anything, and won't blame upgrades for tests
    that were already broken. Fix the tests first, set your own test command with
    `validate.test`, or skip tests with `validate.test: none`.

??? question "installing the project failed before any change"
    Read the log path in the message. A 401 or 403 usually means a private package index
    needs credentials, the same ones `uv sync`, `poetry install` or `npm ci` expect.

??? question "osv-scanner timed out"
    The first scan downloads the vulnerability database (about 213 MB for JavaScript). On a
    slow connection, run it again; or set `osv_offline: false` to query osv.dev online
    instead.

??? question "a run is very slow, mostly waiting on the network"
    PatchLoop notices when a registry's IPv6 address doesn't answer (some home and office
    networks have broken IPv6) and uses IPv4 for it instead of waiting. The first run is
    also slower than later ones: it downloads the vulnerability database (see above).

??? question "files other than package.json / pyproject.toml and the lockfile changed"
    Your install or test step wrote files into the repo. Add them to `.gitignore`.

??? question "branch … holds commits PatchLoop didn't make"
    Someone pushed their own commits to `patchloop/security-fixes`. PatchLoop never
    overwrites other people's work. Move that work to another branch, or delete the branch
    so PatchLoop can rebuild it.

??? question "a package shows as 'still present' or 'could not move'"
    Usually a parent package only allows the vulnerable version. The PR says which one.
    If another upgrade moved the package past the vulnerable version anyway, it's listed as
    fixed instead, with "moved along with …".
    The full resolver message is in `logs/resolver.log` inside the run folder
    (`~/.cache/patchloop/runs/<run-id>/`).

## Scheduled runs (GitHub Actions)

??? question "GitHub Actions is not permitted to create or approve pull requests"
    Turn on **Settings → Actions → General → Workflow permissions → "Allow GitHub Actions
    to create and approve pull requests"**. See [Run it on a schedule](guides/schedule.md).

??? question "My CI doesn't run on PatchLoop's PR"
    GitHub doesn't start workflows from a PR opened with the built-in token. Pass a personal
    access token or GitHub App token as `token:`; see
    [Run it on a schedule](guides/schedule.md#good-to-know).

## Still stuck?

Each run keeps its logs and report in `~/.cache/patchloop/runs/<run-id>/` for 7 days. Open
an issue at [github.com/AyushSingh012/PatchLoop/issues](https://github.com/AyushSingh012/PatchLoop/issues)
with the command you ran and the error message.
