"""One "how to fix it" line for each error that stops a run (exit code 2).

Kept in one table so every message gets a hint, and the hints stay consistent.
"""

from __future__ import annotations

from patchloop.build import BuildError
from patchloop.config import ConfigError
from patchloop.detect import DetectError
from patchloop.fixers.base import LockError
from patchloop.git_ops import GitError
from patchloop.github import GitHubError
from patchloop.images import ImageScanError
from patchloop.pipreqs import ResolveError
from patchloop.runner import FixError
from patchloop.sources.base import SourceError
from patchloop.sources.imports import ImportFileError
from patchloop.worktree import WorktreeError

_CREDENTIALS = (
    "a private package index needs credentials: set them in your environment the way "
    "`uv sync` / `poetry install` expects (e.g. UV_INDEX_<NAME>_USERNAME / _PASSWORD, "
    "or POETRY_HTTP_BASIC_<NAME>_USERNAME / _PASSWORD)"
)

# (error type, text in the message or "" for any, hint). First match wins.
_HINTS: list[tuple[type[Exception], str, str]] = [
    (
        ConfigError,
        "",
        "fix patchloop.yml; every key and its default: "
        "https://ayushsingh012.github.io/PatchLoop/configuration/",
    ),
    (BuildError, "no value", "export the build arg's value first, or pass --build-arg NAME=VALUE"),
    (BuildError, "no Dockerfile", "pass --dockerfile path/to/Dockerfile (relative to the project)"),
    (BuildError, "not installed", "install Docker and start it, then run `patchloop doctor`"),
    (
        BuildError,
        "",
        "read the build log; private feeds or registries may need --build-arg or `docker login`",
    ),
    (
        ImageScanError,
        "not installed",
        "install the tool named above (`patchloop doctor` shows how), then run it again",
    ),
    (
        ImageScanError,
        "wizcli auth",
        "log in with `wizcli auth`, or export WIZ_CLIENT_ID and WIZ_CLIENT_SECRET",
    ),
    (
        ImageScanError,
        "could not save",
        "pull or build the image for this platform, or pass --platform",
    ),
    (ImageScanError, "", "check the image name; it must be local (`docker image ls`) or pullable"),
    (
        DetectError,
        "separate projects",
        "`patchloop fix --all` fixes every project (one PR each), or name one: "
        "`patchloop fix backend`",
    ),
    (
        DetectError,
        "member of the workspace",
        "run it on the workspace root; one run fixes every member through the shared lockfile",
    ),
    (
        DetectError,
        "no pyproject.toml",
        "run it on the project folder: `patchloop scan path/to/project`",
    ),
    (
        DetectError,
        "no uv.lock",
        "create and commit a lockfile first: `uv lock` or `poetry lock`",
    ),
    (
        DetectError,
        "no package-lock.json",
        "create and commit a lockfile first: `npm install`, `pnpm install` or `yarn install`",
    ),
    (DetectError, "not valid JSON", "fix the JSON syntax in package.json"),
    (DetectError, "not valid TOML", "fix the TOML syntax in pyproject.toml"),
    (
        ImportFileError,
        "",
        "pass a Trivy (`--format json`) or Wiz (`--json-output-file`) JSON report",
    ),
    (
        ResolveError,
        "",
        "run `uv pip compile requirements.txt` to see the full error; a version conflict "
        "or a private index (set UV_INDEX_URL) are the usual causes",
    ),
    (
        SourceError,
        "not installed",
        "install OSV-Scanner v2 (`brew install osv-scanner`), then run `patchloop doctor`",
    ),
    (SourceError, "timed out", "check your network connection and run it again"),
    (SourceError, "", "run `osv-scanner scan source -L <lockfile>` to see the full error"),
    (
        WorktreeError,
        "not inside a git repository",
        "`fix` needs a git repo with the project committed; `scan` works without git",
    ),
    (
        WorktreeError,
        "could not fetch",
        "check you can `git fetch origin`, or set pr.base_branch in patchloop.yml "
        "to your default branch",
    ),
    (
        WorktreeError,
        "no local branch",
        "set pr.base_branch in patchloop.yml to your default branch (e.g. master)",
    ),
    (
        WorktreeError,
        "has no pyproject.toml,",
        "commit pyproject.toml and the lockfile to the base branch first",
    ),
    (WorktreeError, "", "run `git worktree prune` and try again"),
    (FixError, "installing the project failed", f"see the log; if it is a 401/403, {_CREDENTIALS}"),
    (
        FixError,
        "tests already fail",
        "fix the tests on the base branch, or set validate.test in patchloop.yml "
        "(`none` skips tests)",
    ),
    (
        FixError,
        "files other than",
        "an install or test step wrote files into the repo; add them to .gitignore",
    ),
    (LockError, "401", _CREDENTIALS),
    (LockError, "403", _CREDENTIALS),
    (
        LockError,
        "poetry is not installed",
        "install Poetry (https://python-poetry.org/docs/#installation)",
    ),
    (LockError, "", "the full resolver message is in logs/resolver.log in the run folder"),
    (
        GitError,
        "user.name",
        '`git config user.name "Your Name"` and `git config user.email you@example.com`',
    ),
    (GitError, "owner/repo", "set pr.repo: owner/name in patchloop.yml"),
    (
        GitError,
        "no 'origin' remote",
        "add the GitHub remote (`git remote add origin …`), or use --no-push",
    ),
    (GitError, "changed on origin", "someone pushed to the branch during the run; run it again"),
    (
        GitError,
        "holds commits",
        "move that work to another branch, or delete the branch so PatchLoop can rebuild it",
    ),
    (
        GitError,
        "git push",
        "check you can push (`git push --dry-run origin HEAD`) and which account pr.gh_user names",
    ),
    (
        GitHubError,
        "was pushed, but",
        "open the PR by hand: `gh pr create --head patchloop/security-fixes`, or run it again",
    ),
    (GitHubError, "no login", "`gh auth login`, then `gh auth switch` back to your usual account"),
    (
        GitHubError,
        "cannot push to",
        "set pr.gh_user in patchloop.yml to an account with write access",
    ),
    (
        GitHubError,
        "",
        "check `gh auth status` and that this account can see the repo (`gh repo view owner/name`)",
    ),
]


def hint_for(exc: Exception) -> str | None:
    text = str(exc)
    for kind, needle, hint in _HINTS:
        if isinstance(exc, kind) and needle in text:
            return hint
    return None
