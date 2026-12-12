# Limits

PatchLoop runs on **macOS, Linux and Windows 10 / 11** (Python 3.12 or newer). Every change
is tested on Linux and Windows in CI, with the real package managers on Windows too; macOS
is where it's developed and tested by hand. Step-by-step setup:
[macOS](https://github.com/AyushSingh012/PatchLoop/blob/main/setup-guides/patchloop-mac-setup-guide.md) ·
[Windows](https://github.com/AyushSingh012/PatchLoop/blob/main/setup-guides/patchloop-windows-setup-guide.md).

What PatchLoop doesn't do (yet):

- **Windows: `--build`** isn't tested on Windows yet (it needs Docker Desktop with Linux
  containers). Scanning an image with `--image` is.
- **The GitHub Action** runs on Linux runners (`runs-on: ubuntu-latest`).
- **Windows: Yarn Berry projects with local `file:` packages.** Yarn hashes those
  differently on Windows, so a `yarn.lock` made on macOS or Linux won't install there.
- **Only PyPI and npm packages are fixed.** Operating-system packages in container images
  are reported, not fixed.
- **Python projects need** `uv.lock`, `poetry.lock` or `requirements.txt`; a project with
  only `setup.py` / `setup.cfg` isn't supported. JavaScript projects need
  `package-lock.json`, `pnpm-lock.yaml` or `yarn.lock`.
- **pip projects** are checked for the Python version uv picks on your machine.
- **Public advisories only.** Advisories come from OSV and fix versions from the public
  pypi.org and registry.npmjs.org (falling back to the advisory's own fixed versions). Public
  packages served through a private mirror work; packages that exist only in a private
  registry have no public advisories, so they aren't checked.
- **Poetry has no workspaces**, so a Poetry monorepo is fixed one folder at a time.
- **npm workspaces** can't force a version capped by a parent package (npm ignores new
  overrides there); pnpm and yarn can.
- **GitHub only** for pull requests. Scheduling comes from GitHub Actions
  (`patchloop schedule`) or cron.
