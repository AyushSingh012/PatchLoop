# Limits

What PatchLoop doesn't do (yet):

- **Windows** isn't supported; use [WSL](https://learn.microsoft.com/windows/wsl/install).
- **Only PyPI and npm packages are fixed.** Operating-system packages in container images
  are reported, not fixed.
- **A lockfile is required:** `uv.lock`, `poetry.lock`, `package-lock.json`,
  `pnpm-lock.yaml` or `yarn.lock`. A plain `requirements.txt` isn't supported yet.
- **Public advisories only.** Advisories come from OSV and fix versions from the public
  pypi.org and registry.npmjs.org (falling back to the advisory's own fixed versions). Public
  packages served through a private mirror work; packages that exist only in a private
  registry have no public advisories, so they aren't checked.
- **Poetry has no workspaces**, so a Poetry monorepo is fixed one folder at a time.
- **npm workspaces** can't force a version capped by a parent package (npm ignores new
  overrides there); pnpm and yarn can.
- **GitHub only** for pull requests. Scheduling comes from GitHub Actions
  (`patchloop schedule`) or cron.
