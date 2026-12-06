# Workspaces and monorepos

There are two kinds of "several projects in one repo", and PatchLoop handles them
differently.

## Separate projects in folders

```
my-repo/
├── backend/    pyproject.toml + uv.lock
└── web/        package.json + package-lock.json
```

Each folder has its **own lockfile**. Fix one folder, a few, or all of them:

```sh
patchloop fix backend            # one
patchloop fix backend web        # these two
patchloop fix --all              # every project in the repo
```

Each folder gets its own branch (`patchloop/security-fixes-backend`) and its own PR, titled
with the folder name. `patchloop scan` at the repo root scans them all. See
[Many projects at once](many-projects.md).

To schedule them, run `patchloop schedule backend` and `patchloop schedule web`: one
workflow file each.

## Workspaces (one shared lockfile)

```
my-app/
├── package.json         "workspaces": ["apps/*", "packages/*"]
├── package-lock.json    one lockfile for everything
├── apps/web/package.json
└── packages/ui/package.json
```

The members share **one lockfile at the root**. Run PatchLoop **once, on the root**:

```sh
patchloop fix
```

This works for npm, pnpm, yarn (classic and Berry) and uv workspaces.

- Members come from `workspaces` in package.json, `packages` in pnpm-workspace.yaml, or
  `[tool.uv.workspace]` in pyproject.toml.
- A range that blocks a fix is widened in each member that has it, and the PR names the file
  (for example `packages/web/package.json`).
- **Tests:** the root's `test` script if there is one; otherwise each member's own `test`
  script, run in that member's folder. uv workspaces run
  `uv sync --frozen --all-packages` and `uv run --all-packages pytest -q`.
- If you run it on a member folder, PatchLoop tells you which root to use.

!!! warning "npm workspaces and capped packages"
    npm doesn't apply new `overrides` to packages under workspace members once they are
    locked. So in an npm workspace, a vulnerable package capped by its parent is reported as
    blocked instead of forced. pnpm and yarn workspaces force it as usual.

Poetry has no workspaces, so a Poetry monorepo is fixed one project folder at a time.
