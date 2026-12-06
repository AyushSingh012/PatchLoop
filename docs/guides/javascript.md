# JavaScript projects

A folder with `package.json` and a lockfile (`package-lock.json`, `pnpm-lock.yaml`, or
`yarn.lock` from yarn classic or yarn Berry) works the same way as a Python project: the
lowest release that fixes each problem, your tests, a rescan, one PR. That covers Next.js,
React, Node and other npm-based projects.

```sh
cd my-next-app
patchloop scan
patchloop fix --no-push
```

## What changes

Only `package.json` and the lockfile.

- **A fix inside the range you already allow** (say you have `^4.17.0` and the fix is
  `4.17.21`) changes only the lockfile.
- **A dependency pinned below the fix** gets the smallest edit in the same style:
  `"4.17.20"` → `"4.17.21"`, `^1.6.0` → `^2.0.1`. Your file's formatting is kept.
- **A package pulled in by another package** (a *transitive* dependency) is moved inside the
  lockfile. If its parent package caps it at a vulnerable version, PatchLoop first tries
  upgrading the parent (npm, pnpm). If that isn't enough, it forces the version with
  `overrides` (npm), `pnpm.overrides` or `resolutions` (yarn), runs the tests, and marks it
  **forced via override** in the PR so a reviewer can check it works with that parent.

## Tests and install

- Tests: the `test` script in package.json (`npm test`, `pnpm test`, `yarn test`). A project
  without one still gets its fixes, marked "not tested".
- Install: `npm ci`, `pnpm install --frozen-lockfile`, or `yarn install --frozen-lockfile`
  / `--immutable`.
- yarn is run through Node's `corepack` when it isn't installed.

Change either with `validate.install` / `validate.test` in [patchloop.yml](../configuration.md).

!!! info "First run"
    The npm vulnerability database is about 213 MB. It is downloaded once and then only
    refreshed when it changes.
