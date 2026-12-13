# Use it from the browser

The **PatchLoop dashboard** at <https://patchloop-ui.vercel.app> lets you use PatchLoop on
your GitHub repositories without the command line:

- see your repositories, and which ones have PatchLoop set up;
- start a **scan** or a **fix** at the severity you choose, watch each step as it happens,
  and **stop** a run;
- open a run's findings, or a fix's outcome: what was fixed, what was left out and why, and
  the pull request;
- follow each repository's open findings **over time**, by severity.

<figure markdown>
  ![The dashboard: three repositories, two ready to run and one not set up yet, and recent runs with their open findings by severity and how many were fixed.](../images/dashboard/dashboard.webp){ loading=lazy }
  <figcaption>The dashboard, with the demo's sample data.</figcaption>
</figure>

**Try the demo first.** <https://patchloop-ui.vercel.app/demo> is the same dashboard with
sample data. No sign-in is needed, and nothing touches GitHub.

## Runs, results and trends

**Press Run** on a repository, choose scan or fix and the lowest severity, and the run is
listed at once. Open it to watch each step as it happens; **Stop** cancels it on GitHub.

<figure markdown>
  ![A fix while it runs: each step as it happens, from scanning to the first test run, with a Stop button.](../images/dashboard/live-run.webp){ loading=lazy }
  <figcaption>A fix while it runs.</figcaption>
</figure>

When it ends, a scan lists its findings (with **Fix these** to fix them), and a fix shows
what happened to each one: fixed with the tests passing, left out because an upgrade broke
a test, or with no fix released yet. A link opens its pull request.

<figure markdown>
  ![A finished fix: two vulnerabilities fixed with the tests passing, one upgrade left out because it broke two tests, and the pull request it opened.](../images/dashboard/fix-results.webp){ loading=lazy }
  <figcaption>A finished fix: what was fixed, what was left out and why, and the pull request.</figcaption>
</figure>

**Trend** shows a repository's open findings over time, by severity: one column per run,
with the count now and how it changed. It counts everything each scan found on the default
branch, whatever the run's severity setting, so a fix shows once its pull request is merged
and a later run scans again.

<figure markdown>
  ![A repository's trend: open findings by severity for each run over seven weeks, from six down to five, with one new critical in the latest scan.](../images/dashboard/trend.webp){ loading=lazy }
  <figcaption>A repository's trend.</figcaption>
</figure>

## How it works

Runs still happen **in your repository's own GitHub Actions**, with the
[PatchLoop workflow](schedule.md), exactly as on a schedule. The dashboard only starts them
and shows what they report:

- **Starting and stopping runs** goes through the **PatchLoop GitHub App**, which you
  install on the repositories you choose. It asks for two permissions: **Actions** (write,
  to start and stop runs) and **Metadata** (read). It can't read or change your code.
- **Progress and results** are sent by the workflow itself, with `results-url` (see
  [Results as JSON](../results.md)). Each request carries the run's GitHub OIDC token, so
  the dashboard only accepts results from repositories where the App is installed.
- **Signing in** uses your GitHub account. The dashboard doesn't store your GitHub token.
  It shows a repository only to people who can see it on GitHub, and starting or stopping a
  run needs write access to it.

## Set it up

1. Open <https://patchloop-ui.vercel.app> and **sign in with GitHub**.
2. **Install the PatchLoop App** on the repositories you want (the dashboard links to it).
   They appear on the dashboard.
3. **Add the workflow** to each repository. On the dashboard, press **Add PatchLoop**: it
   opens GitHub's own editor with the file filled in, and you commit it. Or, from the
   command line:

    ```sh
    patchloop schedule --manual --results-url https://patchloop-ui.vercel.app/api/results
    git add .github/workflows/patchloop.yml && git commit -m "Add PatchLoop" && git push
    ```

    Leave out `--manual` to also run it on a schedule (see [Run it on a schedule](schedule.md)
    for the options). A workflow written by PatchLoop 0.7 or earlier can't take the
    dashboard's scan-or-fix choice: write it again with 0.8 or later.

4. For fixes, allow pull requests from Actions once per repository: **Settings → Actions →
   General → Workflow permissions →** tick **"Allow GitHub Actions to create and approve
   pull requests"** → Save.
5. Press **Run**.

## What the dashboard keeps

The results document of each run (findings, upgrades, test outcomes, the pull request link,
and the repository and run it came from; see [What leaves your machine](../privacy.md)),
and its progress steps. It keeps:

- each repository's **newest 30 runs**, and no run longer than **a year**;
- nothing for long after you **remove the App** from a repository: its runs are deleted 30
  days after they ran.

## Good to know

- **The dashboard is optional.** Sending results is best effort: if the site is slow or
  down, the run still finishes, opens its pull request and keeps its log on GitHub.
- It's a free service run by PatchLoop's author on free hosting plans, with **no uptime
  guarantee**.
- **Your own dashboard** can receive the same results: the format and the checks a
  receiver should make are in [Results as JSON](../results.md#receiving-results).
