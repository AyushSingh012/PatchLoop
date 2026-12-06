# Container images

PatchLoop can also check your Docker image, so problems that only show up in the built
image are caught too. Packages from your lockfile are fixed through the lockfile; operating
system packages (from `apt`, `apk` and so on) are reported but not fixed.

You need **Trivy** (free) or **Wiz** (needs a Wiz account), and Docker:

| Tool | Install |
|---|---|
| Trivy | `brew install trivy`; Linux: [apt / rpm repositories](https://trivy.dev/latest/getting-started/installation/) |
| Wiz CLI | get `wizcli` and credentials from your Wiz admin, then `wizcli auth` |
| Docker | [Docker](https://docs.docker.com/get-docker/) |

## Scan an existing image

```sh
patchloop scan --image myapp:latest                      # Trivy (default)
patchloop scan --image myapp:latest --scanner wiz        # Wiz
patchloop fix  --image myapp:latest --scanner trivy,wiz  # both
```

The image must be on your machine (`docker image ls`) or pullable by the scanner. For a
multi-platform image, choose the platform with `--platform linux/amd64`.

## Build the image, fix, rebuild

If the repo has a Dockerfile, `--build` builds the image and scans it. With `fix`, PatchLoop
then **rebuilds the image from the fixed lockfile and scans it again**. The PR gets an "Image
check" section with before and after counts. Both images are removed afterwards.

```sh
patchloop fix --build                                     # ./Dockerfile, Trivy
patchloop fix --build --dockerfile docker/Dockerfile --scanner trivy,wiz
patchloop fix --build --build-arg FEED_URL                # value taken from $FEED_URL
```

Build-arg values never appear on a command line or in PatchLoop's logs, reports or the PR:
Docker reads them from the environment.

!!! warning "Secrets in build args"
    Docker stores the values of build args used by `RUN` steps in the image's history,
    where anyone who can pull the image can read them. PatchLoop warns when it finds one
    there. Use BuildKit secrets (`RUN --mount=type=secret`) for credentials instead.

## Import reports made elsewhere

Already scanning with Trivy or Wiz in CI? Pass their JSON reports and PatchLoop merges them
with its own scan. The same CVE from several tools shows once.

```sh
trivy image --scanners vuln --format json -o trivy.json myapp:latest
wizcli scan container-image myapp:latest --by-policy-hits DISABLED --json-output-file wiz.json
patchloop fix --import trivy.json --import wiz.json
```

Each image finding is matched to your lockfile:

| Finding | Result |
|---|---|
| Package in the lockfile, at an affected version | Fixed like any other finding |
| Package in the lockfile, already fixed there | "Fixed in source": rebuild the image |
| OS package, or a package the lockfile doesn't have | "Out of scope": needs a base-image or Dockerfile change |

## In patchloop.yml

```yaml
images: [myapp:latest]
image_scanners: [trivy]       # trivy, wiz, or both
build:
  dockerfile: Dockerfile
  context: .
  args: [FEED_URL]            # names only; values come from the environment
```
