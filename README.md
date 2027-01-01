<p align="center">
  <img src="docs/assets/repository-icon.png" width="112" height="112" alt="">
</p>

<h1 align="center">Secure Runtime Base Images<br>for Azure App Service</h1>

<p align="center">
  <a href="#requirements"><img src="docs/assets/platform.png" height="24" alt="Platform: Linux amd64"></a>
  <a href="#included-images"><img src="docs/assets/runtimes.png" height="24" alt="Runtimes: Python and Node.js"></a>
  <a href="#publish-to-ghcr"><img src="docs/assets/registry.png" height="24" alt="Registry: GHCR"></a>
  <a href="LICENSE"><img src="docs/assets/license.png" height="24" alt="Project license: MIT"></a>
</p>

<p align="center"><a href="docs/README.md.ja">日本語</a></p>

Hardened base images for Azure App Service for Containers (Linux / `linux/amd64`).
Use them as the `FROM` image for your Python or Node.js application.

## Features and protection scope

If an application has an **arbitrary file-read vulnerability, such as directory traversal**, these images use OS-level controls to **limit exposure of sensitive information**.

- **Block reads outside allowed paths (Landlock)**
  When Landlock is available, the kernel restricts file reads and directory listings to the allowed paths.
- **Protect environment variables and process memory (Dumpable / procfs controls)**
  The launcher disables dumpability. The default read policy also blocks reads through `/proc/self/environ` and `/proc/self/mem`.
- **Run with least privilege**
  The application runs as an unprivileged user (`UID/GID 10001`) with empty effective, permitted, and inheritable capability sets. The launcher sets `no_new_privs` to prevent privilege gains during `exec`.
  If the host supplies inheritable capabilities, the launcher clears them after confirming the user and the empty effective and permitted sets, then rechecks the capability sets before proceeding.
- **Fail closed**
  If the launcher or the loaded shared library detects a failure while configuring or verifying the protections, it reports the error to standard error (`stderr`) and exits with code `78`. The shared-library precheck verifies that its dependencies resolve.

> **Out of scope**
>
> Arbitrary code execution (RCE), direct access to environment variables through application APIs under RCE, and denial-of-service attacks require separate controls. Standard OS file permissions govern writes and deletions.

## Requirements

The host must run `linux/amd64` and permit the system calls the launcher uses. Run executables dynamically linked against the glibc supplied in the image.

Landlock read restrictions require ABI 3 or later. If Landlock is unavailable, disabled, or below ABI 3, the launcher prints one warning to stdout and continues with Linux file permissions. The default and additional read allowlists are inactive in this mode.

If `close_range` is unavailable, the launcher closes inherited file descriptors numbered 3 and above through `/proc/self/fd`. Startup stops if the launcher cannot close them.

## Included images

The images include a glibc-based runtime and a launcher and shared library that apply the protections. Add your application and its dependencies in the derived image.

- **Shared base (`base`)**
  Debian 13 Slim, a non-root user, and the launcher and shared library that configure Landlock and Dumpable ([`security/hardening.c`](security/hardening.c))
- **Python runtime (`python`)**
  Amazon Linux 2023 Minimal with Python 3.13 at `/usr/bin/python3`. Use `dnf` for system dependencies in derived images.
- **Node.js runtime (`node`)**
  Shared base + Node.js runtime

### Allowed read paths

With Landlock active, the paths below are readable by the application subject to the usual file permissions. A directory rule also permits reading its contents. Landlock follows the resolved filesystem path, so a symbolic link to an allowed file can also be used to read it. The default policy denies reads from `/proc`, `/sys`, `/home`, `/etc/passwd`, and `/etc/group`.

| Path | Purpose |
| --- | --- |
| `/app` | Application code and dependencies |
| `/opt/venv` | Python virtual environment, if present |
| `/tmp` | Temporary files |
| `/usr/bin`, `/usr/sbin`, `/usr/local/bin`, `/usr/local/sbin` | Runtimes and standard commands |
| `/usr/lib`, `/usr/libexec`, `/usr/local/lib`, `/usr/local/libexec` | Shared libraries, standard libraries, and helper programs |
| `/usr/lib64` | Shared libraries in the Python image |
| `/usr/share`, `/usr/local/share` | Package data such as time zones, CA certificates, locales, and fonts |
| `/etc/ssl/certs`, `/etc/ssl/openssl.cnf` | TLS certificates and configuration |
| `/etc/pki/tls/cert.pem`, `/etc/pki/tls/certs`, `/etc/pki/tls/openssl.cnf`, `/etc/pki/tls/openssl.d` | Vendor CA store and TLS configuration in the Python image |
| `/etc/ld.so.cache`, `/etc/nsswitch.conf`, `/etc/resolv.conf`, `/etc/hosts`, `/etc/gai.conf`, `/etc/host.conf`, `/etc/localtime` | Dynamic linking, name resolution, and local time |
| `/etc/mime.types`, `/etc/services`, `/etc/protocols` | MIME types, service names, and protocol numbers |
| `/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/random` | Basic devices |

## Launcher components for other images

Use the runtime images above when they fit. For an existing Linux image with a dynamically linked glibc executable, copy the launcher, preload library and license from the same platform's component image. This artifact has no OS or default command. It supports native `linux/amd64` and `linux/arm64`. The publication check uses Debian Bookworm with CPython on both platforms. Test other glibc versions and operating systems in the final application image.

Resolve the tag `ghcr.io/ymuichiro/hardened-container-components:sha-<full-commit>` with `docker buildx imagetools inspect`. Pin the **index** digest to select the right CPU during each build. This example uses the [verified build from 7e924fc](https://github.com/ymuichiro/hardened-container-base-images/actions/runs/53168286663). Keep the existing runtime stage, application files and non-root user.

```dockerfile
FROM ghcr.io/ymuichiro/hardened-container-components@sha256:73155e4d621140492264da8baadb1ca9a99d78801eb829b56bb409df82f6527e AS hardening
FROM python:3.13-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7
COPY --from=hardening / /
WORKDIR /app
COPY server.py ./
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/hardened-launch", "/usr/local/bin/python3"]
CMD ["/app/server.py"]
```

- The component accepts matching real, effective and saved IDs with a nonzero UID and GID. Keep the same capability restrictions. Use the absolute path to your glibc executable. Check orchestrator overrides and maintenance commands separately.
- The table above applies, including the vendor library and CA paths if present. The component does not require `/app`. Add only required paths to `/etc/hardened/allow-read.conf`. A literal path must exist. Use `optional:/absolute/path` for an optional mount. Component-only lines such as `env:MODEL_DIR` grant a single path from a trusted deployment variable. Unset, empty or missing paths are skipped. Paths resolve at startup relative to the working directory. Do not grant the filesystem root or procfs, or use request data to configure grants.
- Confirm mounts, startup and normal operations with synthetic data. A successful startup alone does not prove isolation. Check the same launch path for denied reads of `/proc/self/environ` and `/proc/self/mem`. Check for a Landlock warning and verify the native deployment separately from emulation. On Docker Desktop, explicitly list required host mounts even under allowed directories. If the component confirms that Landlock prevents opening an otherwise readable, explicitly allowed fakeowner mount, it warns once and continues without the **entire** Landlock read policy for that launch. Other startup protections still apply. Use a Docker-managed Linux volume for enforcement.
- Build locally with `docker build -f Dockerfile.base --target components -t local-components:test .` and run `bash scripts/verify-components.sh local-components:test` on Linux with Landlock ABI 3 or later. The manual **Publish launcher components** workflow verifies each architecture before assembling the commit-tagged index. It leaves Python and Node.js tags unchanged.

## Quick start

### 1. Prepare the base image

Once the GitHub Container Registry (GHCR) packages are public, you can use the `FROM` lines in the next step as written. To publish to your own Azure Container Registry (ACR), sign in to ACR, replace `<acr-login-server>` with its actual login server, and run these commands from the repository root.

```bash
registry='<acr-login-server>'

# Build the Python runtime and push it to ACR
docker buildx bake --set "python.tags=${registry}/secure-runtime-python:latest" --push python

# Build the Node.js runtime and push it to ACR
docker buildx bake --set "node.tags=${registry}/secure-runtime-node:latest" --push node
```

The Bake targets set `linux/amd64` for you. On an ARM machine such as an Apple Silicon Mac, use a builder that supports `linux/amd64`. Bake resolves the `base` target internally, so only the runtime images need to be pushed.

For a local build, run `docker buildx bake --load`. On a Linux amd64 host that meets the requirements above, use the following commands to check that each runtime starts and prints its version.

```bash
docker run --rm hardening:python /usr/bin/python3 --version
docker run --rm hardening:node --version
```

### 2. Build a derived application image

Use your registered base image to build the application image. Specify `--platform linux/amd64` when building the derived image. If you use ACR, replace `FROM` with the image you pushed in step 1. For production, pin the base image you tested by its digest (`@sha256:...`).

#### Python

```dockerfile
FROM ghcr.io/ymuichiro/secure-runtime-base-images-for-azure-app-service-python:latest

COPY --chown=0:10001 --chmod=0440 main.py /app/main.py
CMD ["/usr/bin/python3", "/app/main.py"]
```

If you install a virtual environment in `/opt/venv`, set the executable in `CMD` to `/opt/venv/bin/python3`. Keep application code and dependencies owned by root, with read access for the runtime user and no write access.

#### Node.js

```dockerfile
FROM ghcr.io/ymuichiro/secure-runtime-base-images-for-azure-app-service-node:latest

COPY --chown=0:10001 --chmod=0440 main.cjs /app/main.cjs
CMD ["/app/main.cjs"]
```

The inherited `ENTRYPOINT` starts `node --disable-sigusr1` through the launcher. Set `CMD` to the script path followed by any arguments the script needs.

#### Add read access for application files

A derived image can add read permissions for files or directories it needs. Add an `allow-read.conf` file to the Docker build context and copy it into the derived image.

```dockerfile
COPY --chown=0:0 --chmod=0444 allow-read.conf /etc/hardened/allow-read.conf
```

List one path per line. Use absolute paths to make the intended locations clear. Blank lines and lines that start with `#` are allowed.

```text
/opt/myapp/models
/etc/opt/myapp/runtime.toml
```

A directory entry permits reads throughout that directory, subject to normal OS permissions. The derived-image developer is responsible for the paths they grant. Adding a path can expose files that the default policy protects. If the launcher cannot open or register a listed path, it reports the error to standard error and exits with code `78`. Images without entries use the default policy.

### 3. Configure Azure App Service

Push the application image to your registry and select it in Azure App Service (Classic Linux custom containers). For a private registry, configure App Service with permission to pull the image.

- **Leave Startup Command blank**
  App Service uses the image's `ENTRYPOINT` and `CMD`.
- **Configure the port and health check**
  If the application listens on a port other than 80, set `WEBSITES_PORT` to that port in Azure. If you enable Health Check, point it at the HTTP path provided by the application. [Configure a custom container in Azure App Service](https://learn.microsoft.com/en-us/azure/app-service/configure-custom-container#configure-port-number)

## Important operating rules

- **Keep the inherited `ENTRYPOINT`**
  Keep the launcher that initializes the protections. Leave `ENTRYPOINT` in the base image and set `CMD` in the derived image.
- **Keep the runtime user**
  If you switch to `USER 0:0` to install packages at build time, restore `USER 10001:10001` before the end of the Dockerfile.
- **Start a dynamically linked glibc executable**
  Use a compatible executable such as a runtime supplied in the image. Avoid shell-script wrappers, statically linked binaries, and musl-based binaries as startup targets.
- **Keep secret files out of allowed paths**
  The application can read paths such as `/app` and `/tmp`. Keep secret files and secret mounts out of them. Supply application secrets through Azure App Service application settings as environment variables.
- **Keep temporary file renames in the same directory**
  Landlock restricts `rename` and hard-link creation between directories. These operations can fail with errors such as `EXDEV`. [Linux kernel documentation for Landlock](https://docs.kernel.org/userspace-api/landlock.html)

## Verify startup after deployment

Successful protection checks are silent. When first deploying to an environment, use the application logs and its HTTP health endpoint to confirm startup. If a protection check fails, look for a `[hardening] FAIL` entry in the container logs.

## Security precautions

- **Keep credentials and tokens out of startup arguments**
  Values passed to `docker run`, Dockerfile `CMD`, or Azure Startup Command can appear in container configuration or process information. Supply secrets through application settings as environment variables.
- **Keep build secrets out of the image**
  Credentials, API keys, and private keys supplied through `ARG`, `ENV`, or `COPY` can remain in image metadata or layers. Use BuildKit secret mounts for secrets needed during the build and keep them out of the final image. [BuildKit secret mounts](https://docs.docker.com/build/building/secrets/)
- **Keep secrets out of logs and errors**
  Do not include environment variables or tokens in application logs, exceptions, debug output, or HTTP responses.
- **Remove diagnostic tools and temporary files from production images**
  Remove tools added during troubleshooting, and keep temporary configuration files and credentials out of allowed paths such as `/app` and `/tmp`.

## Publish to GHCR

1. Build the release candidates with `docker buildx bake --no-cache --load` and scan each image with Docker Scout. For example, run `docker scout cves --only-severity critical,high local://hardening:python` to check the Python image.
2. On a compatible Linux amd64 host, run `bash scripts/verify-runtime-images.sh hardening:python hardening:node` against those local images and record the commit and results. On a Mac without a compatible Linux amd64 runtime, record the startup gate as pending.
3. To publish the verified commit, push a release tag such as `v1.2.3`. **Build and publish runtime images** builds that commit, runs the same startup checks and publishes `sha-<commit SHA>` and `latest`. For manual publication, dispatch the workflow from `main`.
4. After the first push, set both packages to Public in GitHub Packages. [GitHub package visibility](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility)
5. From a Docker environment without GHCR credentials, verify that both images can be fetched with `docker pull --platform linux/amd64`.

[Dependabot](.github/dependabot.yaml) checks Dockerfile base images and GitHub Actions dependencies weekly. The Node publication build fetches fresh Debian packages. Review and update the Amazon Linux release and image digest together for Python. The Python build installs a local Expat RPM from the pinned upstream release and the merged fixes listed in [the RPM spec](packaging/expat/expat.spec). Once AWS publishes a signed Expat RPM covering those fixes, update the pinned Amazon Linux release and image digest, remove the local RPM build, and rerun the image checks. The base images and build inputs are public. Review the Dockerfile frontend and BuildKit builder digests when updating the build tools. Node.js updates require a new upstream image digest.

## License

[MIT License](LICENSE)
