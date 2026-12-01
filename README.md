<p align="center">
  <img src="docs/assets/repository-icon.png" width="112" height="112" alt="">
</p>

<h1 align="center">Secure Runtime Base Images</h1>

<p align="center">Hardened Python and Node.js containers for Azure App Service</p>

<p align="center">
  <a href="#requirements"><img src="docs/assets/platform.png" height="24" alt="Platform: Linux amd64"></a>
  <a href="#images"><img src="docs/assets/runtimes.png" height="24" alt="Runtimes: Python and Node.js"></a>
  <a href="#use-an-image-from-ghcr"><img src="docs/assets/registry.png" height="24" alt="Registry: GHCR"></a>
  <a href="LICENSE"><img src="docs/assets/license.png" height="24" alt="Project license: MIT"></a>
</p>

<p align="center"><a href="docs/README.md.ja">日本語</a></p>

## Protection

The launcher uses Linux kernel controls to limit what an application can expose through an arbitrary file-read vulnerability, such as path traversal.

- **File reads and directory listings.** Landlock restricts both to the paths listed below.
- **Environment variables and process memory.** The launcher and its shared library check that reads from `/proc/self/environ` and `/proc/self/mem` are denied. The library sets the running process's dumpable flag to zero.
- **Least privilege.** The runtimes execute as UID and GID `10001` with no usable Linux capabilities. The launcher sets `no_new_privs` to prevent privilege gains.
- **Startup checks.** The launcher exits with code `78` if it cannot set up Landlock or resolve the shared library. When the library runs in the Python or Node.js process, it verifies the dumpable flag and the procfs restrictions.

Application-level code execution, direct access through environment-variable APIs, and denial of service require separate controls. Standard Linux file permissions govern writes and deletions.

## Requirements

Use a Linux amd64 host that permits Landlock ABI 3 or later and an executable that uses the image's glibc. Keep the inherited `ENTRYPOINT` and non-root user in derived images, and control the executable, environment, and mounts through deployment configuration.

The launcher checks shared-library resolution before execution. To confirm the shared library applied the protection in the runtime process, look for `[hardening] OK: Dumpable=0, procfs denied` in the startup log.

## Images

The images include Debian 13 Slim, a non-root user, and the [launcher and shared library](security/hardening.c). Add your application and its dependencies in the derived image.

| Bake target | Contents |
| --- | --- |
| `base` | Shared Debian base and protection layer |
| `python` | Shared base and the Debian Python runtime |
| `node` | Shared base and the Node.js runtime |

### Allowed read paths

Keep secret files outside these paths. The application can read files underneath allowed directories.

| Path | Purpose |
| --- | --- |
| `/app` | Application code and dependencies |
| `/opt/venv` | Optional Python virtual environment |
| `/tmp` | Temporary files |
| `/usr/bin`, `/usr/local/bin` | Runtimes and standard commands |
| `/usr/lib`, `/usr/local/lib` | Shared and standard libraries |
| `/usr/share/zoneinfo`, `/usr/share/ca-certificates`, `/usr/share/locale` | Time zones, CA certificates, and locale data |
| `/etc/ssl/certs`, `/etc/ssl/openssl.cnf` | TLS certificates and configuration |
| `/etc/ld.so.cache`, `/etc/nsswitch.conf`, `/etc/resolv.conf`, `/etc/hosts`, `/etc/gai.conf`, `/etc/host.conf`, `/etc/localtime` | Dynamic linking, name resolution, and local time |
| `/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/random` | Basic devices |

## Quick start

### Use an image from GHCR

Once the GHCR packages are public, use one of these Dockerfiles to build a derived image. For deployments, pin the image you tested by replacing `:latest` with its `@sha256:…` digest.

**Python**

```dockerfile
FROM ghcr.io/ymuichiro/secure-runtime-base-images-for-azure-app-service-python:latest
COPY --chown=0:10001 --chmod=0440 app.py /app/app.py
CMD ["/usr/bin/python3", "/app/app.py"]
```

**Node.js**

```dockerfile
FROM ghcr.io/ymuichiro/secure-runtime-base-images-for-azure-app-service-node:latest
COPY --chown=0:10001 --chmod=0440 app.js /app/app.js
CMD ["/app/app.js"]
```

### Build locally

Docker Buildx Bake builds both `linux/amd64` images from the shared base. Run the startup checks on a Linux host with the target architecture.

```bash
docker buildx bake --load
docker run --rm hardening:python /usr/bin/python3 --version
docker run --rm hardening:node --version
```

## Publish to GHCR

1. Build and scan the candidates with `docker buildx bake --no-cache --load` and Docker Scout. For example, run `docker scout cves --only-severity critical,high local://hardening:python`.
2. Review the scan results, then run **Build and publish runtime images** from `main` in GitHub Actions. It publishes both runtime images with `sha-<commit SHA>` and `latest` tags after the Dockerfile build checks and startup checks pass. The shared base is an internal build target.
3. After the first push, set both packages to Public in GitHub Packages. [GitHub package visibility](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility)
4. Verify that both images can be pulled with `docker pull --platform linux/amd64` from a Docker environment without GHCR credentials.

[Dependabot](.github/dependabot.yaml) checks the Dockerfile base images and GitHub Actions dependencies weekly. Each publication build fetches fresh Debian packages. Review the Dockerfile frontend and BuildKit builder digests separately when updating the build tools. Node.js updates require a new upstream image digest.
