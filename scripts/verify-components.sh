#!/usr/bin/env bash
# Run on native Linux with Landlock enabled. Only synthetic data is used.
set -euo pipefail
if [[ $# != 1 ]]; then
  echo "Usage: $0 LOCAL_COMPONENT_IMAGE" >&2
  exit 2
fi

fixture="$(mktemp -d)"
image="component-smoke:$$-$RANDOM"
cleanup() {
  docker image rm "$image" >/dev/null 2>&1 || true
  rm -rf -- "$fixture"
}
trap cleanup EXIT

cat > "$fixture/Dockerfile" <<'DOCKER'
ARG COMPONENT=scratch
FROM ${COMPONENT} AS hardening
FROM python:3.13-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7
COPY --from=hardening / /
RUN mkdir -p /etc/hardened /opt/fixture \
    && printf 'static' > /opt/fixture/config \
    && printf 'selected' > /opt/fixture/selected \
    && printf 'other' > /opt/fixture/private \
    && printf '%s\n' /opt/fixture/config env:FIXTURE_PATH env:OPTIONAL_FILE optional:/opt/fixture/absent > /etc/hardened/allow-read.conf
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/hardened-launch", "/usr/local/bin/python3"]
DOCKER
docker build --network=none --build-arg "COMPONENT=$1" -t "$image" "$fixture"
run=(docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges)
check='import ctypes, os, resource
from pathlib import Path
libc = ctypes.CDLL(None)
assert libc.prctl(3, 0, 0, 0, 0) == 0  # PR_GET_DUMPABLE
assert libc.prctl(39, 0, 0, 0, 0) == 1  # PR_GET_NO_NEW_PRIVS
assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
assert os.getuid() == os.getgid() == int(os.environ["FIXTURE_UID"])
assert Path("/usr/share/doc/secure-runtime-base-images/LICENSE").read_bytes()
assert Path("/opt/fixture/config").read_text() == "static"
assert Path(os.environ["FIXTURE_PATH"]).read_text() == "selected"
for name in ("/opt/fixture/private", "/etc/passwd", "/proc/self/status",
             "/proc/self/environ", "/proc/self/mem"):
    try:
        os.close(os.open(name, os.O_RDONLY))
    except PermissionError:
        continue
    raise AssertionError(f"unexpected read access to {name}")
print("read policy and runtime protections verified")'
for uid in 65532 10001; do
  "${run[@]}" --user "$uid:$uid" -e "FIXTURE_UID=$uid" \
    -e FIXTURE_PATH=/opt/fixture/selected -e OPTIONAL_FILE=/opt/fixture/missing \
    "$image" -c "$check"
done

expect_rejection() {
  local status=0
  "${run[@]}" "$@" "$image" -V || status=$?
  [[ "$status" == 78 ]] || { echo "Expected launcher exit 78, got $status" >&2; exit 1; }
}
expect_rejection --user 0:0
expect_rejection -e FIXTURE_PATH=/
expect_rejection -e FIXTURE_PATH=/proc/self
