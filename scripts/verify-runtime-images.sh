#!/usr/bin/env bash
set -euo pipefail

if [[ "$#" -ne 2 ]]; then
  printf 'Usage: %s PYTHON_IMAGE NODE_IMAGE\n' "$0" >&2
  exit 2
fi

python_image="$1"
node_image="$2"
run_options=(--rm --network none --cap-drop ALL --security-opt no-new-privileges)

check_startup() {
  local output
  if ! output="$(docker run "$@" 2>&1)" || [[ "$output" != 'startup verified' ]]; then
    printf '%s\n' "$output" >&2
    return 1
  fi
}

# procfs files are owned by root after the preload disables dumpability.
python_check='import mimetypes
import os
import socket
import ssl
import xml.etree.ElementTree as ET

assert os.stat("/proc/self/environ").st_uid == 0
assert os.listdir("/usr/share")
assert mimetypes.guess_file_type("/app/example.txt")[0] == "text/plain"
assert socket.getservbyname("https", "tcp") == 443
assert socket.getprotobyname("tcp") == 6
assert ssl.create_default_context().cert_store_stats()["x509_ca"] > 0
assert ET.fromstring("<release>verified</release>").text == "verified"
for path in ("/etc/passwd", "/etc/group", "/proc/self/status",
             "/proc/self/environ", "/proc/self/mem"):
    try:
        with open(path, "rb"):
            raise AssertionError(f"read access should be denied for {path}")
    except PermissionError:
        pass
print("startup verified")'
node_check='const assert = require("node:assert/strict");
const fs = require("node:fs");
assert.equal(fs.statSync("/proc/self/environ").uid, 0);
console.log("startup verified");'
check_startup "${run_options[@]}" "$python_image" /usr/bin/python3 -c "$python_check"
check_startup "${run_options[@]}" "$node_image" -e "$node_check"

# Recreate a nonzero inheritable set with empty effective and permitted sets.
check_startup "${run_options[@]}" \
  --user 0:0 --entrypoint /usr/bin/setpriv \
  --cap-add SETUID --cap-add SETGID --cap-add SETPCAP --cap-add NET_BIND_SERVICE \
  "$python_image" --reuid=10001 --regid=10001 --clear-groups --inh-caps=+net_bind_service \
  /usr/local/bin/hardened-launch /usr/bin/python3 -c "$python_check"

# Capture stderr when the launcher rejects the runtime user.
failure_status=0
failure_output="$(docker run "${run_options[@]}" --user 0:0 \
  "$python_image" /usr/bin/python3 --version 2>&1 >/dev/null)" || failure_status=$?
expected_failure='[hardening] FAIL: non-root UID/GID 10001 and zero usable capabilities required'
if [[ "$failure_status" != 78 || "$failure_output" != "$expected_failure" ]]; then
  printf 'Unexpected startup failure (exit %s): %s\n' "$failure_status" "$failure_output" >&2
  exit 1
fi

# Exercise policy configuration through the same COPY instruction used by derived images.
fixture_dir="$(mktemp -d)"
fixture_image="runtime-read-policy-check:$$-$RANDOM"
fixture_targets=(allowed override missing)
cleanup_fixtures() {
  local target
  for target in "${fixture_targets[@]}" base; do
    docker image rm "${fixture_image}-$target" >/dev/null 2>&1 || true
  done
  rm -rf -- "$fixture_dir"
}
trap cleanup_fixtures EXIT

cat > "$fixture_dir/allowed.conf" <<'POLICY'
# Grant access to the models directory and one application configuration file.

/opt/policy-check/models-link
/etc/opt/policy-check/config.toml
POLICY
printf '%s\r\n' '/etc/passwd' '/etc/group' '/proc' > "$fixture_dir/override.conf"
printf '%s\n' '/opt/policy-check/missing' > "$fixture_dir/missing.conf"

cat > "$fixture_dir/Dockerfile" <<'DOCKERFILE'
ARG BASE_IMAGE
FROM ${BASE_IMAGE} AS fixtures
USER 0:0
RUN mkdir -p /opt/policy-check/models /etc/opt/policy-check /etc/pki/tls/private \
    && printf 'model\n' > /opt/policy-check/models/model.txt \
    && printf 'outside\n' > /opt/policy-check/outside.txt \
    && printf 'private\n' > /etc/pki/tls/private/unreadable.txt \
    && printf 'setting = true\n' > /etc/opt/policy-check/config.toml \
    && printf 'outside\n' > /etc/opt/policy-check/outside.toml \
    && ln -s models /opt/policy-check/models-link
USER 10001:10001

FROM fixtures AS allowed
COPY --chown=0:0 --chmod=0444 allowed.conf /etc/hardened/allow-read.conf

FROM fixtures AS override
COPY --chown=0:0 --chmod=0444 override.conf /etc/hardened/allow-read.conf

FROM fixtures AS missing
COPY --chown=0:0 --chmod=0444 missing.conf /etc/hardened/allow-read.conf
DOCKERFILE

docker image tag "$python_image" "${fixture_image}-base"
fixture_builder="$(docker context show)"
for target in "${fixture_targets[@]}"; do
  docker build --builder "$fixture_builder" --network none --quiet \
    --build-arg "BASE_IMAGE=${fixture_image}-base" --target "$target" \
    --tag "${fixture_image}-$target" "$fixture_dir" >/dev/null
done

policy_check='import ssl
import xml.etree.ElementTree as ET
from pathlib import Path

assert Path("/opt/policy-check/models/model.txt").read_text() == "model\n"
assert Path("/etc/opt/policy-check/config.toml").read_text() == "setting = true\n"
assert ssl.create_default_context().cert_store_stats()["x509_ca"] > 0
assert ET.fromstring("<release>verified</release>").text == "verified"
for path in ("/opt/policy-check/outside.txt", "/etc/opt/policy-check/outside.toml",
             "/etc/passwd", "/etc/group", "/etc/pki/tls/private/unreadable.txt"):
    try:
        Path(path).read_bytes()
    except PermissionError:
        pass
    else:
        raise AssertionError(f"read access should be denied for {path}")
print("startup verified")'
check_startup "${run_options[@]}" "${fixture_image}-allowed" /usr/bin/python3 -c "$policy_check"

override_check='import os

for path in ("/etc/passwd", "/etc/group", "/proc/self/status"):
    os.close(os.open(path, os.O_RDONLY))
print("startup verified")'
check_startup "${run_options[@]}" "${fixture_image}-override" /usr/bin/python3 -c "$override_check"

failure_status=0
failure_output="$(docker run "${run_options[@]}" "${fixture_image}-missing" \
  /usr/bin/python3 --version 2>&1 >/dev/null)" || failure_status=$?
if [[ "$failure_status" != 78 || "$failure_output" != '[hardening] FAIL:'* ]]; then
  printf 'Expected a missing path to fail on stderr (exit %s): %s\n' "$failure_status" "$failure_output" >&2
  exit 1
fi

# Inject ENOSYS to exercise both fallbacks on a current kernel.
enosys_profile() {
  printf '{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["%s"],"action":"SCMP_ACT_ERRNO","errnoRet":38}]}\n' "$1"
}
enosys_profile close_range > "$fixture_dir/no-close-range.json"
enosys_profile landlock_create_ruleset > "$fixture_dir/no-landlock.json"

fd_setup='import os
import sys

os.dup2(os.open("/dev/null", os.O_RDONLY), 42, inheritable=True)
launcher = "/usr/local/bin/hardened-launch"
os.execv(launcher, [launcher, "/usr/bin/python3", "-c", sys.argv[1]])'
fd_check='import errno
import os

try:
    os.fstat(42)
except OSError as error:
    assert error.errno == errno.EBADF
else:
    raise AssertionError("descriptor 42 was inherited")
'
check_startup "${run_options[@]}" --security-opt "seccomp=$fixture_dir/no-close-range.json" \
  --entrypoint /usr/bin/python3 "$python_image" -c "$fd_setup" "$fd_check$python_check"

unrestricted_check='import os

assert os.stat("/proc/self/environ").st_uid == 0
os.close(os.open("/opt/policy-check/outside.txt", os.O_RDONLY))
print("startup verified")'
warning='[hardening] WARN: Landlock ABI 3 unavailable; file read restrictions disabled'
if ! output="$(docker run "${run_options[@]}" --security-opt "seccomp=$fixture_dir/no-landlock.json" \
  "${fixture_image}-allowed" /usr/bin/python3 -c "$unrestricted_check" 2>"$fixture_dir/landlock.stderr")" ||
  [[ -s "$fixture_dir/landlock.stderr" || "$output" != "$warning"$'\nstartup verified' ]]; then
  printf 'Expected startup with one Landlock warning on stdout: %s\n' "$output" >&2
  cat "$fixture_dir/landlock.stderr" >&2
  exit 1
fi
