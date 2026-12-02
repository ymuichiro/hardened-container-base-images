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

assert os.stat("/proc/self/environ").st_uid == 0
assert os.listdir("/usr/share")
assert mimetypes.guess_file_type("/app/example.txt")[0] == "text/plain"
assert socket.getservbyname("https", "tcp") == 443
assert socket.getprotobyname("tcp") == 6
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
RUN mkdir -p /opt/policy-check/models /etc/opt/policy-check \
    && printf 'model\n' > /opt/policy-check/models/model.txt \
    && printf 'outside\n' > /opt/policy-check/outside.txt \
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

policy_check='from pathlib import Path

assert Path("/opt/policy-check/models/model.txt").read_text() == "model\n"
assert Path("/etc/opt/policy-check/config.toml").read_text() == "setting = true\n"
for path in ("/opt/policy-check/outside.txt", "/etc/opt/policy-check/outside.toml",
             "/etc/passwd", "/etc/group"):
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
