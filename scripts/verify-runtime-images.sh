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
for path in ("/etc/passwd", "/etc/group"):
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
