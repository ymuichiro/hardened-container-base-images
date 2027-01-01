#!/bin/sh
set -eu

mkdir /out
set -- -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=3 -fstack-protector-strong \
    -Wl,-z,relro,-z,now,-z,noexecstack "$@"
gcc "$@" -static-pie -o /out/launcher hardening.c
gcc "$@" -fPIC -shared -DBUILD_PRELOAD -o /out/hardening.so hardening.c
