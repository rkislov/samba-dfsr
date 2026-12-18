#!/bin/bash
# Run only in a clean disposable ALT p11 container with the RPMs in /out.
set -euo pipefail
export LC_ALL=C
unset LD_LIBRARY_PATH LD_PRELOAD LD_AUDIT PYTHONPATH PYTHONHOME
export PYTHONNOUSERSITE=1
if rpm -q samba-dc >/dev/null 2>&1 || rpm -q samba-dfsr >/dev/null 2>&1; then
    echo 'Start this test in an image without either Samba DC package' >&2
    exit 1
fi
cd /
arch=$(rpm --eval '%_arch')
source /src/packaging/alt/p11-install.sh
shopt -s nullglob
server=(/out/samba-dfsr-4.*."$arch".rpm)
tools=(/out/samba-dfsr-tools-4.*."$arch".rpm)
if (( ${#server[@]} != 1 || ${#tools[@]} != 1 )); then
    echo "Expected exactly one server and one tools RPM for $arch" >&2
    exit 1
fi
p11_install "${server[@]}" "${tools[@]}"
# Verify SQLite comes from the RPM's runtime requirements, not a test setup package.
rpm -q python3-modules-sqlite3
python3 -I -c 'import sqlite3; assert sqlite3.connect(":memory:").execute("select 1").fetchone() == (1,)'
# The fork does not make Samba modules available on system Python's search path.
python3 -I -c 'from importlib.util import find_spec; assert find_spec("samba") is None'
prefix=/opt/samba-dfsr
test "$(readlink -f /usr/bin/samba-tool-dfsr)" = "$prefix/bin/samba-tool"
mapfile -t native < <(find "$prefix/lib" -type f -path '*/samba/_dfsr*.so')
if (( ${#native[@]} != 1 )); then
    echo 'Expected exactly one native DFS-R Python module' >&2
    exit 1
fi
# Use glibc's trace mode on these known, dynamically linked Samba binaries.
# The minimal p11 image does not ship the ldd wrapper.
trace_libraries() {
    local trace
    trace=$(LD_TRACE_LOADED_OBJECTS=1 "$1") || return
    if ! grep -Fq 'libc.so.6 => /' <<< "$trace" || grep -Fq 'not found' <<< "$trace"; then
        printf 'Library trace failed for %s:\n%s\n' "$1" "$trace" >&2
        return 1
    fi
    printf '%s\n' "$trace"
}
probe_fork() {
    "$prefix/sbin/samba" -V
    local entry help option
    for entry in /usr/bin/samba-tool-dfsr "$prefix/bin/samba-tool"; do
        help=$("$entry" domain dfsr sync --help)
        for option in --state-file --interval --retry-min --retry-max; do
            grep -qF -- "$option" <<< "$help"
        done
    done
    PYTHONPATH="$(dirname "$(dirname "${native[0]}")")" python3 - "${native[0]}" <<'PY'
from pathlib import Path
import sys
import ldb
from samba import _dfsr, key_credential_link

assert Path(_dfsr.__file__).resolve() == Path(sys.argv[1]).resolve(), _dfsr.__file__
assert callable(_dfsr.receive)
assert Path(key_credential_link.__file__).resolve().is_relative_to(Path(sys.argv[1]).parent.resolve())
assert Path(ldb.__file__).resolve().is_relative_to(Path(sys.argv[1]).parent.parent.resolve())
PY
    local libs
    libs=$(trace_libraries "$prefix/sbin/samba")
    grep -Fq "$prefix/" <<< "$libs"
}
probe_fork
# Co-install the distribution DC as a separate library set; do not start a domain service.
p11_install samba-dc
stock="$(rpm --eval '%_libdir')/samba-dc/sbin/samba"
test "$(rpm -qf --qf '%{NAME}' "$stock")" = samba-dc
"$stock" -V
libs=$(trace_libraries "$stock")
if grep -Fq "$prefix/" <<< "$libs"; then
    printf '%s\n' "$libs" >&2
    exit 1
fi
probe_fork
echo 'PASS: both fork entry points and native DFS-R load with and without stock Samba.'
