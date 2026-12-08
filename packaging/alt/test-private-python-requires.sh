#!/bin/bash
# Exercise ALT's real automatically generated metadata with two fork RPMs.
set -euo pipefail
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/rpm"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}
cat > "$work/rpm/SPECS/private-python.spec" <<'SPEC'
Name: samba-dfsr-private-python-fixture
Version: 1
Release: alt1
Summary: Private Python dependency test
License: MIT
Group: System/Servers
BuildArch: noarch
%define prefix /opt/samba-dfsr-fixture
%if %{with private_filter}
%define __find_requires_filter /usr/bin/python3 "%{fixture_script}" "%buildroot%prefix/lib/python3/site-packages"
%endif

%description
Build-only private Python dependency regression fixture.

%package tools
Summary: Private Python dependency test launcher
Group: System/Servers
Requires: %name = %version-%release

%description tools
A launcher importing the package-local module.

%install
p=%buildroot%prefix
mkdir -p "$p"/bin "$p"/lib/python3/site-packages/samba
touch "$p"/lib/python3/site-packages/samba/__init__.py
echo 'import dns.name' > "$p"/lib/python3/site-packages/samba/key_credential_link.py
cat > "$p"/bin/samba-tool-fixture <<'PY'
#!/usr/bin/python3
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib/python3/site-packages"))
import samba.key_credential_link
import dns.name
assert samba.key_credential_link.dns.name.from_text("example.org") is not None
PY
chmod +x "$p"/bin/samba-tool-fixture

%files
%prefix/lib

%files tools
%prefix/bin/samba-tool-fixture
SPEC
build() {
    rpmbuild -bb --define "_topdir $work/rpm" \
        --define "fixture_script $script_dir/filter-private-python-requires.py" \
        "$@" "$work/rpm/SPECS/private-python.spec"
}
do_build() {
    if ! build "$@" >"$work/build.log" 2>&1; then
        cat "$work/build.log" >&2
        exit 1
    fi
}
rpms="$work/rpm/RPMS/noarch"
server="$rpms/samba-dfsr-private-python-fixture-1-alt1.noarch.rpm"
tools="$rpms/samba-dfsr-private-python-fixture-tools-1-alt1.noarch.rpm"
do_build --without private_filter
rpm -qpR "$tools" | grep -q '^python3(samba\.key_credential_link)'
do_build --with private_filter
if rpm -qpR "$server" "$tools" | grep '^python3(samba'; then
    echo 'Found a package-local dependency wrongly advertised as system-wide' >&2
    exit 1
fi
rpm -qpR "$tools" | grep -qx 'samba-dfsr-private-python-fixture = 1-alt1'
rpm -qpR "$tools" | grep -q '^python3(dns'
if rpm -qp --provides "$server" "$tools" | grep '^python3(samba'; then
    echo 'Found an unexpected system Python capability' >&2
    exit 1
fi
mkdir "$work/installed"
(
    cd "$work/installed"
    rpm2cpio "$server" | cpio -idm --quiet
    rpm2cpio "$tools" | cpio -idm --quiet
    env -u PYTHONPATH -u PYTHONHOME PYTHONNOUSERSITE=1 ./opt/samba-dfsr-fixture/bin/samba-tool-fixture
)
printf '%s\n' 'python3(samba.missing) < 0' 'python3(samba.key_credential_link) >= 1' 'python3(dns.name) < 0' >"$work/retain"
{ cat "$work/retain"; echo 'python3(samba.key_credential_link) < 0'; } |
    python3 "$script_dir/filter-private-python-requires.py" \
        "$work/installed/opt/samba-dfsr-fixture/lib/python3/site-packages" |
    diff -u "$work/retain" -
echo 'PASS: ALT RPM metadata retains external, unresolved and versioned dependencies.'
