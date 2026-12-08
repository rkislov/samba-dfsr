#!/bin/bash
# Run in an ALT p11 build environment with the spec's BuildRequires installed.
set -euo pipefail
if (( $# != 3 )); then
    echo "Usage: $0 SOURCE_TAR SPEC OUTPUT_DIRECTORY" >&2
    exit 2
fi
spec=$(realpath "$2")
out=$(mkdir -p "$3" && realpath "$3")
if (( EUID == 0 )); then
    id dfsrbuild >/dev/null 2>&1 || useradd -m -s /bin/bash dfsrbuild
    work=$(mktemp -d /var/tmp/dfsr-rpm.XXXXXXXX)
    chown dfsrbuild "$work"
    trap 'rm -rf -- "$work"' EXIT
    install -m644 "$1" "$work/source.tar.gz"
    install -m644 "$spec" "$work/samba-dfsr.spec"
    runuser -u dfsrbuild -- bash "$0" "$work/source.tar.gz" "$work/samba-dfsr.spec" "$work/results"
    cp "$work"/results/*.rpm "$out/"
    exit 0
fi
bash "$(dirname -- "$0")/test-relocate-rpaths.sh"
bash "$(dirname -- "$0")/test-private-python-requires.sh"
top=$(rpm --eval '%_topdir')
source_dir=$(rpm --eval '%_sourcedir')
mkdir -p "$source_dir"
install -m644 "$1" "$source_dir/samba-dfsr-4.25.2.tar.gz"
rpmbuild -ba --define "_smp_mflags -j${JOBS:-4}" "$spec"
find "$top/RPMS" "$top/SRPMS" -name 'samba-dfsr-*.rpm' -exec cp -t "$out" {} +
