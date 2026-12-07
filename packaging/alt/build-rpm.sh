#!/bin/bash
# Run in an ALT p11 build environment with the spec's BuildRequires installed.
set -euo pipefail
if (( $# != 3 )); then
    echo "Usage: $0 SOURCE_TAR SPEC OUTPUT_DIRECTORY" >&2
    exit 2
fi
spec=$(realpath "$2")
out=$(mkdir -p "$3" && realpath "$3")
top=$(rpm --eval '%_topdir')
source_dir=$(rpm --eval '%_sourcedir')
mkdir -p "$source_dir"
install -m644 "$1" "$source_dir/samba-dfsr-4.25.2.tar.gz"
rpmbuild -ba --define "_smp_mflags -j${JOBS:-4}" "$spec"
find "$top/RPMS" "$top/SRPMS" -name 'samba-dfsr-*.rpm' -exec cp -t "$out" {} +
