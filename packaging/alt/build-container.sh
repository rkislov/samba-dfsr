#!/bin/bash
# Run as root inside a disposable alt:p11 container, with the source mounted
# at /src, an archive in /input and the output directory at /out.
set -euo pipefail
source /src/packaging/alt/p11-install.sh
readarray -t deps < <(sed -n 's/^BuildRequires: //p' /src/packaging/alt/samba-dfsr.spec | tr ' ' '\n' | sort -u)
p11_install rpm-build ca-certificates which "${deps[@]}"
exec bash /src/packaging/alt/build-rpm.sh /input/samba-dfsr-4.25.2.tar.gz /src/packaging/alt/samba-dfsr.spec /out
