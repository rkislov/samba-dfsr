#!/bin/bash
# Run as root inside a disposable alt:p11 container, with the source mounted
# at /src, an archive in /input and the output directory at /out.
set -euo pipefail
arch=$(rpm --eval '%_arch')
source_list=/tmp/samba-dfsr-p11.list
mkdir -p /tmp/samba-dfsr-empty
opts=(-o "Dir::Etc::sourcelist=$source_list" -o Dir::Etc::sourceparts=/tmp/samba-dfsr-empty
      -o Acquire::http::Timeout=25 -o Acquire::Retries=1)
readarray -t deps < <(sed -n 's/^BuildRequires: //p' /src/packaging/alt/samba-dfsr.spec | tr ' ' '\n' | sort -u)
ready=false
for mirror in http://mirror.yandex.ru/altlinux http://ftp.altlinux.org/pub/distributions/ALTLinux http://mirror.truenetwork.ru/altlinux; do
    printf 'rpm [p11] %s p11/branch/%s classic\nrpm [p11] %s p11/branch/noarch classic\n' "$mirror" "$arch" "$mirror" >"$source_list"
    if apt-get "${opts[@]}" update && apt-get "${opts[@]}" install -y rpm-build ca-certificates which "${deps[@]}"; then
        ready=true
        break
    fi
done
"$ready" || { echo 'Unable to install ALT p11 build dependencies' >&2; exit 1; }
exec bash /src/packaging/alt/build-rpm.sh /input/samba-dfsr-4.25.2.tar.gz /src/packaging/alt/samba-dfsr.spec /out
