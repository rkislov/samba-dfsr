#!/bin/bash
set -euo pipefail
arch=$(rpm --eval '%_arch')
sed -i 's|http://ftp.altlinux.org/pub/distributions/ALTLinux|http://mirror.yandex.ru/altlinux|g' /etc/apt/sources.list.d/*.list
apt-get update
apt-get install -y /out/samba-dfsr-4.*."$arch".rpm /out/samba-dfsr-tools-4.*."$arch".rpm
/opt/samba-dfsr/sbin/samba -V
samba-tool-dfsr domain dfsr sync --help
/opt/samba-dfsr/bin/samba-tool domain dfsr sync --help
