#!/bin/bash
# Shared APT setup for disposable ALT p11 build and test containers.
p11_install() (
    set -euo pipefail
    local arch mirror temp
    arch=$(rpm --eval '%_arch')
    temp=$(mktemp -d)
    trap 'rm -rf -- "$temp"' EXIT
    mkdir "$temp/empty"
    local -a opts=(-o "Dir::Etc::sourcelist=$temp/p11.list"
                  -o "Dir::Etc::sourceparts=$temp/empty"
                  -o Acquire::http::Timeout=25 -o Acquire::Retries=1)
    # The minimal image has no CA bundle. Use signed ALT repository metadata
    # without weakening APT signature checks. Yandex HTTP serves indexes but
    # refuses some RPM payloads, so do not select a mirror based on update alone.
    for mirror in http://ftp.altlinux.org/pub/distributions/ALTLinux http://mirror.truenetwork.ru/altlinux; do
        printf 'rpm [p11] %s p11/branch/%s classic\nrpm [p11] %s p11/branch/noarch classic\n' \
            "$mirror" "$arch" "$mirror" >"$temp/p11.list"
        if apt-get "${opts[@]}" update && apt-get "${opts[@]}" --download-only install -y "$@"; then
            # Do not retry an installation or a package script on another mirror.
            apt-get "${opts[@]}" --no-download install -y "$@"
            exit $?
        fi
        printf 'ALT p11 download failed via %s; trying the next mirror if available\n' "$mirror" >&2
    done
    echo 'Unable to download ALT p11 packages from configured mirrors' >&2
    exit 1
)
