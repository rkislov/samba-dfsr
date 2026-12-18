Name: samba-dfsr
Version: 4.25.2
Release: alt1.dfsr5

Summary: Samba AD DC with experimental MS-FRS2 file replication
License: GPL-3.0-or-later
Group: System/Servers
Url: https://github.com/rkislov/samba-dfsr
Source: %name-%version.tar.gz
ExclusiveArch: x86_64 aarch64
BuildRequires: gcc gcc-c++ make pkg-config bison flex perl-Parse-Yapp perl-JSON perl-Pod-Parser
BuildRequires: binutils cpio patchelf
BuildRequires: rpm-build-python3 python3-dev python3-module-markdown python3-module-dns
BuildRequires: libgnutls-devel libreadline-devel liblmdb-devel libldap-devel libpopt-devel
BuildRequires: libacl-devel libattr-devel libarchive-devel libicu-devel libjansson-devel
BuildRequires: libtirpc-devel libtasn1-devel libcap-devel libblkid-devel libbsd-devel
BuildRequires: liburing-devel libutf8proc-devel libsqlite3-devel libkeyutils-devel libcrypt-devel
BuildRequires: python3-module-cryptography rpcgen libsystemd-devel zlib-devel libxslt
BuildRequires: python3-module-setuptools gpgme2-devel python3-module-gpg
Requires: python3-module-dns python3-module-cryptography
Requires: python3-modules-sqlite3

%define dfsroot /opt/samba-dfsr
# These modules are imported through the fork's own site-packages, not the
# system Python path. The tools RPM requires the exact package containing them.
%define __find_requires_filter /usr/bin/python3 "%_builddir/%name-%version/packaging/alt/filter-private-python-requires.py" "%buildroot%dfsroot/lib/python3/site-packages"

%description
Samba 4.25.2 with the experimental DFS-R RPC endpoint, journal and receiver.
This build has a separate installation prefix, configuration and private database.

%package tools
Summary: Samba management commands for the DFS-R build
Group: System/Servers
Requires: %name = %version-%release

%description tools
The matching samba-tool, including domain dfsr sync for scheduled or one-shot
replication. samba-tool-dfsr selects this build when system Samba is also installed.

%prep
%setup -q

%build
export CFLAGS="%optflags"
./configure --prefix=%dfsroot --without-pam --disable-cups --disable-iprint \
    --disable-glusterfs --disable-cephfs --without-systemd --without-quotas \
    --without-regedit --without-gettext --with-shared-modules='!vfs_snapper'
%make_build

%install
make install DESTDIR=%buildroot
# Rewrite only the fork library search paths before the stock ALT ELF checks.
python3 packaging/alt/relocate-rpaths.py %buildroot %dfsroot
mkdir -p %buildroot%_bindir %buildroot%_unitdir
ln -s %dfsroot/bin/samba-tool %buildroot%_bindir/samba-tool-dfsr
install -m644 packaging/alt/samba-dfsr-dc.service packaging/alt/samba-dfsr-pull.service %buildroot%_unitdir/
# Package only runtime files generated for this prefix. The distro supplies
# development headers and pkg-config files for its own Samba packages.
rm -rf %buildroot%dfsroot/include %buildroot%dfsroot/lib/pkgconfig %buildroot%dfsroot/lib64/pkgconfig

%files
%doc COPYING source4/rpc_server/frstrans/README.md
%dfsroot
%exclude %dfsroot/bin/samba-tool
%_unitdir/samba-dfsr-dc.service

%files tools
%dfsroot/bin/samba-tool
%_bindir/samba-tool-dfsr
%_unitdir/samba-dfsr-pull.service

%changelog
* Mon Dec 07 2026 Roman Kislov <roman@kislovs.ru> 4.25.2-alt1.dfsr1
- Package Samba DFS-R and its matching administrator command for ALT p11.
