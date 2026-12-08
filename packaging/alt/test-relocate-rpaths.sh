#!/bin/bash
# Run in the disposable ALT p11 builder before compiling Samba.
set -euo pipefail
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
prefix=/opt/samba-dfsr
fixture="$work/tree$prefix"
mkdir -p "$fixture"/{bin,lib/private,lib/python-fixture/samba}
mkdir -p "$work/rpm"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}
printf 'int dfsr_rpath_value(void) { return 42; }\n' > "$work/lib.c"
printf 'int dfsr_rpath_value(void); int main(void) { return dfsr_rpath_value() == 42 ? 0 : 1; }\n' > "$work/main.c"
cat > "$work/module.c" <<'C'
#include <Python.h>
int dfsr_rpath_value(void);
static PyObject *value(PyObject *self, PyObject *args)
{
    return PyLong_FromLong(dfsr_rpath_value());
}
static PyMethodDef methods[] = {
    {"value", value, METH_NOARGS, NULL}, {NULL, NULL, 0, NULL}
};
static struct PyModuleDef module = {
    PyModuleDef_HEAD_INIT, "_rpath_fixture", NULL, -1, methods
};
PyMODINIT_FUNC PyInit__rpath_fixture(void) { return PyModule_Create(&module); }
C
gcc -shared -fPIC -Wl,-soname,libdfsr-rpath-fixture.so "$work/lib.c" -o "$fixture/lib/private/libdfsr-rpath-fixture.so"
paths="$prefix/lib/private:$prefix/lib"
flags=(-L"$fixture/lib/private" -ldfsr-rpath-fixture "-Wl,-rpath,$paths")
gcc "$work/main.c" -Wl,--enable-new-dtags "${flags[@]}" -o "$fixture/bin/rpath-fixture"
read -r -a pyincludes <<< "$(python3-config --includes)"
gcc -shared -fPIC "${pyincludes[@]}" "$work/module.c" -Wl,--disable-new-dtags "${flags[@]}" \
    -o "$fixture/lib/python-fixture/samba/_rpath_fixture.so"
# Verify through rpmbuild so this uses the same stock ELF check as the real spec.
cat > "$work/rpm/SPECS/rpath-fixture.spec" <<'SPEC'
Name: samba-dfsr-rpath-fixture
Version: 1
Release: alt1
Summary: Test fork-local ELF library resolution
License: MIT
Group: System/Servers

%description
Build-only ELF regression fixture.

%install
mkdir -p %buildroot/opt
cp -a %{fixture_tree}/opt/samba-dfsr %buildroot/opt/

%files
/opt/samba-dfsr
SPEC
build() {
    rpmbuild -bb --define "_topdir $work/rpm" --define "fixture_tree $work/tree" "$work/rpm/SPECS/rpath-fixture.spec"
}
if build >"$work/before.log" 2>&1 || ! grep -F 'RPATH contains illegal absolute entry' "$work/before.log"; then
    cat "$work/before.log" >&2
    echo 'Expected stock ALT RPM verification to reject the fixture before relocation' >&2
    exit 1
fi
python3 "$script_dir/relocate-rpaths.py" "$work/tree" "$prefix"
readelf -dW "$fixture/bin/rpath-fixture" | grep -F '(RUNPATH)' | grep -F '$ORIGIN/../lib/private:$ORIGIN/../lib'
readelf -dW "$fixture/lib/python-fixture/samba/_rpath_fixture.so" | grep -F '(RPATH)' | grep -F '$ORIGIN/../../private:$ORIGIN/../..'
env -u LD_LIBRARY_PATH -u LD_PRELOAD "$fixture/bin/rpath-fixture"
env -u LD_LIBRARY_PATH -u LD_PRELOAD PYTHONPATH="$fixture/lib/python-fixture" PYTHONNOUSERSITE=1 \
    python3 -c 'from samba import _rpath_fixture; assert _rpath_fixture.value() == 42'
if ! build >"$work/after.log" 2>&1; then
    cat "$work/after.log" >&2
    exit 1
fi
echo 'PASS: ALT accepted the RPM, and the executable and native Python module loaded their private library.'
