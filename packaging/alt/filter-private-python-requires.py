#!/usr/bin/env python3
"""Drop only auto-requirements satisfied inside the fork's private Python tree."""

from importlib.machinery import (EXTENSION_SUFFIXES, SOURCE_SUFFIXES,
                                 ExtensionFileLoader, FileFinder, SourceFileLoader)
from pathlib import Path
import re
import sys


def is_private_module(name, site):
    current = site
    parts = name.split(".")
    for idx, part in enumerate(parts):
        finder = FileFinder(str(current), (ExtensionFileLoader, EXTENSION_SUFFIXES),
                            (SourceFileLoader, SOURCE_SUFFIXES))
        spec = finder.find_spec(part)
        if spec is None:
            return False
        if idx < len(parts) - 1:
            if not spec.submodule_search_locations:
                return False
            current = Path(spec.submodule_search_locations[0])
    return (spec.origin is not None
            and Path(spec.origin).is_file()
            and Path(spec.origin).resolve().is_relative_to(site))


site = Path(sys.argv[1]).resolve(strict=True)
if not (site / "samba" / "__init__.py").is_file():
    raise SystemExit(f"staged Samba Python package not found in {site}")

for line in sys.stdin:
    # '< 0' is ALT's generated placeholder for unversioned Python symbol requirements.
    # Do not suppress versioned constraints or unrelated Python requirements.
    match = re.fullmatch(r"python3\(((?:samba|ldb|tdb|talloc|tevent|_tevent|_ldb_text|_tdb_text)(?:\.[A-Za-z_]\w*)*)\)(?:\s+<\s+0)?", line.strip())
    if not (match and is_private_module(match[1], site)):
        sys.stdout.write(line)
