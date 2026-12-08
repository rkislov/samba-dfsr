#!/usr/bin/env python3
"""Keep the fork's installed ELF search paths inside its own prefix."""

import argparse
import os
from pathlib import Path, PurePosixPath
import re
import subprocess


def run(*args):
    return subprocess.check_output(args, text=True, env={**os.environ, "LC_ALL": "C"})


def relocate(root, prefix):
    staged = root / str(prefix).lstrip("/")
    if not staged.is_dir() or staged.is_symlink():
        raise ValueError(f"not a staged installation: {staged}")
    libdirs = {str(prefix / lib / subdir)
               for lib in ("lib", "lib64") for subdir in ("", "private")}
    changed = 0
    for directory, _, filenames in os.walk(staged):
        for filename in filenames:
            path = Path(directory) / filename
            if path.is_symlink() or not path.is_file():
                continue
            with path.open("rb") as stream:
                if stream.read(4) != b"\x7fELF":
                    continue
            tags = re.findall(r"\((RPATH|RUNPATH)\).*?\[([^\]]*)\]", run("readelf", "-dW", path))
            if not tags:
                continue
            if len(tags) != 1:
                raise ValueError(f"{path}: expected one dynamic search path tag, found {len(tags)}")
            tag, raw = tags[0]
            paths = raw.split(":")
            for idx, entry in enumerate(paths):
                if entry not in libdirs:
                    continue
                target = root / entry.lstrip("/")
                if not target.is_dir() or not target.resolve().is_relative_to(staged.resolve()):
                    raise ValueError(f"{path}: library directory is missing or outside the prefix: {entry}")
                relative = os.path.relpath(target, path.parent)
                paths[idx] = "$ORIGIN" if relative == "." else "$ORIGIN/" + relative
            fixed = ":".join(paths)
            if raw != fixed:
                # Do not silently change the original tag's transitive lookup semantics.
                options = ("--force-rpath",) if tag == "RPATH" else ()
                run("patchelf", *options, "--set-rpath", fixed, path)
                changed += 1
    print(f"Relocated ELF search paths in {changed} file(s).")
    return changed


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("buildroot", type=Path)
    parser.add_argument("prefix", type=PurePosixPath)
    args = parser.parse_args()
    if not args.prefix.is_absolute() or args.prefix == PurePosixPath("/") or ".." in args.prefix.parts:
        parser.error("prefix must be a non-root absolute path")
    relocate(args.buildroot.resolve(), args.prefix)
