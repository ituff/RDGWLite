"""Build the native RDGWLite service and LuCI view as an OpenWrt opkg package."""

import argparse
import gzip
import io
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
import time
from tempfile import TemporaryDirectory


PACKAGE = "luci-app-rdgwlite"
DEFAULT_VERSION = "0.1.8"
HERE = Path(__file__).resolve().parent
REPO = HERE.parent
EXECUTABLES = {
    "etc/init.d/rdgwlite",
    "usr/libexec/rpcd/rdgwlite",
    "usr/sbin/rdgwlite-openwrt",
}


def tar_gz(files, mtime=0):
    paths = {PurePosixPath(name).parent for name in files}
    directories = {PurePosixPath("."), *paths}
    for path in paths:
        directories.update(path.parents)
    result = io.BytesIO()
    with gzip.GzipFile(fileobj=result, mode="wb", mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.GNU_FORMAT) as archive:
            for path in sorted(directories):
                entry = tarfile.TarInfo("./" + path.as_posix())
                entry.type = tarfile.DIRTYPE
                entry.mode = 0o755
                archive.addfile(entry)
            for path, (data, mode) in sorted(files.items()):
                entry = tarfile.TarInfo("./" + path)
                entry.mode = mode
                entry.size = len(data)
                entry.mtime = mtime
                archive.addfile(entry, io.BytesIO(data))
    return result.getvalue()


def package(binary, architecture, version):
    # uhttpd uses file mtimes for conditional requests. A zero mtime makes
    # browsers reuse old LuCI scripts after every upgrade (HTTP 304).
    source_date_epoch = os.environ.get("SOURCE_DATE_EPOCH")
    file_mtime = int(source_date_epoch) if source_date_epoch is not None else int(time.time())
    contents = {}
    for source in (HERE / "files").rglob("*"):
        if source.is_file():
            path = source.relative_to(HERE / "files").as_posix()
            data = source.read_bytes()
            if path in EXECUTABLES or source.suffix in (".sh", ".js", ".json") or path.startswith(("etc/config/", "lib/upgrade/keep.d/")):
                data = data.replace(b"\r\n", b"\n")
            contents[path] = (
                data,
                0o755 if path in EXECUTABLES else 0o644,
            )
    contents["usr/bin/rdgwlite"] = (binary.read_bytes(), 0o755)
    contents["usr/share/rdgwlite/LICENSE"] = ((REPO / "LICENSE").read_bytes(), 0o644)
    contents["usr/share/rdgwlite/THIRD-PARTY.md"] = ((REPO / "THIRD-PARTY.md").read_bytes(), 0o644)
    for source in (REPO / "licenses").rglob("*"):
        if source.is_file():
            contents["usr/share/rdgwlite/" + source.relative_to(REPO).as_posix()] = (source.read_bytes(), 0o644)

    control = (
        f"Package: {PACKAGE}\nVersion: {version}\nArchitecture: {architecture}\n"
        "Section: net\nMaintainer: ituff\nLicense: GPL-3.0-only\nDepends: luci-base, rpcd, ca-bundle\n"
        "Require-User: rdgwlite:rdgwlite\n"
        f"Installed-Size: {sum(len(data) for data, _ in contents.values())}\n"
        "Description: RDGWLite native Remote Desktop Gateway and LuCI administration\n"
    )
    conf = {
        "control": (control.encode(), 0o644),
        "conffiles": (b"/etc/config/rdgwlite\n", 0o644),
        "postinst": (b"""#!/bin/sh
[ "$IPKG_NO_SCRIPT" = 1 ] && exit 0
[ -s "$IPKG_INSTROOT/lib/functions.sh" ] || exit 0
. "$IPKG_INSTROOT/lib/functions.sh"
default_postinst "$0" "$@" || exit $?
if [ -z "$IPKG_INSTROOT" ]; then
  rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*
  /etc/init.d/rpcd restart
fi
""", 0o755),
        "prerm": (b"""#!/bin/sh
[ -s "$IPKG_INSTROOT/lib/functions.sh" ] || exit 0
. "$IPKG_INSTROOT/lib/functions.sh"
default_prerm "$0" "$@"
""", 0o755),
        "postrm": (b"""#!/bin/sh
[ -n "$IPKG_INSTROOT" ] && exit 0
[ "$PKG_UPGRADE" = 1 ] && exit 0
rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*
/etc/init.d/rpcd restart
""", 0o755),
    }
    return tar_gz({
        "debian-binary": (b"2.0\n", 0o644),
        "control.tar.gz": (tar_gz(conf), 0o644),
        "data.tar.gz": (tar_gz(contents, mtime=file_mtime), 0o644),
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", default="go", help="Go 1.26 or newer executable")
    parser.add_argument("--architecture", default="x86_64", help="target opkg architecture")
    parser.add_argument("--version", default=DEFAULT_VERSION, help="gateway version without the leading v")
    parser.add_argument("--output", type=Path, default=REPO / "bin")
    args = parser.parse_args()
    if args.architecture == "x86_64":
        goarch = "amd64"
    elif re.fullmatch(r"aarch64_[a-z0-9]+(?:[-_][a-z0-9]+)*", args.architecture):
        goarch = "arm64"
    else:
        parser.error("supported architectures are x86_64 and aarch64_*")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?", args.version):
        parser.error("version must be MAJOR.MINOR.PATCH with an optional prerelease suffix")
    args.output.mkdir(parents=True, exist_ok=True)
    version = args.version
    destination = args.output / f"{PACKAGE}_{version}_{args.architecture}.ipk"
    with TemporaryDirectory(prefix=".rdgwlite-ipk-", dir=args.output.resolve()) as temp:
        temp_dir = Path(temp)
        binary = temp_dir / "rdgwlite"
        subprocess.run(
            [args.go, "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
             f"-ldflags=-s -w -X main.release={args.version}",
             "-o", str(binary), "./cmd/rdgwlite"],
            cwd=REPO,
            env=dict(os.environ, GOOS="linux", GOARCH=goarch, CGO_ENABLED="0", GOAMD64="v1", GOARM64="v8.0"),
            check=True,
        )
        staged = temp_dir / destination.name
        staged.write_bytes(package(binary, args.architecture, version))
        staged.replace(destination)
    print(destination.resolve())


if __name__ == "__main__":
    main()
