"""Verify the SDK's declared and archived license files before artifact upload."""

import argparse
from email.parser import BytesParser
from pathlib import Path
from stat import S_IFMT, S_IFREG
from tarfile import TarError, open as open_tar
from zipfile import BadZipFile, ZipFile


ROOT = Path(__file__).resolve().parents[1]
LICENSE_PATHS = ("LICENSE", "NOTICE", "python/THIRD_PARTY_NOTICES")


def verify_metadata(data):
    declared = BytesParser().parsebytes(data).get_all("License-File", [])
    if sorted(declared) != sorted(LICENSE_PATHS):
        raise ValueError(f"unexpected License-File metadata {declared!r}")


def verify_text(name, data, expected):
    if data != expected:
        raise ValueError(f"{name} differs from the checkout")


def verify_wheel(path, expected):
    with ZipFile(path) as archive:
        entries = archive.infolist()
        metadata = [entry for entry in entries if entry.filename.endswith(".dist-info/METADATA")]
        if len(metadata) != 1:
            raise ValueError("expected exactly one wheel METADATA file")
        verify_metadata(archive.read(metadata[0]))
        prefix = metadata[0].filename.removesuffix("METADATA") + "licenses/"
        licenses = [entry for entry in entries if entry.filename.startswith(prefix) and not entry.is_dir()]
        if sorted(entry.filename.removeprefix(prefix) for entry in licenses) != sorted(expected):
            raise ValueError("wheel license files differ from the PEP 639 declaration")
        for entry in licenses:
            if S_IFMT(entry.external_attr >> 16) not in (0, S_IFREG):
                raise ValueError(f"{entry.filename} is not a regular file")
            name = entry.filename.removeprefix(prefix)
            verify_text(name, archive.read(entry), expected[name])


def verify_sdist(path, expected):
    prefix = path.name.removesuffix(".tar.gz") + "/"
    with open_tar(path, "r:gz") as archive:
        entries = archive.getmembers()

        def read(name):
            matches = [entry for entry in entries if entry.name == prefix + name]
            if len(matches) != 1 or not matches[0].isfile():
                raise ValueError(f"expected exactly one regular {name} in the source distribution")
            with archive.extractfile(matches[0]) as file:
                return file.read()

        verify_metadata(read("PKG-INFO"))
        if any(entry.name == prefix + "THIRD_PARTY_NOTICES" for entry in entries):
            raise ValueError("source distribution contains the workspace notice inventory")
        for name, data in expected.items():
            verify_text(name, read(name), data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("wheel", "sdist"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    pattern, verify = ("*.whl", verify_wheel) if args.kind == "wheel" else ("*.tar.gz", verify_sdist)
    artifacts = sorted(args.directory.glob(pattern))
    if not artifacts:
        parser.error(f"no {args.kind} archives found in {args.directory}")

    expected = {name: (ROOT / name).read_bytes() for name in LICENSE_PATHS}
    for artifact in artifacts:
        try:
            verify(artifact, expected)
        except (BadZipFile, OSError, TarError, ValueError) as error:
            parser.exit(1, f"{artifact}: {error}\n")
        print(f"Verified Python SDK license files in {artifact.name}")


if __name__ == "__main__":
    main()
