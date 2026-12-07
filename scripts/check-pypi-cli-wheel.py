#!/usr/bin/env python3
"""Verify the CLI wheel's PEP 639 legal payload against the release archive."""
from email.parser import BytesParser
from pathlib import Path
import sys
from zipfile import ZipFile


def check(wheel, source):
    expected = {"LICENSE", "NOTICE", "THIRD_PARTY_NOTICES"}
    with ZipFile(wheel) as archive:
        names = archive.namelist()
        metadata, = (name for name in names if name.endswith(".dist-info/METADATA"))
        directory = metadata.rsplit("/", 1)[0]
        fields = BytesParser().parsebytes(archive.read(metadata))
        license_files = fields.get_all("License-File", [])
        if fields.get("License-Expression") != "Apache-2.0" or sorted(license_files) != sorted(expected):
            raise ValueError(f"Incorrect license metadata in {wheel.name}")
        for name in expected:
            entry = f"{directory}/licenses/{name}"
            data = (source / name).read_bytes()
            if not data or names.count(entry) != 1 or archive.read(entry) != data:
                raise ValueError(f"Missing, empty, or modified {name} in {wheel.name}")


if __name__ == "__main__":
    check(Path(sys.argv[1]), Path(sys.argv[2]))
