#!/usr/bin/env python3
"""Zips the Maven staging repository of one release into a Central Portal bundle.

Refuses a staging repository that Central would reject, or whose AAR is not the released one.
"""

import argparse
import hashlib
import pathlib
import sys
import xml.etree.ElementTree as ET
import zipfile

GROUP = "dev.agync"
ARTIFACT = "tendril-android"
CHECKSUMS = ("md5", "sha1", "sha256", "sha512")
REQUIRED_CHECKSUMS = ("md5", "sha1")
POM_NS = {"m": "http://maven.apache.org/POM/4.0.0"}
POM_FIELDS = (
    "name",
    "description",
    "url",
    "licenses/m:license/m:name",
    "licenses/m:license/m:url",
    "developers/m:developer/m:name",
    "scm/m:url",
    "scm/m:connection",
    "scm/m:developerConnection",
)


def required_files(version):
    stem = f"{ARTIFACT}-{version}"
    return [f"{stem}.aar", f"{stem}.pom", f"{stem}-sources.jar", f"{stem}-javadoc.jar"]


def check_pom(pom, version):
    root = ET.parse(pom).getroot()

    def text(path):
        return (root.findtext(f"m:{path}", "", POM_NS) or "").strip()

    wanted = {"groupId": GROUP, "artifactId": ARTIFACT, "version": version, "packaging": "aar"}
    problems = [
        f"POM {field} is {text(field)!r}, expected {value!r}"
        for field, value in wanted.items()
        if text(field) != value
    ]
    problems += [f"POM lacks {field.replace('m:', '')}" for field in POM_FIELDS if not text(field)]
    return problems


def check(staging, version, aar):
    """Returns the files to bundle and what is wrong with them."""
    directory = staging.joinpath(*GROUP.split("."), ARTIFACT, version)
    files, problems = [], []
    if version.endswith("-SNAPSHOT"):
        problems.append("Central takes no SNAPSHOT version")
    for name in required_files(version):
        if not (directory / name).is_file():
            problems.append(f"missing {name}")
    if problems:
        return files, problems

    skipped = tuple(f".{kind}" for kind in ("asc", *CHECKSUMS))
    for artifact in sorted(p for p in directory.iterdir() if p.suffix not in skipped):
        signature = directory / f"{artifact.name}.asc"
        if not signature.is_file():
            problems.append(f"missing {signature.name}")
        else:
            files.append(signature)
        files.append(artifact)
        data = artifact.read_bytes()
        for kind in CHECKSUMS:
            checksum = directory / f"{artifact.name}.{kind}"
            if not checksum.is_file():
                if kind in REQUIRED_CHECKSUMS:
                    problems.append(f"missing {checksum.name}")
                continue
            if checksum.read_text(encoding="ascii").strip() != hashlib.new(kind, data).hexdigest():
                problems.append(f"{checksum.name} does not match {artifact.name}")
            files.append(checksum)

    problems += check_pom(directory / f"{ARTIFACT}-{version}.pom", version)
    if (directory / f"{ARTIFACT}-{version}.aar").read_bytes() != aar.read_bytes():
        problems.append(f"the staged AAR differs from {aar}")
    return files, problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--staging", type=pathlib.Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--aar", type=pathlib.Path, required=True, help="the released AAR")
    parser.add_argument("--out", type=pathlib.Path, required=True)
    args = parser.parse_args(argv)

    files, problems = check(args.staging, args.version, args.aar)
    if problems:
        print("central_bundle:\n  " + "\n  ".join(problems), file=sys.stderr)
        return 1
    with zipfile.ZipFile(args.out, "w", zipfile.ZIP_DEFLATED) as bundle:
        for path in sorted(files):
            bundle.write(path, path.relative_to(args.staging).as_posix())
    print(f"central_bundle: {len(files)} files in {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
