"""Generate checksums and a build-module SPDX document for release binaries."""

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def artifact_hash(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def package(identifier, name, version=None):
    result = {
        "SPDXID": identifier,
        "name": name,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "copyrightText": "NOASSERTION",
    }
    if version:
        result["versionInfo"] = version
    return result


def inventory(directory, revision):
    binaries = sorted(directory.glob("l9-*"))
    checksums = {path.name: artifact_hash(path) for path in binaries}
    go_modules = {}
    for binary in binaries:
        metadata = subprocess.check_output(["go", "version", "-m", binary], text=True)
        go_modules[binary.name] = {
            tuple(fields[1:3])
            for line in metadata.splitlines()
            if (fields := line.split()) and fields[0] == "dep"
        }
    packages = [package("SPDXRef-Source", "l9next", revision)]
    toolchain = package("SPDXRef-Go", "Go runtime and standard library", "1.25.5")
    sqlite = package("SPDXRef-SQLite", "SQLite WASM", "3.50.4")
    sqlite["licenseDeclared"] = "blessing"
    packages.extend((toolchain, sqlite))
    relationships = []
    modules = {}
    for index, (module, version) in enumerate(sorted(set().union(*go_modules.values())), 1):
        identifier = f"SPDXRef-Module-{index}"
        modules[module, version] = identifier
        item = package(identifier, module, version)
        item["externalRefs"] = [{
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator": f"pkg:golang/{module}@{version}",
        }]
        packages.append(item)
    for index, binary in enumerate(binaries, 1):
        identifier = f"SPDXRef-Binary-{index}"
        item = package(identifier, binary.name, revision)
        item["checksums"] = [{"algorithm": "SHA256", "checksumValue": checksums[binary.name]}]
        packages.append(item)
        relationships.append({
            "spdxElementId": identifier, "relationshipType": "GENERATED_FROM",
            "relatedSpdxElement": "SPDXRef-Source",
        })
        for linked in ("SPDXRef-Go", "SPDXRef-SQLite"):
            relationships.append({
                "spdxElementId": identifier, "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": linked,
            })
        for module in sorted(go_modules[binary.name]):
            relationships.append({
                "spdxElementId": identifier, "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": modules[module],
            })
    timestamp = subprocess.check_output(
        ["git", "show", "-s", "--format=%ct", revision], text=True
    ).strip()
    created = datetime.fromtimestamp(int(timestamp), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    document = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "l9next release",
        "documentNamespace": f"https://spdx.org/spdxdocs/l9next-{revision}",
        "creationInfo": {"created": created, "creators": ["Tool: l9next-release"]},
        "documentDescribes": ["SPDXRef-Source"],
        "packages": packages,
        "relationships": relationships,
    }
    sbom = directory / "sbom.spdx.json"
    sbom.write_bytes((json.dumps(document, indent=2) + "\n").encode())
    checksums[sbom.name] = artifact_hash(sbom)
    (directory / "SHA256SUMS").write_bytes("".join(
        f"{digest}  {name}\n" for name, digest in sorted(checksums.items())
    ).encode())


if __name__ == "__main__":
    inventory(Path(sys.argv[1]), sys.argv[2])
