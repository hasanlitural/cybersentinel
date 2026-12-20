"""Emit a CycloneDX inventory from a trusted, extracted review bundle."""

import argparse
import hashlib
import json
from pathlib import Path

from packaging.utils import canonicalize_name


def inventory(bundle: Path) -> dict:
    """Recheck native hashes and preserve the build dependency superset."""
    notices = bundle / "notices"
    lines = (notices / "build-inventory.txt").read_text(encoding="utf-8").splitlines()
    native = json.loads((notices / "native-inventory.json").read_text(encoding="utf-8"))
    if len(lines) < 3 or not native:
        raise ValueError("Empty inventory")
    components = [
        {"type": "platform", "name": "CPython", "version": lines[1].split()[0]}
    ]
    for line in lines[2:]:
        name, version = line.split("==")
        components.append(
            {
                "type": "library",
                "name": name,
                "version": version,
                "purl": f"pkg:pypi/{canonicalize_name(name)}@{version}",
                "description": "Build dependency. May include bundler-only components.",
            }
        )
    seen = set()
    for item in native:
        path = bundle / item["path"]
        if (
            not path.resolve().is_relative_to(bundle.resolve())
            or path.is_symlink()
            or not path.is_file()
            or path.resolve() in seen
        ):
            raise ValueError("Unexpected native path")
        seen.add(path.resolve())
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if digest != item["sha256"]:
            raise ValueError(f"Digest mismatch for {path.name}")
        components.append(
            {
                "type": "file",
                "name": item["path"],
                "hashes": [{"alg": "SHA-256", "content": digest}],
                "properties": [
                    {"name": "cybersentinel:wheel", "value": match}
                    for match in item["wheel_matches"]
                ]
                + (
                    [
                        {
                            "name": "cybersentinel:notice",
                            "value": str(item["debian_notice"]),
                        }
                    ]
                    if item["debian_notice"]
                    else []
                ),
            }
        )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": components,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    print(json.dumps(inventory(parser.parse_args().bundle), indent=2))
