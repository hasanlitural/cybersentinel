"""Fail closed on stale native runtimes and retire only known installer files."""

import json
import re
import sys
from pathlib import Path


def check_versions(versions: dict[str, str]) -> None:
    expected = {
        "sqlite3.dll": "3.55.0",
        "python314.dll": "3.14.11",
        "libssl-3.dll": "3.5.10",
        "libcrypto-3.dll": "3.5.10",
        "qt6core.dll": "6.12.1",
    }
    seen = set()
    for path, version in versions.items():
        name = Path(path).name.lower()
        if not re.fullmatch(
            r"python3\d+\.dll|lib(?:ssl|crypto).*\.dll|sqlite3\.dll|qt6core\.dll", name
        ):
            continue
        if (
            name not in expected
            or name in seen
            or version not in {expected[name], expected[name] + ".0"}
        ):
            raise ValueError(f"Unexpected runtime: {path} {version}")
        seen.add(name)
    if seen != expected.keys():
        raise ValueError(f"Missing runtime: {expected.keys() - seen}")


def cleanup(bundle: Path, previous: dict[str, str]) -> str:
    lines = []
    for path, digest in previous.items():
        if (
            not re.fullmatch(
                r"_internal/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.(?:dll|pyd|exe)",
                path,
                re.IGNORECASE,
            )
            or any(part in (".", "..") for part in path.split("/"))
            or not re.fullmatch("[0-9a-f]{64}", digest)
        ):
            raise ValueError(f"Invalid retirement entry: {path}")
        if not (bundle / path).exists():
            relative = path.replace("/", chr(92))
            lines.append(
                f"""Type: files; Name: "{{app}}\\{relative}"; Check: LegacyMatch('{relative}', '{digest}')"""
            )
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    check_versions(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8-sig")))
