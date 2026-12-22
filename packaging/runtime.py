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
    openmp = [
        path.lower() for path in versions if Path(path).name.lower() == "vcomp140.dll"
    ]
    if (
        openmp != ["_internal/sklearn/.libs/vcomp140.dll"]
        or versions.get("_internal/sklearn/.libs/vcomp140.dll") != "14.52.37029.0"
    ):
        raise ValueError("Unexpected OpenMP runtime")
    if seen != expected.keys():
        raise ValueError(f"Missing runtime: {expected.keys() - seen}")


def trim_openmp(bundle: Path) -> None:
    """Drop the unreferenced Shiboken wheel copy from the staging tree only."""
    import hashlib

    import pefile

    root = bundle / "_internal"
    copy = root / "shiboken6" / "VCOMP140.DLL"
    expected = "1850bab0c2da534b75109f30e5ea7715e62ec60ac0eb14fe5f49a4af46553204"
    if copy.is_symlink() or hashlib.sha256(copy.read_bytes()).hexdigest() != expected:
        raise ValueError("Review changed Shiboken runtime")
    for module in root.rglob("*"):
        if module == copy or module.suffix.lower() not in {".pyd", ".dll", ".exe"}:
            continue
        with pefile.PE(str(module), fast_load=True) as pe:
            pe.parse_data_directories(directories=[1, 13])
            for table in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
                for lib in getattr(pe, table, []):
                    if lib.dll.lower() != b"vcomp140.dll":
                        continue
                    if module.relative_to(root).parts[0] != "sklearn":
                        raise ValueError(f"Review OpenMP import from {module}")
    copy.unlink()


def cleanup(bundle: Path, previous: dict[str, str]) -> str:
    """Emit hash-guarded deletes and prune newly empty retired subdirectories."""
    lines = []
    dirs: set[str] = set()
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
            parent = Path(path).parent
            while parent != Path("_internal"):
                if not (bundle / parent).exists():
                    dirs.add(parent.as_posix())
                parent = parent.parent
    # Prune empty retired directories (e.g., _internal\PIL) so Python cannot
    # import them as PEP 420 namespace packages lacking __version__.
    for directory in sorted(dirs, key=lambda item: (-item.count("/"), item)):
        relative = directory.replace("/", chr(92))
        lines.append(f'Type: dirifempty; Name: "{{app}}\\{relative}"')
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    check_versions(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8-sig")))
