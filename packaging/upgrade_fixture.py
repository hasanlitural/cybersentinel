"""Seed a private synthetic workspace using a specific prior checkout."""

import sys
from pathlib import Path


def seed(root: Path, source: Path) -> None:
    sys.path.insert(0, str(source.resolve()))
    from sentinel.service import analyze
    from sentinel.store import Store

    root.mkdir(mode=0o700)
    store = Store(root)
    sid = analyze(store, [source / "docs/demo.log.sample"], "Upgrade fixture")
    store.incident(
        sid,
        "Synthetic sign-in",
        "Investigating",
        "HIGH",
        "Check account owner",
        {"evidence": [33, 34, 35, 36, 37], "rule": "AUTH-001"},
    )
    store.save("search-events", "example-ops")


if __name__ == "__main__":
    seed(Path(sys.argv[1]), Path(sys.argv[2]))
