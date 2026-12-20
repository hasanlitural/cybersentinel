import hashlib
import json
import runpy
from pathlib import Path

import pytest

inventory = runpy.run_path(str(Path(__file__).parents[1] / "packaging/sbom.py"))[
    "inventory"
]


def test_inventory_detects_altered_or_outside_files(tmp_path):
    bundle = tmp_path / "app"
    notices = bundle / "notices"
    notices.mkdir(parents=True)
    (notices / "build-inventory.txt").write_text("Build\n3.12.16\nExample_Lib==1.0\n")
    library = bundle / "sample.dll"
    library.write_bytes(b"MZ")
    native = notices / "native-inventory.json"
    record = {
        "path": "sample.dll",
        "sha256": hashlib.sha256(b"MZ").hexdigest(),
        "wheel_matches": [],
        "debian_notice": None,
    }
    native.write_text(json.dumps([record]))
    components = inventory(bundle)["components"]
    assert components[1]["purl"] == "pkg:pypi/example-lib@1.0"
    assert components[2]["hashes"][0]["content"] == record["sha256"]
    library.write_bytes(b"altered")
    with pytest.raises(ValueError, match="Digest"):
        inventory(bundle)
    (tmp_path / "outside").write_bytes(b"MZ")
    native.write_text(json.dumps([dict(record, path="../outside")]))
    with pytest.raises(ValueError, match="path"):
        inventory(bundle)
