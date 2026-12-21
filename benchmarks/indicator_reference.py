"""Compare longest matching prefix on a fresh list for each desktop lookup."""

from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from threading import Event
from time import perf_counter

import netaddr

from sentinel.ingest import match_indicator


def reference(path, address):
    networks = []
    for line in path.read_text().splitlines():
        prefix = netaddr.IPNetwork(line)
        if prefix.ip != prefix.network:
            raise ValueError("Host bits set")
        networks.append(prefix)
    best = netaddr.smallest_matching_cidr(address, networks)
    return str(best) if best else None


def run(path):
    assert netaddr.__version__ == "1.3.0"
    entries = [f"10.{i // 256}.{i % 256}.0/24" for i in range(10000)]
    entries.extend(["10.0.1.0/28", "10.0.1.3", "2001:db8::/32", "2001:db8:1::/48"])
    path.write_text("\n".join(entries))
    cases = {
        "10.0.1.3": "10.0.1.3/32",
        "10.0.1.9": "10.0.1.0/28",
        "10.0.1.99": "10.0.1.0/24",
        "2001:db8:1::f": "2001:db8:1::/48",
        "2001:db8:2::f": "2001:db8::/32",
        "192.0.2.1": None,
    }
    stop = Event()
    times = {"desktop": [], "netaddr": []}
    for _ in range(3):
        for address, expected in cases.items():
            start = perf_counter()
            assert match_indicator(path, address, stop) == expected
            times["desktop"].append(perf_counter() - start)
            start = perf_counter()
            assert reference(path, address) == expected
            times["netaddr"].append(perf_counter() - start)
    for key, values in times.items():
        print(key, len(values), "median ms", round(median(values) * 1000, 2))


if __name__ == "__main__":
    with TemporaryDirectory() as folder:
        run(Path(folder) / "training.txt")
