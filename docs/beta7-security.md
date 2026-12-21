# Beta 7 security and distribution audit

December 21, 2026 · [application 60e2e20](https://github.com/hasanlitural/cybersentinel/tree/60e2e2069191547d0c6d2df35dab5c1ad2efeed8)

## Public setup boundary

The [online installer](../packaging/online.iss) uses Inno Setup 6.7.1
with attribution preserved under the [engine terms](https://github.com/jrsoftware/issrc/blob/is-6_7_1/license.txt).
It contains the MIT project wheel, [license](../LICENSE), icon and
project-built managed extractor. The wheel check rejects embedded
executables and native payloads. The wizard downloads CPython 3.14.11
from www.python.org, SQLite from www.sqlite.org and [24 wheels](../packaging/windows-py314.urls)
from files.pythonhosted.org. Publishers see normal connection information.
The [lock](../packaging/windows-py314.lock) and installer specify SHA-256
for every download. An [incorrect Python digest](https://github.com/hasanlitural/cybersentinel/actions/runs/50885624049)
prevented setup. The installer remains unsigned. An independently
trusted hash is necessary to check the initial download.

Keep the upstream licenses and dynamically loaded Qt files intact.
Do not republish the installed directory. The separate frozen builds
remain withheld. Review [third-party obligations](licensing.md) before
any combined distribution, including corresponding sources, library
replacement, Microsoft runtime grants and native advisory coverage.
MIT ownership covers the project code. No Microsoft redistribution
grant is assumed.

## Changes to the installed runtime

| Component | Beta 6 online | Beta 7 online |
|---|---|---|
| SQLite | CPython copy 3.50.4 | Publisher DLL 3.55.0 |
| OpenMP | Two 14.24.28127.4 copies and one 14.52.37029.0 | One scikit-learn 14.52.37029.0 |
| OpenSSL | 3.5.10 | 3.5.10 |

The [publisher check](https://github.com/hasanlitural/cybersentinel/actions/runs/50885008620)
verified SQLite's archive against the published SHA3. The
[extractor](../packaging/Unpack.cs) skips the older SQLite copy
and the PySide6 and Shiboken OpenMP DLLs. It requires the expected
SQLite and OpenMP file hashes. All 24 local wheel digests matched the
lock. Inspection of normal and delayed PE imports found 18 OpenMP
consumers, all in scikit-learn. Static imports cannot exclude dynamic
loads. [Windows checks](https://github.com/hasanlitural/cybersentinel/actions/runs/50887894043)
verified the active SQLite version, DLL count, path and OpenMP version.
The [installed inventory check](../benchmarks/installed_inventory.py)
compares each wheel's native files with its RECORD entries. A deliberately
changed OpenMP file failed the local inventory check.

## Scope of the scans

pip-audit returned no known advisories or skipped entries for the 24
online Python pins. Bandit reported four low-severity findings and no
medium or high ones. Gitleaks found no leaks in scanned Git history.
These checks cannot certify the native runtime, compiler, linked
libraries or bootloader. The installer and distribution gates remain
separate from stable release approval. See the [matrix](../REQUIREMENTS.md).
