# Reviewing frozen application rights

The MIT license covers original CyberSentinel work. Qt and PySide remain
separate dynamic components. Preserve the LGPL replacement and debugging
rights in the [distributed notices](../packaging/notices/README.md).
The ATT&CK notice travels in detection.md. Preserve upstream notices for
permissively licensed components and review license exceptions separately.

## How to verify a candidate

1. Freeze on the intended OS from a trusted, isolated environment. Retain
   the dependency versions, exact upstream artifacts, corresponding source,
   modifications and build instructions for each component requiring them.
2. Compare notices/native-inventory.json to the final extracted application.
   Hash each listed path with SHA-256, including the executable. Review
   differences after signing, installation or patching. Verify separately
   that links still point inside the intended application tree.
3. Compare each wheel match against the named distribution's license,
   including licenses of vendored libraries. On Debian family builders,
   inspect notices/debian/PACKAGE/copyright and any referenced common texts.
   A digest match establishes byte identity with local metadata or a local
   library. It cannot authenticate a package publisher or grant rights.
4. Resolve empty matches by examining the Python installation, bootloader
   and build logs. Check the PyInstaller exception and Python license.
   On Windows review runtime DLL redistribution rights and Inno Setup terms.
   Check Qt plugins, fonts, ICU data, BLAS and other embedded content,
   including resources inside archives. Verify that users can replace LGPL
   libraries and obtain the corresponding source before public distribution.

## Scope and regression evidence

Running the new collector into a temporary directory on the retained
Debian 13 development bundle counted 416 native files. Installed wheel
records matched 332, including optional tomli and PyYAML extensions.
Another 82 matched Debian libraries with 75 copyright files. The executable
and libpython3.12.so.1.0 required separate review. The check recomputed every
file digest and compared every collected copyright file byte for byte.
A synthetic file using a known library name with changed bytes received
no Debian attribution. These counts apply to the local fixture only.

The inventory reads ordinary files beginning with ELF or MZ magic bytes.
It skips symlinks and notice directories. Debian matching requires a
top-level bundled shared library, its installed multiarch equivalent,
matching file bytes, a package ownership record and a copyright file.
Unmatched libraries stay visible. The inventory neither identifies
statically linked components nor replaces a redistribution review.

## Ubuntu Beta 2 bundle

The [CI bundle](https://github.com/hasanlitural/cybersentinel/actions/runs/50597175085/job/156123731817)
at 184a670 contains 479 inventoried native files. On December 20, 2026
all 479 SHA-256 values matched after extraction on Debian 13. Wheel records
matched 332 and Debian notices covered 90. The 57 remaining paths comprise
the launcher, libpython3.12.so.1.0 and 55 files in python3.12/lib-dynload.
The notices directory contains Python-LICENSE.txt, GPL-3 and LGPL-3.
Directory names alone cannot establish which third-party code a module
includes. Review those 57 files against the runner's Python distribution
and bundler, plus source availability and library replacement, before
redistribution. This count does not apply to the Windows installer.

The [final review build](https://github.com/hasanlitural/cybersentinel/actions/runs/50597750806)
at c1623fe was extracted separately. All 479 hashes matched its own
inventory. The attribution counts and types of unmatched paths were the
same as above. The archive digests differ between builds.
