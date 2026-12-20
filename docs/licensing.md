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

## Beta 2 provenance review, December 20

Run `python packaging/sbom.py /path/to/CyberSentinel > linux.cdx.json` on
the trusted extracted directory. The CycloneDX 1.5 file covers 479 hashed
native files, CPython and a superset of 28 Python build dependencies. It
passed the CycloneDX strict JSON validator. For the Python subset, copy
the lines after the two-line header of notices/build-inventory.txt to
frozen.txt and run `pip-audit --no-deps --disable-pip -r frozen.txt`.
PyPI reported no known vulnerabilities for all 28 pins on the review date.
This excludes CPython, OS libraries, vendored native code and the installer.

### Disposition of the 57 previously unmatched Linux files

The CI log identified CPython 3.12.16 on Ubuntu 24.04 x64. Verified the
[GitHub runner distribution](https://github.com/actions/python-versions/releases/tag/3.12.16-40260402378)
archive against SHA-256
`dec61ed20cd3e71143f1642ef9966945dea8ae4f3e96b306205a710da4f2191a`.
Comparing its regular members by hash matched libpython and all 55 dynamic
extensions. Python-LICENSE.txt also matched the distribution's LICENSE.txt.

The last file is the packaged launcher. The reference Linux x64 run
bootloader matched the PyInstaller 6.22.3 wheel RECORD. Comparing the two
ELF LOAD ranges from readelf (-lW), file offsets 0–0x10550 and
0x10d90–0x112e0 exclusive, found six changed bytes at offsets 40–43, 60
and 62, in the section table metadata. The loaded program code and data
matched. This identifies the loader only. The appended application archive
differs by design. The bundled PyInstaller COPYING.txt includes the
Bootloader Exception. Preserve it and review modifications separately.

### Windows review and open obligations

The [Inno Setup file log](https://github.com/hasanlitural/cybersentinel/actions/runs/50597750806/job/156125542412)
lists python312.dll, ucrtbase.dll, VCRUNTIME140 and VCRUNTIME140_1, MSVCP
libraries under PySide6 and renamed copies in wheel directories. It also
lists both libcrypto-3 and libcrypto-3-x64, paired SSL libraries and Qt
Core, Gui, Network, OpenGL, OpenGLWidgets, Svg, Test and Widgets. File
names cannot establish their versions, origin or rights. Collect the
installed directory inventory with the SBOM command on Windows and compare
each runtime to the permitted files and holder's rights under the
[Microsoft redistribution terms](https://learn.microsoft.com/en-us/cpp/windows/redistributing-visual-cpp-files).
Review UCRT deployment separately, OpenSSL attribution for both copies,
Inno Setup terms and the installed Qt plugins. No Windows clearance is claimed.

### Qt distribution decision

Both installed PySide6 Essentials and Shiboken 6.11.3 metadata offer
LGPL-3.0-only, GPL-2.0-only or GPL-3.0-only. Their wheel file lists contain
no separate license files. The Linux notices contain GPL-3, LGPL-3 and a
replacement notice. Shared libraries are separate. Before distributing,
provide prominent Qt attribution, preserve copyright and third-party
notices, supply corresponding source for the exact covered libraries,
patches and build scripts through a compliant distribution mechanism, and
verify replacement with compatible modified libraries. Permit debugging
of those changes. Record source checksums and installation instructions
where required. General upstream links alone do not demonstrate compliance.
See [LGPLv3 section 4](https://www.gnu.org/licenses/lgpl-3.0.html).
Keep both builds private while these obligations and native advisories remain open.

## Installed Windows review · December 20, 2026

The [independent Windows runner](https://github.com/hasanlitural/cybersentinel/actions/runs/50600686207)
checked the original archive and installer digests, installed to a Unicode
directory, verified 357 pre-install native entries and removed the app.
The metadata ZIP digest matched GitHub. Both Windows and Linux inventories
passed strict CycloneDX 1.5 JSON validation. On Windows, 283 hashes matched
wheel records. The remaining 74 were 54 DLLs, 19 Python extensions and the
launcher. The installer and its generated uninstaller are outside this count.
Version resources are declarations, not proof of origin or licensing.

- The installed Qt6Core version was 6.11.3.0. Keep the LGPL review above open.
- MSVCP and VC runtime files span 14.40, 14.42, 14.44 and 14.52. UCRT reports
  10.0.26100.1742. Determine which files came from permitted redistributable
  packages before any distribution. A DLL from the host OS is not evidence
  of a redistribution grant.
- OpenSSL files report both 3.5.9 and 3.0.16. The latter predates the
  [3.0.18 and 3.0.19 security fixes](https://github.com/openssl/openssl/blob/openssl-3.0.19/CHANGES.md)
  including CVE-2025-9230 and CVE-2025-15467. No determination of runtime
  reachability or vendor backports has been made. Rebuild with supported,
  patched runtimes and verify actual loaded modules before distribution.
- python312.dll reports 3.12.10. [CPython 3.12.11](https://github.com/python/cpython/blob/v3.12.11/Misc/NEWS.d/3.12.11.rst)
  includes security fixes for archive handling and oversized IP inputs.
  Source after Beta 2 bounds address lengths before calling ipaddress.
  This does not patch the installer or replace an interpreter update.
- pip-audit returned no known vulnerabilities for 30 Windows Python build
  pins. This finding excludes the Python interpreter and the native files.

Use only synthetic samples in a disposable offline profile. Keep this
installer out of production. Treat both inventories as partial because
statically linked code, fonts, compressed modules and system components
need separate review. No public distribution clearance is claimed.

## Beta 3 review boundaries · December 20, 2026

The Windows build uses an isolated CPython copy. Compare the inventory
to [the GitHub runner package](https://github.com/actions/python-versions/releases/tag/3.14.11-48195171397).
The SHA-256 of python-3.14.11-win32-x64.zip was
`7a0c1fdb6450f8924c5dbfda7991f8e551b9fbd68923765e00896a2692d1814a`.
To reproduce the comparison, verify the outer ZIP, inspect the embedded
installer cabinets without executing them, then hash each PE payload of
the embedded MSI cabinet streams. Match SHA-256 values against the file
components in the installed Windows SBOM. Compare the Linux bundle to
the 3.12.16 runner package described above.

The [build procedure](release.md#windows-x64) replaces the interpreter's
SQLite DLL. Verify its source commit, generated C, header and resource
digests in CI. This is a local MSVC compilation. It will not match the
precompiled DLL in the CPython archive.

The private review archive includes the upstream Qt Base, SVG, Image
Formats, Translations and Qt for Python source trees listed in the
[notices](../packaging/notices/README.md), plus the SQLite mirror snapshot.
The Qt notice collection includes 86 upstream attribution manifests and
license material from those trees. It includes files outside the build.
Verify actual wheel build options, patches and statically linked code before
treating these trees as complete corresponding source. Supply the matching
source alongside any authorized distribution. Keep replacement and debugging
rights intact, including for compatible modified libraries, and test them
on the target OS. The hash checks apply to the release review. They do
not impose a startup restriction on modified Qt libraries.

Outstanding checks include the Visual C++ grant for each included runtime
and OpenMP library, Inno Setup and its generated uninstaller, static
dependencies, native advisories and confirmation that required notices
travel with the binaries. In particular, Linux libcrypto advertises OpenSSL
3.0.13. An Ubuntu version string alone cannot establish whether a specific
fix was backported. Collect the exact distro package revisions and compare
them to Ubuntu security notices before any release. Keep binaries private.

### Ubuntu security revisions

Check [noble-security](https://archive.ubuntu.com/ubuntu/dists/noble-security/)
on every review. The December 19 2026 InRelease signature verified against
Ubuntu archive key fingerprint F6ECB3762474EDA9D21B7022871920D1991BC93C.
The main and universe amd64 Packages.xz SHA-256 values matched that
document. Compare each binary package in notices/debian-versions.tsv
to its security pocket version with dpkg --compare-versions. Presence
in a security index does not imply exploitable code. Absence does not
prove safety. The [reviewed minimum revisions](../packaging/noble-security.tsv)
cover the 16 packages behind in fd126df. Recheck the full inventory and
refresh these minimums as new advisories appear. Use
`bash packaging/check-noble.sh /path/to/notices/debian-versions.tsv`
to verify those floors locally.

### Results for the refreshed Ubuntu bundle

At 5d8b970 the same signed security index covered 38 of 84 captured
packages. All 38 met or exceeded its revisions, including libssl3t64
3.0.13-0ubuntu3.18 and libsqlite3-0 3.45.1-1ubuntu2.12. The other 46
require separate advisory review. The Linux SBOM records 482 native files.
425 had wheel or package notice matches and 56 matched the referenced
CPython archive. The remaining executable is the generated launcher.
The bundle passed Linux smoke checks. These results cannot establish
absence of security issues in linked code or redistribution clearance.

The [Windows wheel option](windows-wheel.md) excludes all native files
from the project wheel. Users obtain dependencies directly. The upstream
Windows Python installer includes libffi terms and Apache 2.0 in LICENSE.txt.
The private review materials include the
[Inno Setup 6.7.1 license](https://github.com/jrsoftware/issrc/blob/is-6_7_1/license.txt)
and [OpenSSL 3.5.10 license](https://github.com/openssl/openssl/blob/openssl-3.5.10/LICENSE.txt).
Retain Inno's original copyright and web addresses. Verify all applicable
notices on the actual distribution before authorizing it.

### Windows candidate 5d8b970

Of 311 inventoried native files, 282 matched wheel records and 27
matched CPython payloads. The remaining two are the application and
the SQLite build. File versions confirmed one OpenSSL 3.5.10 pair,
CPython 3.14.11, Qt 6.12.1 and SQLite 3.55.0. The OpenMP copy in
scikit-learn reports 14.52.37029.0. The older Shiboken copy was absent
from the installed tree. The builder fails on unexpected OpenMP imports
outside scikit-learn. This static scan cannot rule out dynamic loads.
MSVC components still span 14.40, 14.44, 14.51 and 14.52. The
[separate dependency path](windows-wheel.md) avoids including those
files in the CyberSentinel wheel.

Both candidate SBOMs passed strict CycloneDX 1.5 JSON validation.
pip-audit reported no known vulnerabilities or skipped dependencies for
31 Windows and 29 Linux Python pins. These counts include build tools.
Native libraries, compiled-in code, the bootloader and installer require
their own review. No Authenticode signature was present on the installer.

### Ubuntu archive cross-check and Qt replacement

On December 20, 2026, verified Ubuntu's signed noble, noble-updates and
noble-security InRelease files with the archive key fingerprint above.
The amd64 Packages and Sources indexes for main and universe matched
their SHA-256 entries. For each of the 84 captured package revisions,
downloaded the exact .deb from the indexed pool path, verified the archive
digest and compared its regular shared-library members to the installed
file hashes. All 91 expected native hashes matched. The source indexes
mapped these versions to 64 source packages with 211 source files.
The refreshed security pocket covered 38 revisions. All 38 met or
exceeded the listed versions. The 46 absent entries have verified
provenance but still need separate vulnerability review.

For an independent comparison, use the CSV manifests accompanying the
review copy. Verify signed index dates before use. Check the package name,
architecture, version and archive digest, then inspect the regular members
of `dpkg-deb --fsys-tarfile package.deb` without installing the package.
Match the SHA-256 of each library to the corresponding SBOM entry.
Vendor patches, embedded third-party terms and distribution obligations
require separate examination.

In a disposable extraction of 5d8b970, used GNU objcopy to add a
non-loaded .review metadata section to libQt6Core.so.6. The resulting
library had SHA-256
`4a6194f1e1462127bdad3967410fef303c997365b526dcb3f50c6046f2989e58`.
The Linux loader trace showed that exact location initialized and
the application passed its installed smoke check. This demonstrates
replacement without a startup hash lock. It does not verify a rebuilt
Qt library, Windows replacement, ABI compatibility with other versions
or completeness of corresponding source.

The local review set also retained all 211 files in the Ubuntu source
manifests, verified by SHA-256 against the signed indexes. These are the
distribution package inputs. Other components including Qt wheels and
Windows libraries require their own provenance and terms.
