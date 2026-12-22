# Building and reviewing Siftwarden 1.0 Beta 7

For private offline media see [the graphical builder](offline-windows.md). For the historical online edition see [Beta 7](beta7.md) and its [build workflow](../.github/workflows/online.yml).
Keep combined native artifacts private until rights, third-party notices, security
findings and platform tests are resolved. All builds here are unsigned.
A digest detects changed bytes only if the expected digest comes from a
trusted channel. Compare hashes before installation.

## Python and Linux

Verify PyPI ownership of `siftwarden-desktop` before publishing.
The project does not claim the registry name. Install the locally built wheel. Avoid a
shared site-packages directory because legacy imports use short top-level
names such as `config` and `core`.

Use a clean checkout of the selected revision without local data. Run
from its root with CPython 3.12. On Debian-like systems use a graphical
session with OpenGL, EGL and Qt's XCB runtime libraries. See
[CI](../.github/workflows/verify.yml) for the Ubuntu packages. Record
the actual OS and architecture. The constraints reproduce the reference
Python dependency versions, while platform-specific dependencies, native
libraries and compiler tools may differ.

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt -c packaging/constraints-py312.txt
python -m pip check
python -m pytest tests
python test_cli.py
python test_custom_auth.py
python test_pipeline.py
python -m build
python packaging/freeze.py
dist/Siftwarden/Siftwarden --smoke
tar -czf dist/Siftwarden-linux-x86_64.tar.gz -C dist Siftwarden
(cd dist && sha256sum *.whl *.tar.gz > SHA256SUMS && sha256sum -c SHA256SUMS)
```

The build frontend creates the wheel from the source archive. Use the
following clean-install test outside the checkout to avoid importing
the source tree by accident. Keep the temporary environment if desired.

```sh
target=$(mktemp -d)
python -m venv "$target/venv"
"$target/venv/bin/python" -m pip install dist/*.whl -c packaging/constraints-py312.txt
(
  cd "$target" || exit 1
  . venv/bin/activate
  python -m pip check
  python -c 'from core.threat_engine import RULES; assert RULES'
  siftwarden-cli rules
  siftwarden --smoke
)
```

For a regular launch, omit `--smoke`. For the Linux bundle, extract
the reviewed tarball into an empty user-owned directory and run
`./Siftwarden/Siftwarden`. Keep its sibling files together.
For a per-user menu entry, place a symlink named `siftwarden`
to this executable on the desktop session's PATH (or expose the
wheel's scripts directory). Copy `packaging/siftwarden.desktop` to
`~/.local/share/applications/` and `sentinel/icon.png` to
`~/.local/share/icons/siftwarden.png`. Check for existing files
first. For upgrades, close the app, back up local workspaces, install to
a new directory and switch the launcher after testing. To uninstall,
remove your launcher, symlink, icon and dedicated bundle or venv. Keep
case data until its owner approves deletion.

The PyInstaller one-directory approach keeps shared libraries separately
replaceable, avoids unpacking into temporary directories on every launch
and can use the same build entry on Windows. Linux builds depend on
compatible glibc and system GUI libraries. Do not infer portability to
older distributions. AppImage and Debian archive support are unverified.
No Docker daemon is needed. Container distribution is outside this beta.

## Windows x64

Use the [verification workflow](../.github/workflows/verify.yml) on the
review branch. Windows packaging requires x64 CPython 3.14.11, MSVC with
the Windows SDK and Inno Setup 6. Keep the original Python installation
unchanged. A plain Python installation includes a different SQLite build.

1. Run the sqlite job on Ubuntu. Check the source archive digest before
   unpacking. Generate sqlite3.c and retain the header and resource script.
2. On Windows, install the constrained requirements into a disposable
   interpreter. Check all three generated inputs against the workflow
   digests in sqlite-src. From the repository root run
   `packaging\build-sqlite.cmd` and copy sqlite-src/sqlite3.dll into the
   private interpreter's DLLs directory. Confirm Python reports SQLite
   3.55.0 and OpenSSL 3.5.10. Run the full suite with this interpreter.
3. Follow the workflow's PATH restriction during `python packaging/freeze.py`.
   It generates build/retire.iss from the preserved Beta 2 manifest.
   Verify the bundle with PowerShell 7 and packaging/verify-runtime.ps1
   before compiling packaging/windows.iss with ISCC. Check installed
   hashes again after upgrading. Unknown extra binaries fail review.
   Retire only hash-matched Beta 2 components and known Beta 2 or 3 application executables.

Stop on any failure. The standalone directory must remain intact.
Review the installer in an isolated standard-user VM before distributing.
The per-user target is `%LOCALAPPDATA%\Programs\Siftwarden`, with a
Start menu entry and optional desktop shortcut. Close the app and back
up workspaces before an upgrade. Reuse the same location. Check the
upgrade for stale libraries. Remove via Windows Installed apps.

The Windows CI job installs the pinned Beta 1 baseline and launches it in a
Unicode path with spaces. It creates a synthetic investigation with the prior
source, installs Beta 2 over Beta 1 and upgrades through Beta 3 to Siftwarden 1.0 Beta 7. A separate check opens a workspace from Beta 4 source and compares its database digest. The Beta 4 installer was not retained. CI checks
the executable versions and opens
a copy of the investigation at two scales with a restricted PATH. It removes
the app and compares the original database digest. Separately
test the installer interactively on a clean offline Windows host without
Python, using a Unicode profile and a non-English locale. Import the
synthetic log, inspect a detection, create a case, export and reopen the
report, restart and verify persistence. Exercise an upgrade from a previous
version when available. Verify shortcuts, no elevation requirement and
uninstall without deleting evidence. An installer build or a reinstall
of one version cannot establish those results.

The upgrade job requires pinned Beta 2 and 3 installer artifacts. If either
expires, restore the same verified bytes through an authorized review
channel and check both pinned hashes before use. Never silently skip
an unavailable baseline or use an unverified replacement.

## Review and publication

1. Run review on the exact release commit. Resolve test, static analysis,
   dependency audit and secret scan findings. Confirm the source archive
   contains only intended source, tests, documentation and sample data.
   Check every dynamically loaded component, license and corresponding
   source obligation. The notices collected by `packaging/freeze.py`
   are incomplete until manually reconciled with the frozen binary inventory.
   Do not choose a project license on someone else's behalf.
2. Keep the version in pyproject.toml, packaging/version.txt and
   packaging/windows.iss aligned. Start the verification workflow manually
   for desktop artifacts. Check each job separately. Retrieve the project review
   archive within seven days, verify its SHA256SUMS and retain a signed
   or otherwise independently authenticated manifest for release.
3. For a future **authorized** PyPI upload, configure a protected GitHub
   environment named `pypi` requiring an independent reviewer. In PyPI
   configure a pending trusted publisher for `siftwarden-desktop`, owner
   `hasanlitural`, repository `cybersentinel`, workflow `verify.yml` and
   environment `pypi`. Only after authorization add the following job to
   that workflow. Ensure the selected tag and Linux artifact are from the
   reviewed commit. No long-lived registry token is required.

```yaml
  publish:
    needs: [checks, test]
    if: github.ref_type == 'tag' && github.event_name == 'push'
    environment: pypi
    runs-on: ubuntu-24.04
    permissions:
      id-token: write
    steps:
      - uses: actions/download-artifact@37930b1c2abaa49bbe596cd826c3c89aef350131
        with:
          name: Siftwarden-Beta6-python-Linux
          path: reviewed
      - run: |
          (cd reviewed && sha256sum -c SHA256SUMS)
          mkdir dist
          cp reviewed/siftwarden_desktop-*.whl reviewed/siftwarden_desktop-*.tar.gz dist/
      - uses: pypa/gh-action-pypi-publish@7245906fb61fa33a13554f9d5fb856fe61758086
```

4. Approve only the tested version. Confirm that PyPI shows both expected
   hashes and perform another clean installation. When authorized to
   create a GitHub release, create a new draft at the reviewed tag,
   attach the matching artifacts and checksums, include exact test
   platforms, security results, known limitations and upgrade instructions.
   Mark beta versions as prereleases. Never replace an existing release.

## Reviewing beta artifacts

The desktop-beta-* branches exercise standalone builds and retain the
runtime inventory. The upload step now stages only the project wheel,
source distribution and matching SHA256SUMS. Check the workflow SHA and
artifact digest before checking the two payload hashes. The staging guard
rejects common native formats, nested wheels and archive links in the
source distribution. It cannot establish license compliance.

Earlier public CI runs included the combined binaries. Treat those
artifacts as accessible to repository readers until expiry. Keep new
standalone builds in a private review environment until rights and
security checks are complete. Do not attach them to a release.
