# Siftwarden 1.0 Beta 6 for Windows x64

## Graphical installation

[Download the verified setup ZIP](https://github.com/hasanlitural/cybersentinel/actions/runs/50811334421/artifacts/17442885993)
while GitHub retains it. GitHub may require sign-in. Use **Extract All**.
The final installer is **Siftwarden-Setup.exe** from [d8a1cc3](https://github.com/hasanlitural/cybersentinel/tree/d8a1cc379f5f1839ba7a3437ae1610bfff3fac38).
Discard earlier Beta 6 test copies. The previous setup failed extraction
with a short Windows temporary path.

This unsigned evaluation build needs Windows x64, its built-in .NET
Framework, internet during installation and about 3 GB of free space.
It needs no manual Python, PowerShell or command prompt setup. Use a
disposable standard account with synthetic logs. Keep security controls
enabled. Stop if Windows blocks execution or asks for elevation.

1. Close earlier versions. Back up existing cases before first launch.
   The online edition installs separately and shares workspace selection.
2. Compare the **EXE** SHA-256 using a trusted graphical checksum utility.
   The expected value is
   `31b202a798e5482e48364fb9e9d5b175d3c38f4da994f40575558c7ff9aba50c`.
   Stop on any mismatch.
3. Double-click **Siftwarden-Setup.exe**. Review the publisher downloads
   and license. Select Install. The wizard downloads Python and 24 locked
   packages, verifies each digest and tests its private runtime before
   installing. A failed download requires a retry with internet access.
4. Finish setup. Open **Siftwarden Beta 6** from Start. Save the
   [synthetic log](https://raw.githubusercontent.com/hasanlitural/cybersentinel/d8a1cc3/docs/demo.log.sample)
   locally, then disconnect. In a training workspace press Ctrl+O,
   select the file and use Auto. Check 40 events, two findings and the
   [linked evidence](reports.md#walk-through-the-evidence). Verify that
   a redacted report contains counts only.
5. Close the app. In Windows Settings → Apps → Installed apps, remove
   the Siftwarden Beta 6 online edition. Check that its shortcut is gone.
   Workspaces remain in the user's data directory. Keep earlier backups.

## What was tested

[Windows Server 2025](https://github.com/hasanlitural/cybersentinel/actions/runs/50811334421)
tested the same EXE on two profiles. On the first, setup ran with a short
TEMP path. Opening the Start menu shortcut produced a responsive window
titled Siftwarden 1.0 Beta 6. The program closed normally. Removal
preserved the database SHA-256. A fresh non-admin Unicode account
requested German culture, checked the shortcut target and arguments,
and ran the installed app at 125% and 200% Qt scale. Both profiles used
a restricted PATH and outbound firewall blocks for the private Python
executables and uninstaller. The installed smoke test checks Qt, YAML,
log ingestion, detection, anomaly analysis and PDF output. A separate
[negative control](https://github.com/hasanlitural/cybersentinel/actions/runs/50811886160)
rejected an incorrect Python SHA-256 before installation.

The runner had build tools and network access. Setup was automated.
A human walkthrough of the wizard, physical mixed-DPI transitions,
Narrator and a clean consumer Windows host remain unverified.

## Distribution boundary

The [installer source](../packaging/online.iss) uses unmodified Inno Setup
6.7.1 by Jordan Russell and Martijn Laan under its
[redistribution terms](https://github.com/jrsoftware/issrc/blob/is-6_7_1/license.txt).
It preserves the engine's attribution and web addresses. The payload is
the original MIT application wheel, icon, license and project-written
managed extractor. CI rejects embedded native payloads in the wheel.
The operating system supplies .NET. No Python, Microsoft runtime,
Qt, OpenMP or other vendor wheel is inside the distributed setup.

During setup the computer contacts www.python.org for
[CPython](https://github.com/hasanlitural/cybersentinel/actions/runs/50808363089)
and files.pythonhosted.org for the [publisher files](../packaging/windows-py314.urls)
with [locked hashes](../packaging/windows-py314.lock). Publishers see normal
download metadata. Preserve their license files. Do not redistribute
the resulting installed directory. This review covers the payload
boundary and published terms. It does not certify downstream deployments.

The installed online runtime reported OpenSSL 3.5.10 and SQLite 3.50.4.
PySide6 and Shiboken each supplied OpenMP 14.24.28127.4. Scikit-learn
supplied 14.52.37029.0. This inventory differs from the separate frozen
candidate. Older vendor components still require advisory review. Use
only synthetic data. No stable or enterprise security clearance is claimed.

## Regression evidence

The [application matrix at 5e0a741](https://github.com/hasanlitural/cybersentinel/actions/runs/50810214375)
passed 325 tests on each Ubuntu interpreter, 3.11 and 3.12. Windows 3.12
and 3.14.11 each passed 322 with four symlink and POSIX skips. Debian
coverage was 90%. Legacy scripts, static checks, the [headless job](https://github.com/hasanlitural/cybersentinel/actions/runs/50810214276),
and Linux smoke passed. The online setup changed extraction after this
matrix. Its separate Windows run tested the unchanged desktop source.

The frozen candidate passed clean install, the Beta 1 → 2 → 3 → 6
installer chain, Beta 4 workspace checks, standard-user smoke and removal.
There was no direct Beta 5 installer upgrade test. The frozen candidate
is withheld. Its CycloneDX inventory passed schema and runtime checks.
Of 311 native files only the executable and rebuilt SQLite changed hashes
from Beta 5. A pip-audit check of 31 build pins returned no known advisories
on December 21. This result excludes native advisory coverage.

PyInstaller warned about sklearn.utils._heap and scipy.special._cdflib.
Inspection of the pinned Windows wheels found a Cython _heap.pxd declaration
and a SciPy test file, with no importable modules at those paths. Both
installed builds tested the binomial CDF at (1,3,0.5) against 0.5 and
required both Isolation Forest and LOF to flag only the planted outlier
among 100 observations. The warnings remain visible. These checks cover
the application paths, not every library function or optional OpenGL.

On Debian, the earlier Beta 5 project wheel created a Unicode workspace,
Light preference, saved case with evidence and backup. The Beta 6 wheel
reopened it and restored a separate case. The incident, detections and
event reports were identical. Original database and backup hashes were
unchanged. Keep pre-upgrade backups before importing any Sysmon rules.
