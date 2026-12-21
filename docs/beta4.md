# Siftwarden 1.0 Beta 4 verification

The [tested revision](https://github.com/hasanlitural/cybersentinel/tree/7a879fbb2a6a25d74ce30f3458f621df8007a12a)
is 7a879fb. Later main branch commits can differ even when the package
version is unchanged. All builds are unsigned.

## Personal Windows test

Download the [Windows personal test ZIP](https://github.com/hasanlitural/cybersentinel/actions/runs/50663150660/artifacts/17381391135)
while retained by GitHub Actions. Sign-in may be required. Compare the
SHA-256 of the original ZIP before extracting.

~~~powershell
$zip = '.\Siftwarden-Beta4-Windows-personal-test.zip'
if ((Get-FileHash $zip -Algorithm SHA256).Hash -ne 'e575987190fa7bae77ac9bfb83b8dd98904b6c4226fd2d867db42c2fa6dba9ea') {
    throw 'Unexpected Windows archive'
}
Expand-Archive -LiteralPath $zip -DestinationPath .\SiftwardenReview
Set-Location .\SiftwardenReview
~~~

Follow the [wheel instructions](windows-wheel.md) in a new standard-user
test account with x64 CPython 3.14.11. The ZIP contains the application
wheel, dependency hashes, an exercise log, license, guide and checksums.
Obtain locked dependencies separately before going offline. Import
demo.log.sample with Auto in a fresh training workspace. Expect 40 events.
Compare the failures at records 33–37 with the successful login at 38.
Use synthetic data only. [Back up older cases](storage.md#upgrading-to-siftwarden)
before opening an existing profile. If the artifact expires, the source
revision above remains available. Rebuilt files require new hashes.

The [wheel job](https://github.com/hasanlitural/cybersentinel/actions/runs/50663150660)
installed without an index after fetching dependencies, checked dependencies
and launched both the module and installed executable outside the checkout.
The wheel SHA-256 is
`88795cf20a4b43b1ea4cca07c38cafc39eac39d2403cbeee7e6ebb9c6e8f4281`.
All packaged Python files matched the checkout after normalizing line endings.

## Direct workspace and backup compatibility

On December 21, verified the three preserved CyberSentinel wheel hashes
against their original manifests. In separate Python processes on Debian
13, each earlier wheel created a Unicode-named workspace with the sample,
a note, a saved search, a Light theme preference and a legacy backup.
The extracted Siftwarden Windows wheel ran under Python 3.12 with Qt
6.12.1 offscreen. For each version the window selected the existing case
and Light theme without creating a parallel Siftwarden directory.

Restoring each backup to a fresh name passed the SQLite integrity and
reference checks. The session, incident, detection and event reports from
the original and restored cases matched the corresponding older wheel's
report. The original database and backup bytes remained identical.
These were synthetic data checks using the Python modules. Windows setup
and application launch were tested separately below.

## Standalone installer and upgrade scope

The [Windows build](https://github.com/hasanlitural/cybersentinel/actions/runs/50663150658/job/156330325192)
verified the pinned historical installers, installed Beta 1, upgraded through
Betas 2 and 3 to Siftwarden 1.0 Beta 4 in an explicit Unicode path and
checked version 1.0.0.4. The known Beta 3 executable was absent afterward.
The app opened a copy of the original synthetic case at 100% and 150%
scaling with a restricted PATH. The original database hash survived removal.
This sequence does not establish direct upgrades from every older version
or automatic discovery of every custom installation directory.

A fresh non-admin Unicode profile passed default installation, Start menu
shortcut, smoke and removal with German culture requested and outbound
firewall rules for the three executables. Scaling was 125% and 200%.
The runner still had development tools and network access. A disconnected
consumer Windows host, Narrator output and physical mixed DPI remain open.

The standalone setup SHA-256 recorded in CI was
`90d423aacfba5ff7e6445e8f5fd613c3272676ba41506ccf08122f50cc37a4b5`.
CI retained runtime metadata only for that build. The setup file is absent
from the personal ZIP. Do not compare that digest to the wheel.

The Windows CycloneDX 1.5 inventory passed schema and runtime checks.
Of 311 native files, 282 had distribution or notice attribution, 27
matched CPython reference bytes and the remaining two were the rebuilt
SQLite library and Siftwarden executable. All 309 shared native files
apart from SQLite matched the earlier candidate by path and digest.
The Python inventory audit found no known advisories on December 21, 2026.
That audit cannot establish native security or redistribution rights.
[Microsoft runtime dependencies](windows-wheel.md#deployment-decisions)
remain present. Keep combined Windows and Linux packages out of distribution.

## Regression checks

The [matrix](https://github.com/hasanlitural/cybersentinel/actions/runs/50663150658)
passed 277 tests each on Ubuntu 3.11 and 3.12. Windows 3.12 and 3.14.11
each passed 274 including EVTX with four symlink and POSIX skips. The three
legacy scripts, history scan, Ruff, mypy, Bandit, Python audit and Linux
standalone smoke passed. The [headless container](https://github.com/hasanlitural/cybersentinel/actions/runs/50663150569)
also passed. The [Python archives](https://github.com/hasanlitural/cybersentinel/actions/runs/50663150658/artifacts/17381460761)
contain a source distribution and a pure wheel, without bundled native runtimes.
