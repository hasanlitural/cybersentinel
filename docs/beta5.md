# Siftwarden 1.0 Beta 5 verification

The [tested revision](https://github.com/hasanlitural/cybersentinel/tree/e1304cfbc8c8ca179d8650138c674488d5cc63ee)
is e1304cf. Later main branch commits can differ even when the package
version is unchanged. All builds are unsigned.

## Personal Windows test

Download the [Windows personal test ZIP](https://github.com/hasanlitural/cybersentinel/actions/runs/50757838153/artifacts/17419526957)
while retained by GitHub Actions. Sign-in may be required. Compare the
SHA-256 of the original ZIP before extracting.

~~~powershell
$zip = '.\Siftwarden-Beta5-Windows-personal-test.zip'
if ((Get-FileHash $zip -Algorithm SHA256).Hash -ne '2b25b66a01b0422f6b9a9c94240eff868651d786543d8324493fb334cb849c5b') {
    throw 'Unexpected Windows archive'
}
Expand-Archive -LiteralPath $zip -DestinationPath .\SiftwardenReview
Set-Location .\SiftwardenReview
~~~

Follow the [wheel instructions](https://github.com/hasanlitural/cybersentinel/blob/e1304cf/docs/windows-wheel.md) in a new standard-user
test account with x64 CPython 3.14.11. The ZIP contains the application
wheel, dependency hashes, an exercise log, license, guide and checksums.
Obtain locked dependencies separately before going offline. Import
demo.log.sample with Auto in a fresh training workspace. Expect 40 events.
Compare the failures at records 33–37 with the successful login at 38.
Use synthetic data only. [Back up older cases](storage.md#upgrading-to-siftwarden)
before opening an existing profile. If the artifact expires, the source
revision above remains available. Rebuilt files require new hashes.

The [wheel job](https://github.com/hasanlitural/cybersentinel/actions/runs/50757838153)
installed without an index after fetching dependencies, checked dependencies
and launched both the module and installed executable outside the checkout.
The wheel SHA-256 is
`5cff1eded916a9e9ab08c0bd55997b3bef6c1ed16d63efeef586ac5678f56cee`.
All packaged Python files matched the checkout after normalizing line endings.

The kit also includes [the task exercise](exercises.md#can-identical-windows-event-ids-mean-different-things).
Use a separate workspace. Earlier versions cannot read new scoped rule
revisions. Keep a pre-upgrade backup for rollback.

## Workspace continuity

On Debian the Beta 4 wheel wrote an Équipe workspace, Light preference,
incident, evidence and backup. The Beta 5 wheel opened the workspace in
Qt and restored a separate copy. Both reports retained the events,
detections and incident. The original database and backup bytes matched.
See [earlier upgrade checks](beta4.md) for legacy workspace behavior.

## Windows installer and runtime review

The [Windows 2025 job](https://github.com/hasanlitural/cybersentinel/actions/runs/50757839115/job/156629784646)
built and removed an unsigned installer. It passed a fresh install and
the Beta 1 → 2 → 3 → 5 upgrade path. Beta 1 and Beta 4 source-generated
workspaces retained their original database digests. A direct installer
upgrade from Beta 4 remains unverified because its setup was never retained.
A separate standard-user check used a Unicode account, German culture
requested, 125% and 200% Qt scaling, a Start menu shortcut and outbound
firewall rules for setup, app and uninstaller. The runner has development
tools and network access. A disconnected consumer machine, Narrator and
mixed physical displays remain open.

The setup digest recorded before runner disposal was
`8cc7820c8ec86b3542698830d64d3338efe7a48493518eb5162eaa5b7c481b56`.
Only [inventory metadata](https://github.com/hasanlitural/cybersentinel/actions/runs/50757839115/artifacts/17419647076)
was uploaded for the frozen build. The CycloneDX 1.5 schema and runtime
checks passed. Of 311 files, 282 had distribution or notice attribution
and 27 matched CPython reference hashes. Only Siftwarden.exe and the
rebuilt sqlite3.dll changed digest from Beta 4. A fresh pip-audit check
of 31 Python pins returned no known advisories on December 21, 2026.
Native advisory coverage, [runtime permissions](windows-wheel.md#deployment-decisions)
and corresponding source obligations remain separate gates. Keep combined
Windows and Linux builds out of public distribution.

## Regression results

The [test matrix](https://github.com/hasanlitural/cybersentinel/actions/runs/50757839115)
passed 313 tests each on Ubuntu 3.11 and 3.12. Windows 3.12 and 3.14.11
each passed 310 with four symlink or POSIX skips. Local Debian coverage
was 90%. The Windows logs include deprecation warnings for Qt drag events
and legacy date parsing. Packaging warned about optional OpenGL collection
and missing scikit-learn and SciPy hidden imports. Smoke coverage cannot
establish that every optional packaged path works.

The [offline container](https://github.com/hasanlitural/cybersentinel/actions/runs/50757839186)
passed. The [Python archives](https://github.com/hasanlitural/cybersentinel/actions/runs/50757839115/artifacts/17419780808)
contain the source distribution and a separately built pure wheel. Use
the matching archive manifest for each build.
