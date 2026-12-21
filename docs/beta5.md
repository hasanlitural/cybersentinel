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
