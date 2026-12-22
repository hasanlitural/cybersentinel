# Make a private Windows x64 offline installer

The installer is **Siftwarden-Setup.exe**. The separate **Siftwarden-Build-Offline.exe**
creates it on a connected Windows x64 computer. Only the builder is distributed.
The installer can then travel to an offline PC under your control. Neither
computer needs a separate Python installation, developer tools or a terminal.
These are unsigned evaluation builds. Use standard accounts and synthetic
logs. Keep Windows security controls enabled. Stop if a security product
blocks the program, Windows asks for administrator rights or a hash differs.

[Download the verified builder ZIP](https://github.com/hasanlitural/cybersentinel/actions/runs/50981467010/artifacts/17513539684).
GitHub may require sign-in. The artifact expires January 21, 2027
at 05:33 UTC. To rebuild, run the [private media workflow](../.github/workflows/offline.yml)
at the desired revision and check its new digest separately.

| Verified file | SHA-256 |
|---|---|
| Builder ZIP | `81aeee08ad201e95e8bb575289f1d245f95a2c1894968c6dd1bcbe507d9ba9c0` |
| Siftwarden-Build-Offline.exe | `ea78b6d5f2d586b7612e768e923778459ce8ae275a28b5ba9e99e27253844263` |

## On the connected computer

1. Extract the builder ZIP. Check the builder EXE's SHA-256 against the
   published value using a trusted graphical checksum utility.
2. Double-click **Siftwarden-Build-Offline.exe**. Read the download and
   license information. Choose an empty private output folder. Allow
   about 4 GB of free space. Choose **Build**.
3. Wait for the runtime checks and compression to finish. Keep the
   generated **Siftwarden-Setup.exe** and **SHA256SUMS** together.
   Save the digest separately in a trusted location. Each build can
   produce a different digest. The builder digest does not verify the
   resulting installer.
4. Copy the installer and checksum to your offline computer. Optionally
   copy the [training log](demo.log.sample). Do not copy an existing
   installation or publish the generated media.

## On the offline computer

1. Compare the copied EXE hash to the saved digest. Close any earlier
   Siftwarden windows and back up your workspaces. Disconnect networking.
2. Double-click **Siftwarden-Setup.exe**. Read the license and choose
   **Browse** on the destination page. Choose a new or empty directory
   on a local fixed drive, up to 100 characters. Use a private folder
   where your account can write and other users cannot change files.
   Network drives, links and folders containing files are unsuitable.
3. Select **Install**, then **Finish**. Launch **Siftwarden Offline** from
   Start. Select a training workspace, press Ctrl+O and open the sample
   with Auto. Expect 40 events and two findings. Inspect evidence IDs
   33–37 and use Ctrl+E to save a redacted PDF.
4. To change the installation location, close the application, remove
   the offline edition via Settings → Apps → Installed apps and run the
   installer again. Removing the offline edition preserves case data.
   Its program directory is separate from the [workspace](storage.md).
   Keep earlier versions closed while working in a shared case.

## Security and distribution

This packaging checkpoint keeps the Beta 7 application identity and
uses a separate uninstall record and shortcut. It leaves the historic
[online build](beta7.md) intact. Both setup programs share the
[folder checks](../packaging/destination.iss). A writable directory
controlled by another user could permit file substitution. Use a
private folder even after verification. Workspaces remain unencrypted.

The [builder](../packaging/make-offline.iss) contacts Python.org,
SQLite.org, files.pythonhosted.org and GitHub at build time. It verifies
SHA-256 for the embedded Python 3.14.11 archive, SQLite 3.55.0,
[22 packages](../packaging/windows-py314.lock) and the Inno Setup
6.7.1 compiler before execution. It uses the Windows .NET Framework
for extraction, tests the staged application and runs the compiler
in portable mode. The [resulting setup](../packaging/offline.iss)
contains the staged files. It has no download step or external installer
and uses its own isolated Python runtime.

The December 22 audit of the previous lock reported
[GHSA-rr9w-vmjp-9cg9](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9)
in Pillow's ImageMath. Siftwarden did not invoke that operation.
The new PDF writer uses pypdf and standard fonts for literal text.
Pillow, ReportLab and the unused charset-normalizer dependency are absent
from the offline runtime. All 22 new pins passed pip-audit without skips.
Python package scanning does not establish native library safety.

The public builder contains the project's MIT wheel, extractor, icon,
installer instructions, notices and unmodified Inno Setup engine.
[Inno Setup](https://github.com/jrsoftware/issrc/blob/is-6_7_1/license.txt)
is by Jordan Russell and Martijn Laan. The generated kit retains publisher
metadata and the GPL and LGPL texts. Qt remains dynamically linked.
Users can replace compatible libraries and debug their changes.
[Microsoft redistribution rights and complete Qt corresponding sources](licensing.md)
remain unresolved for third-party distribution. The workflow keeps
the generated installer on the disposable worker. It uploads only the
builder, checksum and a native file inventory. Never upload private
offline media as a GitHub release asset.

## Verification on Windows Server 2025

The [December 22 run](https://github.com/hasanlitural/cybersentinel/actions/runs/50981467010)
built the installer at 97f3f75 and checked its digest before execution.
The full installer on that disposable runner had SHA-256
`f36ae6e4343ecd65d59bdca36e76625309f72510242aa5f692c0b894541e8531`.
Compare your local installer to its own SHA256SUMS.

The [test](../packaging/test-offline.ps1) created a separate standard
account, restricted PATH to Windows system folders and blocked outbound
traffic by user SID. A TCP connection succeeded for the runner and
returned access denied for the test account. The installer ran silently
in that account. It rejected an occupied folder, then installed to an
empty path containing spaces and accented text. The test checked
the shortcut, notices, SQLite, absence of PIL and ReportLab, two display
scales, analysis, both anomaly models, PDF output and a responsive
desktop window. Uninstall removed the application and shortcut and
preserved the workspace database hash.

The [CycloneDX inventory](https://github.com/hasanlitural/cybersentinel/actions/runs/50981467010/artifacts/17513689309)
passed strict schema validation. The independent archive comparison
matched 498 wheel binaries, 32 interpreter binaries and one SQLite
DLL. Inno generated the remaining uninstaller. To repeat this check
use the evidence kit's installed.cdx.json and interpreter.txt plus
exactly the [locked wheels](../packaging/windows-py314.urls) in an
isolated folder.

```sh
python -m benchmarks.verify_online --offline installed.cdx.json interpreter.txt wheels/*.whl
```

The hosted worker has developer tools installed. A physically
disconnected consumer PC with no development tools, Narrator and
mixed physical displays still requires separate testing.

A [separate UI check](https://github.com/hasanlitural/cybersentinel/actions/runs/50982639013)
compiled the same wizard with a small marker payload. Windows UI
Automation found the Browse button and default path, changed the
visible directory field and verified that the chosen directory received
the marker. The test did not operate the nested folder picker.
