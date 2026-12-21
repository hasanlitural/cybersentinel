# Siftwarden 1.0 Beta 7 for Windows x64

## Graphical installation

[Download the verified Windows setup ZIP](https://github.com/hasanlitural/cybersentinel/actions/runs/50887894043/artifacts/17474743945).
Sign in to GitHub if prompted. The artifact expires December 28, 2026
at 20:11 UTC. Use **Extract All**. Only use the copy with the following
digest. Earlier test builds under the same filename preceded an evidence
selection fix.

| File | SHA-256 |
|---|---|
| GitHub artifact ZIP | `6b8c56edec5663d7866d85a1954bceac3b80453f75e1ac05d32fc0d60fd9aeeb` |
| Siftwarden-Setup.exe | `f2c1679aebe3fde6397abd10c94c2d757f19c15ae977c3e9064a7c18ac4ddf14` |

This **unsigned evaluation build** requires Windows x64, the built-in
.NET Framework, about 3 GB free and internet during setup. Use a
disposable standard account with synthetic data. No separate Python,
PowerShell or Command Prompt setup is needed. Keep Windows protections
enabled. Stop on an unexpected elevation request, security block or hash
mismatch. Compare the EXE hash with a trusted graphical checksum utility.

1. Close previous versions and back up your workspaces. Beta 7 installs
   separately and shares existing data. Remove an earlier online Beta 7
   test build before installing this one. Never delete a case to reinstall.
2. Double-click **Siftwarden-Setup.exe**. Review the license and downloads.
   Choose **Install**. The wizard checks prerequisite hashes and tests
   a private runtime. Restart setup if a download fails.
3. Save the [demo log](https://raw.githubusercontent.com/hasanlitural/cybersentinel/60e2e2069191547d0c6d2df35dab5c1ad2efeed8/docs/demo.log.sample)
   locally, then disconnect. Open **Siftwarden Beta 7** from Start.
   Create a training workspace. Press Ctrl+O, select the log and use Auto.
4. Expect 40 events and two detections. Press Ctrl+K, type Threat
   detection and press Enter. Use Ctrl+L then Enter to open evidence
   33–37. Create a training incident. Press Ctrl+E to save a redacted
   summary. Inspect the file for totals and absence of individual records.
5. Close Siftwarden. In Settings → Apps → Installed apps remove the
   Beta 7 online edition. Confirm the shortcut disappears. Workspaces
   and backups remain. Keep them private and encrypted at the disk level.

## Verified scope

[Windows Server 2025](https://github.com/hasanlitural/cybersentinel/actions/runs/50887894043)
built [60e2e20](https://github.com/hasanlitural/cybersentinel/tree/60e2e2069191547d0c6d2df35dab5c1ad2efeed8).
The retrieved 2,343,084-byte EXE matched its internal manifest and
GitHub's outer archive digest. Automated installation used silent wizard
options and a restricted executable search path. The real Start shortcut
opened a responsive Siftwarden 1.0 Beta 7 window. The test blocked outbound
traffic for the installed interpreters and removal program. It measured
[250,000 events](beta7-comparison.md#installed-windows-scale) and compared
the retained database digest after removal.

A separate standard account with a Unicode profile requested German
culture and ran installed smoke checks at 125% and 200% Qt scaling.
These cover offline records, detections, Isolation Forest, LOF, SciPy
and PDF generation. The account received access denied on both read
and write attempts for another user's database and backup. That result
applies to the tested profile directory. It does not imply encryption,
protection against administrators or protection for copies in shared folders.

Review the [security audit](beta7-security.md), [comparison](beta7-comparison.md)
and [desktop audit](../reports/ANTI_AI_SLOP_AUDIT.md). The clean consumer
Windows walkthrough, Narrator and mixed physical displays still need
human verification. Record observations in [issue 6](https://github.com/hasanlitural/cybersentinel/issues/6)
without posting private logs or user paths.
