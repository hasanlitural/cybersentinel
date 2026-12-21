# Siftwarden 1.0 Beta 7 · internal frozen build checks

For the graphical publisher-download installer use the [Beta 6 guide](beta6.md). The instructions below apply only to the separate restricted build.

**Use a disposable offline VM with synthetic data only.** Native component and redistribution review is still open. Keep this build private. Do not use real case files or connect to production systems.

Sign in as a standard user. This
installer is unsigned. Keep Windows security controls enabled. Stop if the
hash differs, if security software blocks installation or if elevation is requested.

1. Place Siftwarden-Setup.exe, SHA256SUMS and [demo.log.sample](demo.log.sample) in one folder.
   In PowerShell run the following from that folder.

   ~~~powershell
   $hash = (Get-FileHash .\Siftwarden-Setup.exe -Algorithm SHA256).Hash
   $expected = @(Select-String -Path .\SHA256SUMS -Pattern '^[0-9a-f]{64} [ *](?:\./)?Siftwarden-Setup\.exe$')
   if ($expected.Count -ne 1 -or $expected[0].Line.Substring(0,64) -ne $hash) { throw 'Installer check failed' }
   ~~~

2. Disconnect networking. Close previous instances and back up workspaces. Install as a normal user.
   For an upgrade reuse the prior folder. Check the Start menu shortcut.
3. Launch Siftwarden. Open Settings and use Tab to reach About.
   Verify Siftwarden 1.0 Beta 7, Python 3.14.11, Qt 6.12.1, SQLite 3.55.0 and OpenSSL
   3.5.10. Stop on any mismatch. Create a training workspace,
   press Ctrl+O and import demo.log.sample with Auto and default rules.
4. Confirm 40 events. Open AUTH-001 under Threat detection and compare events
   33–37 with the later success at 38. Use the activity interval selector with
   the keyboard. Check that the selected time and rows agree.
5. Create an incident, add a note and export an aggregate PDF. Reopen the PDF.
   Restart Siftwarden and confirm that the note and evidence remain.
6. Repeat with Narrator and keyboard only. Record inaccessible labels or
   focus traps. At 100% and 150% scaling check labels, focus and scrolling.
   When available, move between displays without restarting. Try a Unicode
   account name on a non-English Windows installation without developer tools.
7. Remove via
   Installed apps. Confirm that the executable and shortcuts disappear and
   user-owned data remains. Remove disposable training data separately.

Record the OS build, locale, scale, version, digest, expected and observed
results. Share only redacted synthetic reproductions. Report security issues
privately as described in [SECURITY.md](../SECURITY.md).

## Automated coverage and remaining manual check

[Review run 50658650728](https://github.com/hasanlitural/cybersentinel/actions/runs/50658650728)
used the archived CyberSentinel Beta 3 installer on Windows Server 2025. A new standard
account had a Unicode profile name. The script requested German regional
settings, restricted PATH and installed outbound firewall rules for the
setup, application and uninstaller. Default installation, Start menu
shortcut, synthetic smoke at 125% and 200%, and removal passed.

The host still had network access and development tools. It cannot establish
how a clean disconnected consumer PC behaves, verify speech output or test
dragging between displays. Keep those results separate. For issue 6,
record the first unreachable control, the keys used, expected focus,
actual Narrator speech and whether restarting at the second scale helps.
Do not attach private event data.
