# CyberSentinel 1.0.0b2 · Windows x64 personal test

**Use a disposable offline VM with synthetic data only.** The original build contains runtime versions that predate security fixes. See the [component review](licensing.md#installed-windows-review--december-20-2026). Do not use real case files or connect to production systems.

Sign in as a standard user. This
installer is unsigned. Keep Windows security controls enabled. Stop if the
hash differs, if security software blocks installation or if elevation is requested.

1. Place CyberSentinel-Setup.exe, SHA256SUMS and [demo.log.sample](demo.log.sample) in one folder.
   In PowerShell run the following from that folder.

   ~~~powershell
   $hash = (Get-FileHash .\CyberSentinel-Setup.exe -Algorithm SHA256).Hash
   $expected = @(Select-String -Path .\SHA256SUMS -Pattern '^[0-9a-f]{64} [ *](?:\./)?CyberSentinel-Setup\.exe$')
   if ($expected.Count -ne 1 -or $expected[0].Line.Substring(0,64) -ne $hash) { throw 'Installer check failed' }
   ~~~

2. Close previous instances and back up workspaces. Install as a normal user.
   For an upgrade reuse the prior folder. Check the Start menu shortcut.
3. Disconnect networking. Launch CyberSentinel. Create a training workspace,
   press Ctrl+O and import demo.log.sample with Auto and default rules.
4. Confirm 40 events. Open AUTH-001 under Threat detection and compare events
   33–37 with the later success at 38. Use the activity interval selector with
   the keyboard. Check that the selected time and rows agree.
5. Create an incident, add a note and export an aggregate PDF. Reopen the PDF.
   Restart CyberSentinel and confirm that the note and evidence remain.
6. At 100% and 150% scaling check labels, focus and scrolling. Remove via
   Installed apps. Confirm that the executable and shortcuts disappear and
   user-owned data remains. Remove disposable training data separately.

Record the OS build, locale, scale, version, digest, expected and observed
results. Share only redacted synthetic reproductions. Report security issues
privately as described in [SECURITY.md](../SECURITY.md).
