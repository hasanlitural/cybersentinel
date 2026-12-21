# Siftwarden 1.0 Beta 7 · evaluation

- [Install on Windows x64](docs/beta7.md) with verified SQLite 3.55.0 and a single OpenMP runtime.
- Import saved binary journals with Linux journalctl and inspect Dovecot authentication evidence.
- Reach results with Ctrl+L. Clear the previous record while linked evidence loads.
- Avoid serializing every stored event twice. Review [performance and detection results](docs/beta7-comparison.md).

# Siftwarden 1.0 Beta 6 · in review

- [Install graphically on Windows](docs/beta6.md) using verified publisher downloads.
- Compare scoped Sysmon and Security records. Replay late events in UTC during monitoring.
- Recover numbered rotations with unread input and reject substituted backup files.
- Stream complete JSON, HTML and CSV reports. Block incomplete PDF exports.
- Fix repeat sidebar toggles after Reduce motion is enabled.

# Siftwarden 1.0 Beta 5 · in review

- [Test the Windows wheel](docs/beta5.md) in a separate workspace.
- Import a limited Windows Security Sigma selection and check ATT&CK
  references against [independent exercises](docs/scenarios.md).
- Correlate files in UTC order while preserving original event IDs.
- Sample across a session for anomaly review. Both options are opt-in.
- Mark a monitor session partial when the final check detects late changes.

# Siftwarden 1.0 Beta 4 · in review

- Use the [5fc36bf Windows test kit](docs/beta4.md#personal-windows-test).
  Earlier Beta 4 artifacts share the version number. Verify the ZIP digest.
- Tab and Shift+Tab leave result tables and notes. Use arrows to select a row.
- Preserve HTTP 400 peer and status fields when the request is incomplete.
- Reuse event data across overview charts without changing database schemas.
- New identity, desktop mark, launcher, reports and Windows installer.
- `siftwarden-desktop` provides the new commands and both old entry points.
- Reuse existing case files and preferences in place. Read legacy backups
  and validate the checksum against the original header. See the
  [migration guide](docs/storage.md#upgrading-to-siftwarden).
- Preserve the Windows installer ID. Retire only identified old executables.
  Combined binary distribution remains on hold.

# Source after Beta 3

- Retain conflicting Nginx client fields for review without attributing a
  peer. Recognize additional Apache IPv6 and syslog error formats.
- Report unread bytes during monitoring. Warn on stop or rotation with
  known unread data and preserve the reason in session history.
- Verify the preserved installer under a fresh Windows standard account.
  Exclude combined standalone binaries from new CI artifact uploads.

# 1.0.0b3 · unsigned review candidate

- Update Qt to 6.12.1 and Windows packaging to CPython 3.14.11,
  OpenSSL 3.5.10 and SQLite 3.55.0. Settings lists loaded versions.
  Check obsolete Beta 2 libraries against their original hashes on upgrade.
- Preserve the PAM remote host when a username contains peer-like text.
  See [independent comparisons](docs/scenarios.md).
- Read saved EVTX through the Windows event API. Import Linux journal JSON
  exports offline. Keep host provenance for SSH failures and disconnects.
- Monitor multiple named logs or a bounded folder. Check a selected IP
  against a local address list. Import a strictly limited global keyword
  from Sigma JSON. See the [training exercises](docs/exercises.md).
- Reject replaced or hard-linked workspace files. Verify the affected
  database before reopening. No schema migration is required.
- Expose full workspace names and current sidebar actions to accessibility
  clients. Review [current status](REQUIREMENTS.md) and [CI](PROGRESS.md)
  for evidence and remaining limitations.

These changes are outside the 1.0.0b2 review binaries. No new release
version or registry upload has been assigned.

# 1.0.0b2 · review build

Adds keyboard access to UTC intervals, safer monitoring across rotation, explicit partial sessions, disk exhaustion tests, evaluation of all 22 rules and native component inventories. The installer checks use a Beta 1 baseline and disposable investigation. Back up workspaces before upgrading.

# 1.0.0b1 · review build

The first native desktop beta adds file import, evidence-linked detection,
model comparison, local IP scoring, incident timelines and workspace recovery.
The CLI remains available with bounded file access and safer report handling.

Existing CLI users can install alongside their original logs. Import original
files into a new workspace. Prior batch reports cannot reconstruct a case.
Back up the current database before upgrading. Restore into a new workspace
and compare event counts and notes before deleting the original.

The installer is unsigned. See [release checks](docs/release.md) and
[known limitations](README.md#analysis-boundaries) before deployment.
