# Workspace care

Each workspace is a separate local SQLite database. Use a private account and volume encryption. Database contents, backups and exports include plaintext evidence and can identify users. Keep them out of shared or synchronized folders. On POSIX, new workspace directories request mode 0700, and database and snapshot files use 0600. On Windows, secure the parent directory with your account's ACLs. The program supplies no encryption or access control between people sharing one account.

## Upgrading to Siftwarden

Before upgrading, stop monitoring, make a backup in the old application,
verify it and close the application. Keep that original backup. Install
the new Python distribution in a separate virtual environment because
both versions provide the same modules. `siftwarden` and `siftwarden-cli`
are the current commands. `cybersentinel` and `cybersentinel-cli` remain aliases.

New installations use `%LOCALAPPDATA%\Siftwarden` on Windows and
`$XDG_DATA_HOME/Siftwarden` (normally `~/.local/share/Siftwarden`) on Linux.
If the Siftwarden folder has no case database or window settings,
the desktop uses the sibling `CyberSentinel` folder in place when it
contains either. No automatic copy, rename or merge occurs. When both
contain data, the Siftwarden folder takes precedence. Use the older app
separately to back up missing cases, then restore under fresh names.
Never run both versions against a shared case at the same time.

Siftwarden reads legacy `.csbackup` files and creates `.swbackup` files.
Earlier versions cannot read the new header. Check case names and
session counts before continuing. For installer upgrades, keep the
existing installation directory. Replace old pinned shortcuts with
`Siftwarden.exe`. Do not delete either data folder during cleanup.

## Backup and recovery

1. Stop monitoring and let pending analyses finish. Select a **new local file** for a backup. Allow free space for the snapshot and the eventual restored database. Use a local filesystem supporting hard links, such as NTFS or ext4.
2. Store the file securely. Restore **only a trusted backup** from a supported version, under a **new workspace name**. An embedded SHA-256 digest detects accidental changes. Anyone who can edit the backup can recompute that digest.
3. Run the integrity check on the new workspace. Inspect session counts, a known incident timeline and a few linked events before removing any old copy. Existing workspaces are never merged or overwritten.

Snapshots capture committed sessions, evidence, detections, anomaly and IP results, incident histories, export records, saved searches and rule revisions. Exported reports, source files and desktop window settings remain separate. An interrupted import rolls back. Previously committed live monitoring batches can survive a crash. A saved Monitoring status alone does not restart a watcher.

The version 1 logical format has a header, one UTF-8 JSON array per row and a final digest. It contains no SQL. Restore uses bound values and a fresh schema, validates rule revisions and checks SQLite integrity before publishing a complete database. The reader limits rows to 32 MiB and files to 8 GiB. Interrupted writes can leave private staging directories. These checks cannot establish the provenance or correctness of a record.

## Retention

Pruning is manual. The cutoff is based on session creation in UTC, independent of timestamps in the imported logs. It removes sessions marked Complete or Stopped older than the chosen number of days, **including their incidents, notes and linked evidence**. Back up any open investigations first. Other states, saved searches, rule revisions, standalone backups and exported files remain. Review these separately when disposing of data. SQLite can reuse deleted space without shrinking the file. Secure deletion of database pages cannot guarantee physical erasure on journaled filesystems, snapshots or SSDs.

## Database notes

The workspace uses schema version 1, foreign keys with cascading deletes and indexes for session order, event identifiers and source addresses. SQLite's rollback journal keeps committed work portable in one database file after close. WAL might improve concurrent reads, but the current single-writer workflow avoids additional log and checkpoint files. Avoid simultaneous writers or backups during monitoring. A busy operation may fail after a two-second wait. Stop the writer and retry. A schema or integrity failure warrants preserving the original files offline and restoring a trusted copy.

## File identity after Beta 2

New databases request 0600 at creation. Each operation checks for a single,
regular file with the original device and file identity before and after
opening in SQLite read/write mode without implicit creation. A removed,
replaced or hard-linked database requires investigation. Close the application,
preserve both files and verify their provenance before reopening. Never use
hard links as backups. The logical snapshot process publishes a new file
and discards the temporary link before returning.

These checks assume a trusted private directory. A process with equivalent
permissions can still modify an existing file. The format is unchanged.
Adding database encryption would also need key recovery, protected temporary
files, an authenticated backup format and rollback-tested migration. No
encryption claim is made. Use OS account isolation and disk encryption.

Beta 6 compares the opened backup's identity, byte size and modification
time with the selected file before reading it. Substituting a different
valid file during open aborts restore. This protects against accidental
replacement and some local races. It cannot authenticate a backup or
protect a compromised account. Keep snapshots on encrypted private
storage. No encryption key or automatic database migration was introduced.
