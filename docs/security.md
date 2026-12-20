# Threat model and security review

## Scope and assumptions

This review covers the 1.0.0b1 working tree on Debian 13 with CPython 3.12.
It covers the local desktop data path, legacy CLI, report generation and
workspace handling. It is a source review and targeted regression exercise.
It cannot establish release readiness or establish the safety of a Windows
installer, third-party binaries or a compromised host.

The analyst controls a private OS account, installation, workspace root and
output directories. An adversary may influence filenames, content, event
order and volume, identities and timestamps, and offer misleading rules or
reports. The assets at risk include source evidence, linked investigations,
user identities, analyst notes and the availability and accuracy of triage.
The application has the analyst's filesystem privileges. Run without
elevation. Keep original evidence read-only and independently verify its
provenance before drawing conclusions.

## Trust boundaries

| Transition | Controls reviewed | Remaining exposure |
| --- | --- | --- |
| Log or file drop to parser | Regular file checks, bounded reads and parser provenance. The desktop previews plain text. | Mounted network shares, symlinked parent directories, junctions and race conditions can defeat assumptions about locality. Choose a trusted, local directory. |
| Active file to live session | Local polling, bounded line batches and incremental commits. | Rotation can lose or repeat events. A writer can change data between checks. Stop monitoring before moving files. |
| Event to finding | Time windows and evidence IDs, fixed built-in predicates and validated literal custom rules. The desktop limits rule imports to 2 MiB and 64 rules. | Bad telemetry, delayed arrivals, state eviction, disabled rules or ignored addresses can hide activity. Review rule revisions and original event IDs. |
| Analysis to model | Local fitting with bounded desktop samples, no downloaded model objects. | Repeated or poisoned records can distort the reference distribution. Rankings alone cannot confirm an incident. |
| Analyst to database | Local SQLite, bound values, version checks, foreign keys and transactional writes. The new database directory requests owner-only access on POSIX. | Anyone with the same account can inspect or alter case data. Database records and backups are unencrypted. Restrict Windows directory permissions separately. |
| Backup to workspace | Logical records inserted into a fresh schema, validated rule revisions, integrity checks and a checksum. | A checksum cannot authenticate the sender or validate every nested field. Restore trusted backups only. Do not open a database supplied by another party. |
| Record to display or export | Plain-text record inspection, terminal control escaping, HTML escaping and restrictive content policy, quoted CSV with formula guards, literal PDF rendering. | Unicode lookalikes can mislead. Clipboard managers, shell history, redirected output, reports and synchronized folders may retain sensitive material. Spreadsheet programs may reinterpret text. |
| Installation to execution | Review-only builds, pinned CI actions and release checksum steps. | Installers are unsigned. A digest from the same compromised source cannot prove authenticity. Audit dependencies and native components on the actual release build. |

The analysis code reviewed has no required network service or automatic
reputation upload. Dependency installation, advisory lookups and CI need
network access. Enforce host egress policy independently where required.
Workspace deletion does not remove reports, source logs, backups or saved
copies elsewhere. Consult [workspace care](storage.md) and [report
disclosure options](reports.md). Protect even aggregate reports.

## Findings and changes

- Unescaped evidence and source names reached the CLI HTML template. The
  template now autoescapes values, disallows scripts and discloses its row cap.
- Terminal fields could include untrusted controls. Table output now escapes
  nonprintable values and clamps field widths. Keep the raw log for review.
- Legacy file reads were unrestricted and exports could overwrite the input.
  CLI log paths now require regular files. Exports reject source aliases and
  final-component symlinks. They replace the destination after a successful
  private temporary write. Always choose a new private output filename.
- CLI configuration previously searched ancestor directories and accepted
  invalid thresholds. It now limits the project configuration to 64 KiB,
  reads settings without environment interpolation and validates numeric
  updates before replacing the file. Use a dedicated installation directory.
  Do not put secrets in CLI configuration.
- Structured input could overwrite parser provenance fields. CSV and JSON
  parsing now reserve them. Ordered literal searches replace chained wildcard
  matching for a web indicator. Authentication window counting advances one
  endpoint through sorted timestamps. The CLI override now reaches the
  detector instead of a stale imported constant.

## Limits and open risks

Desktop batch analysis accepts up to 32 inputs totaling 256 MiB, with
250,000 events and an additional normalized storage limit. See
[formats](formats.md) for record limits. The CLI uses an in-memory batch
parser with a 64 MiB file limit, 8 MiB JSON limit, 250,000 line limit,
512-column ceiling and eight million source-cell ceiling. Non-JSON lines
are limited to 65,536 characters including the line ending. These limits
reduce exposure but cannot cap total memory, model time, regular-expression
cost or disk usage. Use smaller inputs and external resource limits for
untrusted datasets. Inspect warnings, input counts and parse errors. The
legacy CLI can skip malformed records or return partial detector results.
Its NET-001 grouping still uses a fixed three-event threshold.

No assurance is provided for secure erasure, forensic chain of custody,
parallel writers, hostile modifications to workspace files, terminal or OS
history, or isolation from processes using the same account. Confirm the
permissions on restored data and the location of all copies. A report can
contain an authentic record of a forged event.

## Verification

Run from the repository root in a clean development environment.

```sh
python -m pytest -q tests/test_legacy_security.py tests/test_ingest.py tests/test_detect.py tests/test_service.py tests/test_backup.py tests/test_export.py
bandit -r sentinel core config utils app.py cli.py packaging
pip-audit --local
```

The targeted tests cover configuration failures, terminal output, symlinks,
special files, malformed imports, rule validation, evidence links, backup
corruption, rollback, report escaping, redaction and cancellation. Rerun
on each release artifact. The POSIX symlink and FIFO tests require separate
Windows checks. Repeat dependency and secret scans on the release revision,
including native libraries in frozen bundles. See the [release checklist](release.md)
and [private reporting process](../SECURITY.md).

## Beta 2 changes reviewed on December 20, 2026

The live reader in [service.py](../sentinel/service.py) checks the source
with lstat, opens with no-follow and nonblocking flags where available and
compares file identity after opening. It rejects non-regular inputs. The
flags are platform dependent. Keep the source directory under trusted
control. A rotating writer can still discard data between polls.
[Recovery tests](reliability.md) cover interrupted monitoring and a full
SQLite database. Keep the original logs independently.

The Windows [workflow](../.github/workflows/verify.yml) verifies the prior
archive and installer against pinned digests before running the installer.
If the artifact cannot be retrieved it builds from pinned source instead.
That fallback exercises compatibility with a rebuild and cannot establish
identity with the original download. The workflow uses a synthetic prior
case and checks the original database digest after removal. No production
evidence is needed.

## Additional source boundaries after Beta 2

Saved .evtx input is restricted to Windows through the native file query
API. Keep the OS patched. A bounded render buffer limits record size after
native decoding. It cannot sandbox the Windows decoder itself. The XML
reader disables DTDs. Windows-rendered XML is a derivative of the archive.
Directories and their ancestors must remain under trusted control during use.

Indicator lists are manually supplied files. The worker accepts numeric
addresses and strict networks only, checks the entire list and retains no
query history. The result dialog shows the filename and match. Filenames
can still appear in operating system recent-file lists. Avoid synced or
network-mounted directories and do not use list membership as a verdict.
