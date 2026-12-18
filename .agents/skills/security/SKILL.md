---
name: security
description: Review trust boundaries, privacy and dependencies on import, recovery, export or packaging changes.
---
Read docs/security.md and the affected code, test fixtures and manifest. List
each untrusted source, its maximum size, destination and owner. Check regular
file guarantees at open time, interrupted writes, SQLite binding, disclosure
through errors, logs and system clipboards. Do not send user evidence to scanners.
Work with synthetic fixtures. Exercise HTML and CSV outputs separately. Assert
cancellation leaves the original intact. A backup checksum cannot authenticate
the author. Test altered records and attempts to overwrite existing cases.

Run the relevant pytest modules, Bandit, pip-audit and Gitleaks with redaction.
Inspect native dependencies separately. Document the exact affected platform,
remaining exploit preconditions and mitigation before signing off. Block release
for unresolved critical findings. Use evidence for false-positive review and
release for packaging changes.
