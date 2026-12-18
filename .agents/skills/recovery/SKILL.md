---
name: recovery
description: Resume interrupted work, manage context and checkpoint verified changes.
---
Compare PROGRESS.md with git status --short --branch, git log -5 and the remote
branch SHA. Identify changed paths and active CI attempts. Save uncommitted
work before any operation that could overwrite it. Never reset to an old checkpoint.
Read only the affected modules and skills. Reuse the existing environment and
matching test outputs. Check artifacts against their source SHA and digest.

Resume the first unresolved check. If a failure is platform-specific, fetch its
job annotations and reproduce the failing invariant before editing. Use desktop
or security as appropriate. Stage a scoped diff and run git diff --cached --check.
Record the last tested SHA, results, artifacts, blockers and next command. The
current HEAD is authoritative when the checkpoint documents its parent.
