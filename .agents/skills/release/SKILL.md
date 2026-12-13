---
name: release
description: Apply to verification and maintenance.
---
Use the affected diff, requirements and last checkpoint.
Resume from git log and PROGRESS.md. Reuse the venv. Isolate changes, inspect dependencies and licenses. Preserve local work.

Run Ruff, mypy, Bandit, pip-audit, pytest and original scripts. Time fixed inputs. Install artifacts cleanly and smoke test on each claimed OS. Document hashes and blocked gates.

Reject on missing evidence or these failure patterns. Stale artifacts, credentials in logs, unverified installers or inflated coverage.
Record results and next action in PROGRESS.md before handoff.
Related skills are indexed in ../registry.yaml.
