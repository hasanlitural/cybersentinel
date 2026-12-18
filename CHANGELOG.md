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
