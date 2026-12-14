# CyberSentinel roadmap

[PROGRESS.md](PROGRESS.md) records local verification and unresolved gates.
These proposals carry no release dates. Check the latest tests before
turning one into an issue.

## Before stable distribution

- Reconcile the native library inventory and redistribution obligations before publishing binaries.
  Review packaged third-party notices before any public release.
- Verify clean Windows installation, offline analysis, upgrade and removal
  as a standard user. Include a Unicode profile, a path with spaces and a
  non-English locale. Record exact OS and package hashes.
- Run CI on the candidate commit and review security findings. Repeat
  import, incident editing and report export from the installed application.
  Test recovery from cancellation and insufficient disk space.

## Good first issue proposals

- **Write a UTC conversion exercise.** Use two synthetic JSON Lines records
  that express the same instant with different offsets. Show how to compare
  original and normalized values. The exercise passes when both rows retain
  their source timestamps and display the same UTC time.
- **Document an investigation that closes as a false positive.** Start with
  the synthetic login sequence, distinguish supplied evidence from a
  hypothetical approved change and describe the additional confirmation
  required. Include no real person, system or organization.

## Help wanted

- **Exercise keyboard-only investigations.** Record focus order from import
  through event inspection and export at 125% and 200% scaling. Include one
  reproducible issue for each unreachable control, with a synthetic capture.
- **Compare rule performance across sources.** Build a separately labeled,
  legally shareable fixture for an additional authentication format. Compare
  true and false matches using the same window and grouping policy. Document
  excluded rows and source-specific limitations before proposing defaults.
- **Measure sampling bias.** Compare model ranking on the current bounded
  prefix with a fixed-seed reservoir. Publish the memory cost, latency and
  number of late planted outliers retained. Avoid changing the default
  until a reproducible benefit outweighs the loss of chronological context.
