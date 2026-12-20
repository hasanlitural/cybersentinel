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

## Training exercises

[Compare source times and review a possible false positive](docs/exercises.md).
Both use synthetic data. The UTC example includes a reader regression test.

## Help wanted

- **Exercise keyboard-only investigations.** Record focus order from import
  through event inspection and export at 125% and 200% scaling. Include one
  reproducible issue for each unreachable control, with a synthetic capture.
- **Compare rule performance across sources.** Build a separately labeled,
  legally shareable fixture for an additional authentication format. Compare
  true and false matches using the same window and grouping policy. Document
  excluded rows and source-specific limitations before proposing defaults.
- **Extend the [sampling comparison](docs/models.md#sampling-sensitivity-after-beta-2).**
  Add periodically spaced outliers and compare at least three fixed seeds.
  Report omissions and extra flags on ordinary rows separately. Keep labels
  out of model inputs and preserve the existing late-burst baseline.
