# Siftwarden engineering history

# Recovery checkpoint · 1.0.0b1

Use the existing work checkout. Read git status and git log -1 for the exact current revision.
The local Python 3.12 environment is /workspace/cybersentinel-venv. Use QT_QPA_PLATFORM=offscreen
for automated Qt tests. No installation is needed on this machine.

- 245c768 recorded the baseline (8f8cc88), skills and audit.
- 768cf23, c00c04b, d65009a, a9bbd16, 45efe6d, 79b4202 and 080d91d added the local analysis services, rule editor, reports, parser, model tests and recovery. See docs/ for scope.
- 9c0108e and 444e622 established build, community and application drafts.
- eb2b28c measured the backend. The 50k synthetic run took 5.133 s and peaked at 125.6 MiB.
- On recovery all 14 legacy security regressions and all three original scripts passed, including 13 CLI checks. The scripts ran from a fresh temporary copy to protect local settings.

Next gate is the integrated Qt workflow, including async navigation, cancellation and screenshots. Then complete package installation tests, scans, documentation and rights review. Do not publish an unverified build.

## License checkpoint after 868cce0

Tural Hasanli confirmed ownership/control and authorized MIT licensing for original code.
The packaging notice collector reproduced the license byte-for-byte alongside Python and upstream notices.
The dependency inventory uses permissive licensing, Qt LGPL terms and PyInstaller's bundler exception.
Retain the MITRE notice, Qt notices and replacement rights. Inspect native bundle contents before any public distribution.

## Native application checkpoint after e07cef8

All eight integrated pytest-qt tests passed on Linux offscreen, including the three themes at
1024×720 and 1366×768, search, file selection, drag/drop, evidence, incidents, report export,
session switching, live stop, cancellation, recovery, restart and worker shutdown.
The installed entry point supports --smoke with a disposable analysis and PDF. Source smoke passed.
Next verify the frozen Linux build, distribution archives, screenshots and final regression gates.

## Linux validation after c32d124 and 05c9014

166 tests passed with 89% statement coverage across sentinel on CPython 3.12.14.
Ruff checks, formatting, mypy on store.py, Bandit at medium severity/confidence and Gitleaks passed.
PyInstaller built an unsigned Linux directory. Its --smoke launch verified local sample analysis, models and PDF export.
The offline Docker check used a read-only root and a non-root user. It reported 201 sample events, 57 alerts and 32 anomaly flags.
The Qt sample capture measured 175 ms from window construction through first paint after imports, 2.499 s through the 555-event overview, a 67.5 ms maximum observed gap with a 20 ms timer and 9 ms close.
Next check the clean wheel install and hosted CI, review runtime redistribution and finish release documentation.

## Desktop inspection and CI follow-up

In a live Linux desktop session, the extracted executable opened the native file picker,
previewed docs/demo.log.sample and showed 40 events, two findings and three anomalies.
The initial one-day chart reduced the sample to a single bar. It now uses 24 UTC hour bins
for a single active day, with a matching event drill-down. All 16 desktop and service tests passed.
The first hosted run passed static checks, Docker and Ubuntu 3.11. Windows pytest and
Ubuntu 3.12 XCB smoke failed. The proxy blocked detailed job logs. Check the subsequent
run's test annotations and explicit Qt library checks before considering the platform gates.

## Windows layout recovery from 5384812

Run 49212928695 passed both Linux jobs, Docker and checks. Three Windows theme
tests reported width 1186 instead of 1024. Reproduced oversized page minimums
with large text locally. Page-local scrolling and wrapping restored 1024 at
16 and 18 pt. Original layout assertions and a new 22 pt rule action reachability
test passed locally. Verify the Windows runner and installer next.

## 784d77f local release validation

All 171 pytest cases passed on Linux with 90% statement coverage of sentinel.
A new isolated environment installed the local wheel outside the repository,
passed pip check, loaded AUTH-001 via cybersentinel-cli and completed the GUI
analysis and PDF smoke test. Both archives contain the license, desktop module,
icon and bundled notices and exclude local .env. See reports/ANTI_AI_SLOP_AUDIT.md.

## Maintenance checkpoint after 3210c53

Eight project skills resolve from the registry with matching YAML names and
descriptions. The added security, recovery, maintainer and anti-vibe-coding
procedures share the existing domain skills. All Markdown file links checked
locally. Run 50390287681 passed the Windows desktop and legacy scripts.
Await the installer result before closing distribution checks.

## Verified beta checkpoint · 2026-12-18

Branch **desktop-beta-1**. Tested executable revision **784d77fe5b6ad4adf93e9c0f4da37feca9179f94**.
Later documentation, screenshots and skills do not change runtime or test code.
Use git log -1 for the latest documentation revision.

| Gate | Evidence |
|---|---|
| [Windows Server 2025, Python 3.12](https://github.com/hasanlitural/cybersentinel/actions/runs/50390287681/job/155466161591) | 169 passed, zero failures. Two platform skips for symlink privilege and POSIX FIFO support. All three layout tests and all three legacy scripts passed. |
| Installer | Built by Inno Setup after PyInstaller. Per-user silent install twice in a Unicode path containing spaces, smoke after each install, uninstaller returned success and removed the executable. Each launch used disposable data, rules, models and PDF generation. |
| [Ubuntu CI](https://github.com/hasanlitural/cybersentinel/actions/runs/50390287681) | 171 passed with no skips on both Python 3.11 and 3.12. Both passed legacy scripts. Wheel and standalone Linux XCB smoke passed. Downloaded tarball passed an additional Debian 13 offscreen smoke. |
| Security and quality | Ruff, formatting, mypy on store.py, Bandit, pip-audit and Gitleaks passed on the tested revision. No claim of complete native dependency clearance. |
| [Docker](https://github.com/hasanlitural/cybersentinel/actions/runs/50390287638) | Passed non-root offline analysis. |

Verified both uploaded ZIP digests against GitHub metadata and verified individual SHA-256 values.
The unsigned binaries have seven-day artifact retention. Preserve copies before expiry.
Local Python archives in /workspace/delivery were built with updated documentation.
Use that directory's SHA256SUMS for those archives.

- [Windows artifact](https://github.com/hasanlitural/cybersentinel/actions/runs/50390287681/artifacts/17269335091) installer SHA-256 `1a9909d547c0a9b25490d72bbcca22ac1c90a9c56d3f1b7b9de694b0f888a53b`.
- [Linux artifact](https://github.com/hasanlitural/cybersentinel/actions/runs/50390287681/artifacts/17266854913) bundle SHA-256 `10dc82e6e41dbf1295573c29f18ea21fd1b12617f3cc321254dfaa50d02a09f1`.

### Resume before stable release

First verify the installer digest in an offline Windows desktop VM without Python.
Follow docs/release.md for non-English profile and Unicode username checks, shortcut behavior,
interactive file selection, incident persistence across process restarts and upgrade from a
distinct version when available. This CI host had development tools. Reinstalling the
same build did not prove data migration. Review native component redistribution and
source obligations before public binary publication. Remaining evaluations include
screen readers, mixed DPI, disk exhaustion, a larger labeled dataset and long-running
monitoring. No Windows journal, EVTX reader, directory watcher, or external reputation
provider is included. The beta tracks one text file. There is no stable tag, PyPI upload
or application submission. Current program terms remain inaccessible from this environment.

## Beta 2 candidate · desktop-beta-2

Original Beta 1 checkpoint 4631d20 and five checksummed downloads preserved.
8b11f19 expands controlled evaluation to all 22 desktop rules. 8a11f7c covers
SQLite FULL, interrupted monitoring and bounded recovery after rotation.
473972f inventories native binaries against package metadata. The keyboard
interval control passed a direct key-event test. All ten integrated desktop tests
passed locally. A disposable case created by the Beta 1 source was verified with
the new smoke path. Next check CI on Windows for cross-version installation.

## Main and application review · December 20, 2026

Recovered desktop-beta-2 at 2a77d5d from GitHub after a cloud refresh.
The previous machine's private files and delivery folder were unavailable.
Beta 1 remains at 4631d20. The original Beta 1 installer matched its pinned hash.
The old runner failed because Git Bash lacked unzip. 184a670 uses Python
to extract only the verified installer. Both digest checks are unchanged.

Main advanced from 8f8cc88 to 27b9cfe by fast-forward. GitHub detected MIT
and reported public visibility. The new offset exercise, test and source
manifest change leave application code identical to 184a670.
[Main CI](https://github.com/hasanlitural/cybersentinel/actions/runs/50597352083)
passed including legacy scripts and security checks. Ubuntu 3.12 passed 181,
Windows 3.12 passed 177 with four symlink and FIFO skips. Local Debian
passed 181 with 90% statement coverage of sentinel. All ten desktop tests
passed with QT_SCALE_FACTOR=1.5 offscreen. The CLI sample returned 201 events.
The [headless check](https://github.com/hasanlitural/cybersentinel/actions/runs/50597352097) passed.

The application uses the owner's role and December 19 program summary.
Account status and external adoption remain unverified. No submission.

The first successful extraction at 184a670 exposed an installer metadata
mismatch. Windows FileVersion returned the beta product label. c1623fe sets
the file version to 1.0.0.2, keeps ProductVersion at 1.0.0b2 and adds a
cross-platform resource consistency test. The Windows upgrade assertion
remains unchanged. The [updated overview](docs/screens/overview.png)
came from that checkout with the bundled synthetic logs.

The concurrent reader exercise stored all 10,800 lines in order in 240.61 s.
See docs/reliability.md for timing and rotation constraints. Both original
Beta 1 binaries were recovered in /workspace/beta1-recovered with matching
pinned hashes. Its wheel and sdist are the CI versions. Its source archive
was regenerated at 4631d20. The previous local archives were unavailable.

## Verified Beta 2 review build · December 20, 2026

Use **c1623fe826f2bb502b0245cbdd2867995dcb513b** for the binaries.
[CI](https://github.com/hasanlitural/cybersentinel/actions/runs/50597750806)
and the [headless run](https://github.com/hasanlitural/cybersentinel/actions/runs/50597750781)
passed. All three OS/Python jobs passed the legacy scripts. Ruff, store
type checks, Bandit, pip-audit and Gitleaks passed within their workflow scope.

- Windows Server 2025, Python 3.12 passed 178 tests. Four skips concern
  symlinks and POSIX FIFO support. Both original Beta 1 hashes passed.
  The Windows job installed Beta 1, launched it and upgraded to Beta 2
  at a Unicode path. The installed executable version matched 1.0.0.2.
  Both 100% and 150% scale launches exercised synthetic analysis and a copy
  of a prior case with notes, search and evidence. Removal succeeded and
  the prior database digest matched. This runner had developer tools.
- Ubuntu 24.04 passed 182 tests on Python 3.11 and 3.12. Both CI archive
  digests and all four file digests were independently checked. Debian 13
  offscreen launch of the downloaded Linux bundle passed the prior-case
  test. All 479 native inventory hashes matched again.
- [Windows review artifact](https://github.com/hasanlitural/cybersentinel/actions/runs/50597750806/artifacts/17354672032)
  installer SHA-256 `fbdacda2ddd0312d189f64b580532291e4d7af8649e5b144f090a9d8b6389466`.
- [Linux review artifact](https://github.com/hasanlitural/cybersentinel/actions/runs/50597750806/artifacts/17354144375)
  bundle SHA-256 `a2827d8a5532f03c0f828ce4ecfd3b12eda54935d4226358a246ce6c0ec480a2`.

The GitHub prerelease is a draft targeting c1623fe. Asset uploads to
uploads.github.com returned HTTP 403. The draft links to the Windows
Actions artifact, expiring December 27, 2026. Preserve /workspace/beta2.
Do not overwrite Beta 1. Follow [the personal test](docs/windows-test.md)
in a clean standard-user profile. Verify a real non-English locale, mixed
DPI and screen reader navigation. Review native redistribution and signing,
long-duration reliability and external evaluation before stable publication.

## OSS and specification recovery · December 20, 2026

Recovered a69cee8. All eleven SHA256SUMS entries passed. Start with
[the specification](MASTER_SPECIFICATION.md) and [53 rows](REQUIREMENTS.md).
The original detailed text is unavailable. Checked numbering and relative links.
Verified public owner and MIT, created issues 6 and 7. Administrative API
edits, traffic, application form access and draft asset uploads returned 403.
Private reporting is disabled. Six user-confirmed form fields are mapped
outside Git. No email, submission, public release or new adoption claim.

## Distribution review

a7d7869 restores the specification and public evidence. The Linux
[provenance review](docs/licensing.md) accounts for 56 CPython files and
the PyInstaller launcher. The local CycloneDX report passed strict validation.
All 28 pinned build dependencies returned no known findings from pip-audit.
Windows runtime rights, native advisories and corresponding source remain open.

## Journal export support after Beta 2

Fourteen reader tests initially produced twelve failures. The two positive
SSH sequences were missed, the two controls stayed negative. After the
reader change all 60 journal, ingest and scenario checks passed. The
[exercise](docs/exercises.md) produced AUTH-001 with evidence 1–5 only.
The earlier 56-case result remained 22/22/6/6 (TP/TN/FP/FN). The four
new synthetic sequences are regression checks, not independent evaluation.

## Workspace protection

Two new backup regressions failed before the change and passed afterward.
All 18 backup and resilience tests passed. The reader checks file identity
at each connection and refuses hard-linked databases. No schema migration.
06453e4 adds journal export parsing on top of 1a9bdeb, whose CI passed.

## SSH and evaluation milestone

[617b44a](https://github.com/hasanlitural/cybersentinel/actions/runs/50599327069)
passed CI. The independent [SSH fixture review](docs/scenarios.md) found
one attribution error on development records. Six reader regressions
cover ambiguous suffixes, usernames and disconnects. Held-out address
matches improved from 4/28 to 8/28. The synthetic 56-case labels and
results remain unchanged. Local pytest passed 205 with 90% sentinel
statement coverage. Sampling and monitoring evidence is in docs/models.md
and docs/reliability.md. No Beta 2 binaries were changed.

## Accessibility checkpoint

The accessible workspace context regression failed with the generic button
name. With the fix the reduced-motion test passed using QAccessible and
Space. Three actual Qt captures refreshed after da6aa39. See the tracked
audit for counts and timings.

## Constrained keyword import

All eleven Qt desktop tests passed offscreen at both 125% and 200% with
ea35e2f. Added one explicitly unscoped Sigma JSON keyword input with strict
validation, stable IDs and active-list preservation. All 21 rule UI tests
passed. Native lists retain replacement semantics. No YAML or general Sigma engine.

## Monitoring checkpoint

7426546 passed [CI](https://github.com/hasanlitural/cybersentinel/actions/runs/50599927754).
Three new monitoring regressions initially failed. The multi-source change
passed a 220-test Linux run including a Qt folder dialog and stop test,
then all ten resilience tests after the additional opt-in and hard-link
test. The deployment limits are in docs/reliability.md. Watch current
main CI for Windows checks. No change to the Beta 2 artifacts.

## EVTX source milestone

Eight new XML and input tests reproduced missing support. The parser and
existing reader checks passed 58 tests on Debian. The native Windows API
requires CI verification with the runner-generated synthetic record.
Beta 2 remains unchanged. No claim of general EVTX compatibility.

## Native EVTX and local indicator milestone

ddf5351 passed [monitoring CI](https://github.com/hasanlitural/cybersentinel/actions/runs/50600159325).
[bb1398d Windows](https://github.com/hasanlitural/cybersentinel/actions/runs/50600400899/job/156133792007)
exported and read a synthetic event archive on the disposable runner.
Added separate tests for release of native handles on early close, oversize
and read errors. A local IP or CIDR list check uses the worker, validates
the entire file and leaves scores unchanged. All 240 local tests passed
with 90% statement coverage. No external reputation service was contacted.

## Independent native inventory

52866d1 added an isolated Windows review job. The [inventory job](https://github.com/hasanlitural/cybersentinel/actions/runs/50600686207)
verified all 357 pre-install native hashes and removal. Both CycloneDX
reports passed schema validation. The [native review](docs/licensing.md)
identifies runtime versions predating security fixes. Do not distribute.
The two IP parser boundary tests failed before the input caps, then all
58 targeted tests passed. These are source safeguards only.

## Verified source checkpoint · December 20, 2026

Resume at the tip of main. Code revision c9a1b029d895e359ff6bc6c558cc696ed2f90a76
passed [the main matrix](https://github.com/hasanlitural/cybersentinel/actions/runs/50600989025)
and [headless verification](https://github.com/hasanlitural/cybersentinel/actions/runs/50600988975).
The subsequent evidence checkpoint changes documentation only.

- Ubuntu 24.04 on Python 3.11 and 3.12 passed 242 tests each. Windows
  Server 2025 on Python 3.12 passed 239, including the additional native
  EVTX test. Four skips require symlink privileges or POSIX FIFO support.
  Each job passed the three original scripts. Local Debian passed 242
  with 90% sentinel statement coverage. Static checks, dependency review
  and isolated wheel installation passed within the workflow scope.
- All 53 [matrix rows](REQUIREMENTS.md) are present. Recovered scope has
  16 verified, two implemented with original criteria unverified, 32 partial
  and three externally blocked sections. Missing subfeatures remain listed.
- No new binaries replace Beta 2. The draft still targets c1623fe.
  /workspace/beta2 holds the eleven original checksummed files. The separate
  /workspace/review package includes private form material and must stay
  outside Git. GitHub uploads and the program page remained inaccessible
  after the cloud refresh. No application was sent.
- Next gates include an offline Windows VM without development tools,
  Narrator and mixed displays, native runtime updates and source compliance,
  a longer live soak and independent incident labels. Review the security
  notice before using the archived installer. Keep public distribution on hold.

## Beta 3 candidate · December 20, 2026

Preserve 4ecca80 and both prior beta branches. 08ea526 adds pinned Windows
runtime checks, hash-guarded retirement of old native files and a four-job
Python/platform matrix plus security checks. The isolated local Qt 6.12.1
suite passed 244 tests at 90% coverage, with one Qt test constructor
deprecation warning. The subsequent PAM change passed 69 reader and
scenario tests. [PAM fixture comparison](docs/scenarios.md) records an
attribution fix with unchanged filter disagreement counts. Recheck the
installer on the actual release revision before distribution.

- Beta 3 monitoring checkpoint. Verified 120,000 ordered records across two
  live files with a sustained backlog, drain and database reopen. See
  docs/reliability.md. Does not establish lossless rotation.

- 08ea526 passed run 50626441474, including Windows install and removal.
  Its SQLite DLL still reported 3.50.4. Next candidate builds 3.55.0 from
  a hash-pinned source in a private interpreter copy. Verified source
  generation locally and 17 focused tests including runtime rejection,
  version consistency and accessible About text on Qt 6.12.1. Windows
  compilation and final bundle checks require a fresh Actions run.

## Beta 3 runtime checkpoint · 6855743

[Run 50627470459](https://github.com/hasanlitural/cybersentinel/actions/runs/50627470459)
and [headless verification](https://github.com/hasanlitural/cybersentinel/actions/runs/50627470494)
passed. Ubuntu 3.11 and 3.12 each passed 248. Windows 3.12 and 3.14.11
each passed 245 with four symlink or FIFO skips. Local Qt 6.12.1 passed
248 with 90% coverage and a deprecated Qt drag-event test constructor.
All three original scripts passed. Windows also warned about legacy yearless
date parsing on Python 3.14. Verified both ZIPs and payloads against the
GitHub digests and manifests. The pinned Beta 1 and 2 installers passed
the upgrade chain. The Linux bundle passed a separate Debian smoke test.

- Intermediate Windows SHA-256 0cbf68df414c503bf920bc4c8147f51bfab9bfd5c223b828b157111e3dec824b
- Intermediate Linux SHA-256 33a3db87294decbc32fd68245e6fc09a99a3bb47a3b98ec72fda32eca70b3b95

The Windows SBOM had 312 files, including Shiboken's VCOMP140 version
14.24.28127.4. No direct or delayed import of that DLL appeared among
49 matching PySide and Shiboken wheel binaries. Staging removal verified
on these files. The next build checks the other modules too and preserves
the newer scikit-learn runtime. It adds an independent fresh install on
the same runner before upgrade and captures Linux package versions.
Do not distribute either intermediate artifact.

## Independent record evaluation after fd126df

Compared two previous parsers and the current source on 2,000 separate
Loghub OpenSSH records. See docs/scenarios.md for the research terms,
template mapping and all disagreement groups. The installer at fd126df
predates the correction. The source now separates PAM failure totals
and disconnect reasons from attempts, including sudo rollups. Four new
regressions failed before the changes and passed afterward. Local Qt
6.12.1 ran 253 tests with 90% coverage. The original 56-scenario result
remains 22 TP, 22 TN, six FP and six FN. No operational accuracy claim.

## Ubuntu review after fd126df

The candidate exported 84 package revisions from Ubuntu 24.04. The
December 19 signed noble-security main and universe indexes listed 38
of them. Sixteen revisions were behind, including libssl3t64 and
libsqlite3-0. Do not distribute this bundle. Added a version floor and
targeted runner updates. Verified the floor accepts its exact versions
and rejects the previous bundle. See docs/licensing.md.

## Separate Windows dependency path

Three wheel extensions import a renamed MSVCP140 DLL. Installing Microsoft's
central redistributable alone cannot supply that filename. Created a
23-wheel lock for standard Windows x64 CPython 3.14.11. Checked all hashes
against non-yanked PyPI metadata and resolved the wheel set offline with
pip's Windows target. The separate CI workflow checks the project wheel
for native payloads and exercises a clean, index-free installation.
No vendor wheels are uploaded by this job. See docs/windows-wheel.md.

- The first Windows wheel workflow at 17e2479 had an invalid YAML scalar.
  91b564a fixed it. [Run 50629285835](https://github.com/hasanlitural/cybersentinel/actions/runs/50629285835)
  passed on Windows x64, including dependency hashes, a clean virtual
  environment, pip check and installed GUI smoke. Project wheel contents
  were separately compared with the checkout. No vendor DLLs are included.
- [Main at 9fd3e0f](https://github.com/hasanlitural/cybersentinel/actions/runs/50628753029)
  passed. The 5d8b970 Debian rotation run retained 93,600 ordered records
  across 12 drained rotations. See docs/reliability.md.

## Recovery checkpoint · Beta 3 personal testing · December 20, 2026

The exact standalone build is **5d8b970** on desktop-beta-3-review.
[Verification](https://github.com/hasanlitural/cybersentinel/actions/runs/50628889379)
and [headless checks](https://github.com/hasanlitural/cybersentinel/actions/runs/50628889388)
passed. Ubuntu 3.11 and 3.12 each passed 253 tests. Windows 3.12 and
3.14.11 each passed 250, skipping four symlink and FIFO checks. The
Windows 3.14.11 job verified a fresh install, smoke and removal on a
hosted runner, then a pinned Beta 1 to Beta 2 to Beta 3 upgrade with a
Unicode path, two scale factors and preserved synthetic evidence. Verified
the extracted Linux bundle separately on Debian. Rechecked the Windows
and Linux artifact ZIP hashes against the API and payloads against their
manifests. The Windows hash also matched the workflow log.

| Build artifact | SHA-256 |
|---|---|
| CyberSentinel-Setup.exe | `6a949db04b84d4ad9738bbbcbbb47b7a67b237fe3eec523936a07e5e73e6696f` |
| CyberSentinel-linux-x86_64.tar.gz | `7ca1e7d8618153bf025a2a06b9bdd0cdeb857b2522dab6be52096701868f319d` |
| Project wheel | `2d0ef0d34e8ee4a3dfd9ba8ea90dc31a6ca70c00d4c306cb8762ed04b02ce79f` |
| Windows lock at 91b564a | `cd8fac0b126893a08d65cf7c77d90e740c325859c04f88eacbc7291408887f69` |

Later changes add the separately verified wheel workflow, lock and
documentation. No change to installer code or application modules.
Public standalone release remains on hold. CI artifacts on a public
repository are not confidential. Preserve review copies separately before
the December 27 expiry. No license grant is confirmed for Microsoft DLLs.
See docs/licensing.md and docs/windows-wheel.md. Verify clean offline
standard-user installation, Unicode account, native locale, mixed screens,
Narrator, compatible Qt replacement and the remaining native obligations.
The application worksheet is private and unsubmitted. No public release,
registry upload or adoption claim.

## Web error attribution after Beta 3

Five new regressions failed at the baseline and passed after the fix.
96 parser and detection tests passed. See docs/scenarios.md for 57 external
numeric web peers, one unresolved conflict and the small separate check.
No change to the preserved Beta 3 installer.

## Standard account and monitored input

The [Windows profile check](https://github.com/hasanlitural/cybersentinel/actions/runs/50658650728)
at 8152ec8 passed against the original 5d8b970 installer after the runner
lacked unzip and two profile checks failed. The test now uses .NET ZIP
support, verifies the registered profile SID path and starts a fresh
environment. It checked a Unicode non-administrator account, requested
German regional settings, restricted PATH, outbound firewall rules for
the three named executables, default installation, shortcut, installed
smoke at 125% and 200%, and removal. The hosted OS retained development
tools and network connectivity. Child traffic and the effective UI language
were not independently observed. This does not replace a disconnected VM.

Three regressions reproduced missing backlog warnings or incorrect terminal
states. The UI test separately failed on a missing announcement. Added a
partial-line recovery test. Local Qt 6.12.1 passed 263 tests with 90%
statement coverage. See docs/reliability.md and the tracked visual audit.

- Main check 50658893232 flagged two generic API keys in d10c4ba.
  Recomputed both flagged values from the public Fail2ban apache-auth
  and nginx-http-auth files. Both were exact SHA-256 fixture digests.
  Exempted only the two historical commit, path, rule and line fingerprints.
  No rule or file exclusion was added.

- Moved current web peer hashes into a standard checksum file. Gitleaks
  scanned both current benchmarks and history. All four comparison
  results were unchanged. The sdist now carries the manifest, build
  scripts, lock and PAM sample. Three staging checks cover a disguised
  PE in a wheel, a DLL in a source archive and a clean set alongside
  both standalone packages. Verified the built wheel and source hashes.
  Only staged project packages can enter the beta-review upload step.
  Historical artifacts remain unchanged.

- History follow-up to issue 8. Before the change the selected history
  state had no accessible text for the stored warning. Reopened a temporary
  database and verified keyboard selection across a partial session, a
  drained session and an older row without a reason. See the visual audit.

- [Verification at e68736f](https://github.com/hasanlitural/cybersentinel/actions/runs/50659140461)
  passed after historical digest review. The headless and separate
  Windows installation workflows passed too. Added a sixth SOC exercise
  and a service regression. Its three records produced exactly one error
  and two attributed peers. The original conflicting record was preserved.

## Recovery checkpoint after 7a10715

[Main at d5af091](https://github.com/hasanlitural/cybersentinel/actions/runs/50659643536)
passed both Ubuntu environments with 268 tests each. Windows 3.12 and
3.14.11 each passed 265 with the four documented platform skips. Existing
deprecation warnings remain. Security checks, all three legacy scripts,
source packaging and [headless verification](https://github.com/hasanlitural/cybersentinel/actions/runs/50659643580)
passed. The [separate Windows wheel test](https://github.com/hasanlitural/cybersentinel/actions/runs/50659485367)
passed at 0ba13e3. Application modules are unchanged since that run.
The local project-only wheel was smoke tested using installed Linux
dependencies after the empty virtual environment lacked Qt. Its Python
and asset contents matched the checkout. No standalone installer rebuild
was required for this test. The preserved 5d8b970 installer predates the
web attribution and monitoring changes. Keep its original hashes and
review-only status.

The December 20 Ubuntu archive comparison matched 91 library hashes
across 84 packages. Retrieved and SHA-256 verified all 211 indexed source
files across 64 source packages in the private review workspace. This
does not close all native licensing or security checks. See docs/licensing.md
and docs/windows-test.md. Preserve the separate review-next and candidate
directories outside Git. Do not include private worksheets in releases.

Repository visibility and MIT status were verified again. The About edit
was denied by the GitHub integration (403). The description still covers
only the CLI. Private vulnerability reporting is disabled. The six-field
application worksheet is unsubmitted. No account email was recorded.
Next review the outstanding manual checks in docs/windows-test.md and
refresh the native inventory if any runtime or installer bytes change.

## Siftwarden 1.0 Beta 4 from cfabe44

Preserve the repository slug, historical binaries, MIT ownership and old
workspace folders. See docs/storage.md for selection and backup rules.
Local Debian 13 with Qt 6.12.1 passed 273 tests, 88% sentinel coverage,
and all three original scripts in an isolated copy. Qt warned about a
deprecated drag event test constructor. Regenerated three sample views
and inspected Settings in all themes. Check Actions for installer,
profile and wheel results before making platform claims. Combined
binaries remain restricted pending native rights and security review.

### Overview after d9e4c39

Shared event projection reduced the paired 50k overview median from
597.22 to 158.61 ms. See docs/performance.md. All 11 service tests and
mypy passed, including missing dates, truncation and tie ordering.

### Upgrade rehearsal and personal Windows kit

All six identity tests passed with Qt 6.12.1. The desktop opened a named
legacy case with its Light preference and 40 synthetic records, closed
without altering database bytes, and left the new folder absent. Reject
linked settings before Qt writes. The Windows wheel workflow now stages
the exact tested wheel with its lock, sample and instructions. Check the
artifact digest and workflow result before sharing.

## December 21, 2026 · recovered 7a879fb

[Beta 4 evidence](docs/beta4.md) records all platform counts, Windows
upgrade and profile checks, runtime audit, hashes and remaining limits.
Recovered the successful 50663150658, 50663150660 and 50663150569 runs.
Validated GitHub archive SHA-256 values and internal manifests. Saved
the exact wheel kit outside Git in /workspace/siftwarden. Local results
were 277 passed with 90% sentinel coverage and one Qt deprecation warning.
The 129,600-line rotation check passed. Public profile and MIT repository
confirmed, zero stars and forks, only the owner listed as contributor.
No application submitted. Next investigate six unresolved web records.

### Source after the verified Beta 4 wheel

The new HTTP 400 regression failed ten positive cases before the change
while five malformed or unsupported controls passed. All 15 now pass.
Local Debian 13, Python 3.12 and Qt 6.12.1 passed 292 tests with 90%
sentinel coverage, one Qt deprecation warning, Ruff and store mypy.
See docs/scenarios.md for the 66 to 71 out of 72 peer comparison.
This source change is absent from the 7a879fb package. Check main CI
before attributing results to other platforms.

### Research benchmark after 40de209

Added an offline comparison of model review queues across four disjoint
500-record Loghub blocks. See docs/models.md for data terms, counts and
limitations. The targeted test passed, including negative controls for
annotation misalignment and incomplete input. Ruff passed. No application
or package dependency changed. Replayed the personal wheel's Python files
on Debian with the included sample. Confirmed 40 events, three anomaly
flags, AUTH-001 evidence 33–37 and AUTH-004 evidence 35–38.

### Keyboard navigation, private reporting and compatibility

Verified GitHub private vulnerability reporting is enabled. See SECURITY.md.
Reopened real Betas 1–3 synthetic workspaces and restored backups through
the extracted 7a879fb wheel on Debian. Full reports and source bytes matched.
The keyboard check exposed a Tab loop. Both new regressions now pass, and
all nine scale/theme combinations reached evidence. See the audit and
docs/windows-wheel.md. Next check the rebuilt wheel separately from the
earlier installer rehearsal.

### 5fc36bf personal test kit and capacity

The Windows wheel job 50753832339 passed. Rechecked the archive digest,
all manifest entries and Python modules against the commit. Replayed the
keyboard path at 100%, 150% and 200% in all three themes and reopened
synthetic cases and backups from each of Betas 1–3 using those modules.
All comparisons passed. Use /workspace/siftwarden/5fc36bf, not the earlier
same-version wheel. The local suite passed 295 with 90% sentinel coverage.
The 250,000-event case restored every row and adding a 250,001st record
rolled back without changing database bytes. The two-file backlog drained
all 156,000 lines and passed SQLite integrity. See docs/performance.md and
docs/reliability.md. Source 0c76cc2 had already passed the full main matrix
in 50753287699 with CodeQL and container jobs green.

### Release gate · December 21, 2026

At 5fc36bf [CI](https://github.com/hasanlitural/cybersentinel/actions/runs/50753876970)
passed all six jobs including the fresh account, sequential installer
upgrade, removal, native inventory and Linux smoke. Both Windows versions
passed 292 with four documented skips each. Both Ubuntu versions passed
295. Headless verification 50753877021 passed. Checked the archives,
SBOM, 31 pins and all 311 native entries. See [the current hashes and
limits](docs/beta4.md). Preserve previous artifacts. Combined distribution
remains blocked on native security and redistribution. Next obtain actual
offline Windows, Narrator and mixed-monitor results. Private OSS worksheet
prepared separately. No application or public binary release submitted.

## Beta 5 from 06a1b49 · scoped detection

Reviewed the 53 recovered sections and eight existing skill areas.
Added bounded Windows Security Sigma YAML and JSON import and verified
14 local ATT&CK mappings against pinned STIX. The two new positive
workflows failed before implementation. All 14 new tests passed including
Qt confirmation, persisted revision, scoped evidence and backup restore.
Five OTRF exercises yielded three target sessions and two controls
without cross-matches. See docs/scenarios.md for limits. Next check
ordered correlation, model sampling and live interruption behavior.

### Beta 5 import and monitoring controls

At 7a065fb the four new service and desktop regressions failed. Ordered
UTC replay now correlates across files without renumbering evidence.
A seeded reservoir can sample later events. The default remains prefix.
A final file identity and size check marks late changes Partial. All 47
service, desktop, resilience and new workflow tests passed on Debian
with Qt 6.12.1. Next run the full platform matrix and installed smoke.

### Beta 5 release candidate

Updated display identity, Windows resources and artifact names for
1.0.0b5. The wheel kit includes a synthetic scoped rule exercise. Added
the Beta 4 source workspace to Windows installer smoke alongside the
existing pinned Beta 1–3 installer chain. Beta 4 setup bytes were never
uploaded. Preserve that distinction when assessing upgrades.

### Blind EVTX exercise protocol after e1304cf

Froze the scoped task rule at e1304cf before selecting external EVTX
archives by filename. The 15-file manifest pins upstream blob IDs,
digests and title-based target or contrast labels. Initial YAML validation failed on the pip option at cdcffee. The shell continued past the failed check. After using a block scalar, digest and YAML
checks passed. Compare all native Windows counts with Get-WinEvent.
No third-party logs, executables or archive contents in Git. Record
incomplete telemetry and all disagreements, without changing the labels.

### Beta 5 educational and evaluation checkpoint

At 090de6c the Windows EVTX workflow agreed with Get-WinEvent on all
183 records and four scoped matches across 15 archives. Five target
titles had no qualifying telemetry. The 56 synthetic cases remain at
22 TP, 22 TN, 6 FP and 6 FN. See docs/scenarios.md for denominators.
The extracted e1304cf project wheel reproduced AUTH-004 from the new
two-file exercise, the seeded sampling comparison and the Beta 4
workspace restore. Reviewed the three Qt themes. Confirmed public MIT
metadata, profile, private reporting and the owner-only contributor list.
All 53 sections reviewed. Preserve the unverified details in 8 and 10.

### Beta 5 platform checkpoint · December 21, 2026

Tested build e1304cf. See [Beta 5 verification](docs/beta5.md) for
run links and digests. Ubuntu 3.11 and 3.12 passed 313 each. Windows
3.12 and 3.14.11 passed 310 each with four documented skips. Debian
coverage 90%. The container, installer chain, standard-user smoke,
runtime policy, SBOM schema, archive hashes and 31-pin audit passed.
The monitoring run preserved 201,600 lines through 27 drained rotations.
The 53-section review retains 17 V, 31 P, 2 U and 3 B. New scoped
checks do not close broader requirements. Next pursue independently
adjudicated incident labels and physical Windows testing. Keep combined
binaries withheld for rights and security review. Application unsubmitted.

### Beta 6 installer development

Confirmed the missing graphical route with a failing bootstrap input test.
The PSF release HTML check failed. The pinned archive matched the digest
in its Sigstore metadata and three Authenticode signatures passed on
[Windows](https://github.com/hasanlitural/cybersentinel/actions/runs/50808363089).
This checks the published digest, without independently verifying the
Sigstore signature. Added a separate per-user setup with a managed ZIP
helper and pinned publisher downloads. Local desktop smoke, identity,
model and bootstrap tests passed. Windows execution still pending.

### Complete desktop reports

A failing large-session export test reproduced the missing full-report path.
The Qt worker now streams SQLite rows in one transaction. JSON, CSV and HTML
include row 10,001 beyond both old limits. Aggregate totals remain complete.
Full PDF rejects oversized sections before replacement. The 38 report and
desktop tests passed, including cancellation and redaction. The first
Windows setup job completed installation but failed profile check 40.

### Late evidence and rotation

The late authentication and numbered rotation tests failed before the fix.
All 35 focused tests passed with UTC reconciliation before poll commit,
preserved evidence links and 502 of 502 records across a numbered rotation.
Other losses remain possible as described in docs/reliability.md. Fixed
the report lint finding. The second setup check located the Windows failure
in WScript shortcut inspection under a Unicode profile. Retest the same
target and argument assertions using the Unicode shell namespace.

### Sysmon process evidence

The new rule failed import before extending the bounded subset. Verified
88 scoped and ingestion checks. An independent offline python-evtx 0.8.1
reader with the same 15 pinned archives found matching records in 7 of
9 target exercises and 0 of 6 contrast exercises, including 3 additional
task utility launches. The panel is now development data. Preserve all
labels and compare with Get-WinEvent before documenting the result.

### Backup identity and reduced motion

The original restore accepted a different valid snapshot substituted at
open time. It now checks the descriptor identity and metadata before
parsing. All 14 backup tests passed. A second reduced-motion toggle after
a completed animation raised a deleted Qt object error. Clear the stale
reference after scheduling deletion. All three theme regressions passed.
The Windows setup at 7ea9165 passed the standard-user installation,
shortcut, offline application and removal gates after Unicode shell
inspection. Windows EVTX comparison at f5ea2e1 confirmed 7/9 task-related
titles and 0/6 contrasts. Next verify the integrated Windows payload.

### Beta 6 recovery, evaluation and release checks

Added 53 measurable acceptance checks in MASTER_SPECIFICATION.md, explicitly
separate from the unrecovered original details. Debian local run at
5e0a741 passed 325 tests with 90% statement coverage. Additional OTRF
holdout, desktop and abrupt-process recovery results are in docs/scenarios.md,
reports/ANTI_AI_SLOP_AUDIT.md and docs/reliability.md. Six new OTRF
exercises contain one target. No incident-level gain inferred.

The first setup passed the Unicode test but failed extraction in the
runner's short TEMP path. Withdraw the earlier EXEs from personal testing.
A bad Python digest failed as required. The first diagnostic pattern
missed Inno's wording, then the corrected check passed. At d8a1cc3
the setup validates path components before extraction and verifies the
normal shortcut on the runner before exercising the second profile.
The standalone negative workflow now excludes the withdrawn build.

### Beta 6 verified checkpoint · December 21, 2026

Use [the setup guide](docs/beta6.md) for the final EXE digest and links.
The d8a1cc3 online installer passed short TEMP extraction, normal GUI
launch, removal with database preservation and a separate Unicode
standard-user check in run 50811334421. Run 50811886160 confirmed
rejection of an invalid prerequisite digest. The downloaded ZIP and EXE
matched GitHub and the packaged manifest. Inno 6.7.1 warned that the
x64 architecture keyword is a deprecated alias for x64os.

The [application matrix](https://github.com/hasanlitural/cybersentinel/actions/runs/50810214375)
at 5e0a741 passed 325 tests per Ubuntu interpreter and 322 per Windows
interpreter with four documented skips. Local coverage 90%. The source
under sentinel is unchanged since those tests. Additional local regression
checks verified every mapped technique drilldown and Sysmon backup
re-analysis. Beta 5 to 6 direct workspace and backup checks passed.
A read-only pip-audit cache interrupted post-build review. A writable
workspace cache resolved it. No known advisories across 31 Python pins.
Keep the frozen candidates private. The online installer has a different
runtime inventory with outstanding vendor security review.

All 53 rows have new measurable checks. 23 V, 25 P, 2 U, 3 B. No verified
gain on the original 56-case benchmark. Next require independent incident
verdicts, Windows consumer and speech checks, and vendor runtime review.
Public metadata showed MIT, zero stars and forks and the owner alone
in the contributors list. No OSS application submitted.

### Beta 7 runtime and ACL checkpoint

Recovered clean main at 548768e. All 53 original row IDs and acceptance
checks remain in force. The missing runtime guard failed its test before
implementation. SQLite's public Windows 3.55.0 archive matched its published
SHA3 in run 50885008620. The installer downloads that archive directly.
Inspection of locked wheel PE imports found 18 OpenMP consumers in
scikit-learn and none elsewhere. Exclude both older copies and verify
the remaining DLL and SQLite by digest. Added installed scale checks
and a second account read/write denial check. Eight local bootstrap
and identity checks passed. Windows evidence pending.

### Native journal integration

Before integration the reader accepted a renamed text file as a journal
and failed to identify a corrupt binary archive. Both regressions and
a Qt import passed on Debian with the systemd-generated six-record
archive from run 50885221628. The reader uses the local journalctl
on a selected file descriptor. It preserved cursors, timestamps and
the sender-only SSH identity without producing false authentication hits.

### Beta 7 verification · December 21, 2026

Resume here. Entry 548768e on main. Tested application 60e2e20.
Later commits add comparison tools, upgrade verification and documentation.
The 53 [acceptance checks](MASTER_SPECIFICATION.md) are unchanged.
See the [matrix](REQUIREMENTS.md), [installer and test hosts](docs/beta7.md),
[security audit](docs/beta7-security.md) and [comparison commands](docs/beta7-comparison.md).

| Change from entry | Failure or need | Exit evidence |
|---|---|---|
| ed1493b online setup | Older SQLite and two surplus OpenMP copies | Publisher archive checked. Wrong Python digest refused in 50885624049. Final install, user isolation, blocked outbound paths and scale passed in 50887894043 |
| ade3f74 and 54684fe archive reader | No binary journal support | Restored original JSON tests after a filename collision. All 17 journal tests passed together with generated input |
| 35122eb ingestion and storage | Four of 45 Dovecot positives recognized and duplicate JSON encoding | 17 recognized with correct peers. Five-event service checks and single serialization regression. Overview slowed in the local sample |
| a074e55 keyboard and monitoring | Missing direct results focus and two-file late write coverage | Theme and rotation tests passed. Superseded by 60e2e20 after a stale selection was found |
| 60e2e20 linked evidence | Previous row remained actionable during a query | Failing paused-query test passed after clearing the old row. Six desktop reviews passed. pySigma queries agreed on 40 decisions |
| 01c37f8 verification tools | Need to verify actual online rollback and inventory | 50888776445 passed both installers and 542-file inventory. Digest checks are automated, neither installer is signed |
| a778e60 public evidence | Contributor exercise and independent comparisons | Six synthetic mail records yield AUTH-001 evidence 1–5. netaddr matched all cases |

Run 50887894702 passed the four test hosts, original scripts, static
checks and restricted packaging. Run 50887894639 passed the offline
container. Local checks used SIFTWARDEN_JOURNAL with the generated
fixture, python -m pytest tests --cov=sentinel, benchmarks.desktop_review,
benchmarks.recovery, benchmarks.scenarios, Ruff, mypy, Bandit, Gitleaks
and the two pip-audit inventories. See the linked guides for counts,
warnings, historical build limitations and remaining distribution holds.

Recheck the remote SHA against this record before resuming. Use the
[consumer test](docs/beta7.md) and issue 6 for interactive Windows
accessibility. Issue 7 tracks independent labels. No external adoption
was verified. The six-field OSS draft remains private and unsubmitted.
Keep prior artifacts and the unsigned online installer separate from the
withheld frozen packages. No stable, signing or registry approval.

### Post-install provenance

Remote main advanced from 548768e to 857cd209284d9e5e9939aca6dc4971dfbc1966bb.
The wheel check 50889813315 passed. Retrieved wheel files matched tracked
Python sources after newline normalization. A local HTTP 403 prevented
retrieving the official Python archive. Run 50890110806 at 7bc6f4f verified
all 32 Authenticode statuses and reported publisher hashes. The independent
archive comparison matched 541 installed files. The generated uninstaller
accounts for the remaining file. A changed pythonw.exe hash was rejected.
The [reproduction steps](docs/beta7-security.md#reproduce-the-native-file-comparison)
use metadata only. The application, installer and tests remain identical
to 60e2e20. The next release gates still require interactive Windows
review and independent incident labels.

### Offline Windows media checkpoint · December 22, 2026

Entry bdf396c. Keep the Beta 7 identity, original artifacts and remaining
Beta 8 work. The [offline guide](docs/offline-windows.md) records verified
downloads, digests and the private build boundary. Targets 26, 34 and 50.
The combined installer stays private. No public redistribution approval,
registry publication, signing, adoption or OSS submission.

- Observed the online edition required downloads and hid the directory
  page. The new private builder separates the online compilation step
  from self-contained installation. The first compiler rejected a comment
  in Pascal code. Stopped the superseded unattended run after a stall.
  Added a timeout and suppressed the interactive path warning in silent
  mode while retaining rejection. The next build caught an outdated
  distinct-wheel count. A regression now executes the actual generator.
- A fresh audit detected CVE-2026-137940 in the old Pillow pin. Replaced
  the ReportLab path with the existing pypdf dependency for text-only
  PDF generation. Preserved the old lock for reproducing historical checks.
  The 22-pin audit returned zero advisories and zero skips. Poppler
  independently rendered and read an eight-page exercise through row 149.
  Literal delimiter, redaction, cancellation and pagination checks passed.
- Application and media revision 97f3f75 passed Windows run 50981467010.
  Retrieved and verified the 2,363,515-byte builder and installed inventory.
  Run benchmarks.verify_online --offline against the 22 exact wheels,
  inventory and PSF digest list. 531 payload hashes matched. The remaining
  executable was the generated uninstaller. No combined installer uploaded.
- Windows wizard run 50982639013 passed at 127d072 after UI Automation
  lacked SelectionItem and Value support for the Delphi controls. The
  fixture uses native handles to operate the buttons and edit field.
- Legacy frozen chain 50981314409 correctly rejected a leftover PIL
  extension. cbb0669 retires eight obsolete files only on an exact hash
  match across the Beta 3 through Beta 7 inventories. Keep the existing
  untracked-binary gate. Headless verification passed in 50982569435.
- Keep clean consumer Windows, Narrator, physical mixed DPI, signing,
  third-party distribution grants, Qt corresponding source provision
  and independent incident evaluation open. The application and private
  builder sources have not changed since the offline verification.

### Pause checkpoint · December 22, 2026

Resume on review-offline-b8. Main remains bdf396c pending legacy upgrade
diagnostics. Run 50982569333 passed 350 tests on each Ubuntu version
and 346 with five platform skips on each Windows version. The frozen
upgrade step stalled after runtime verification and was cancelled.
Check [diagnostic run 50984416189](https://github.com/hasanlitural/cybersentinel/actions/runs/50984416189)
at afce5ac first. It was running at handoff. Do not repeat completed builds.

Private offline setup verification 50981467010 and visible wizard check
50982639013 passed. [Builder, SHA-256 and instructions](docs/offline-windows.md).
The combined EXE existed on the disposable runner only. No reusable copy
was published. Retained the verified builder, checksums, inventory and
test evidence in /workspace/siftwarden/b8. Earlier beta files untouched.
