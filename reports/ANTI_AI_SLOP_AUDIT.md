# Siftwarden 1.0 Beta 4 review

The two-color S mark appears beside the product name. Regenerated the
[overview](../docs/screens/overview.png), detection and rule views from
the Qt application with four bundled samples. The overview showed
555 events and 178 detections. In Dark, Light and AMOLED at 1100 × 740,
the Settings runtime label occupied its full 711 × 75 visible area.
This Debian 13 offscreen check does not establish screen reader output or
mixed-monitor behavior. First paint after imports took 255 ms and the
sample import took 1.903 s in one run. Maximum observed timer interval
was 79.5 ms. These are local observations, not performance guarantees.

# CyberSentinel 1.0.0b1 review

Reviewed the beta implementation at 784d77f. The stable release review remains open.
The reference workflow imports a local log, selects a finding, inspects the
supporting events, records a decision and exports selected report sections.

## Findings and corrections

| Area | Observation and correction | Verification |
|---|---|---|
| Layout | Windows minimum-size hints forced 1186 pixels in a 1024-pixel window. Page-local scrolling keeps controls reachable. Heading hints wrap. | Original three layout tests plus a 22-point action visibility check in tests/test_desktop.py. |
| Evidence | A single daily bar obscured within-day activity. Single-day sessions now use hourly UTC buckets. | tests/test_service.py checks each hour against its event query. |
| Interaction | A worker could lose the signal receiver before delivery, leaving empty views. The window owns the receiver through completion. Searches discard obsolete results. | Desktop import, investigative navigation, cancellation and shutdown tests. |
| Alert quality | Legacy grouping merged separate bursts. A quiet interval now starts a new group. The desktop preserves supporting IDs and displays its confidence rationale in the rule guide. | Legacy window regression and [detection evaluation](../docs/detection.md). |
| Input safety | Imported text could reach HTML or the terminal unchanged. Escaping, output controls, file limits and private writes now cover both analysis workflows. | [Threat model](../docs/security.md) and export, parser and legacy security suites. |
| Delivery | The initial documentation described the CLI alone. Installation, synthetic investigation, license and release boundaries now accompany real captures. | [README](../README.md) and [release procedure](../docs/release.md). |

## Visual and performance evidence

Inspected the [dark overview](../docs/screens/overview.png), [light finding details](../docs/screens/detections.png)
and [AMOLED rule manager](../docs/screens/rules.png) at 1366×800.
Counts and the activity plot reflect the included samples, with no production seed data.
The overview shows active days only. Adjacent bars can represent nonconsecutive dates.
Tables expose additional fields by scrolling and selection. Navigation has text labels,
keyboard search and a reduced-motion setting. Severity uses text independently of color.
OS screen readers, high-contrast modes and mixed-DPI monitors still need manual checks.

Run `python -m benchmarks.desktop` in a disposable checkout to regenerate these captures.
On the Linux offscreen run, first paint after module imports took 133 ms.
Processing through overview took 1.68 s for 555 records. Median and maximum
observed intervals of a 20 ms timer were 19.9 and 68.8 ms. Close took 3.2 ms.
One observation cannot establish latency percentiles or an end-to-end cold start.
See [larger inputs](../docs/performance.md) and the [CLI baseline](../docs/baseline.md).

## Release concerns

171 local tests passed with 90% statement coverage of sentinel. The synthetic
authentication evaluation missed two scenarios and flagged one benign scenario.
Evidence retention is manual, files are unencrypted, custom rules are limited
to constrained matching and monitoring covers individual files. Review provenance,
native libraries, source distribution obligations, installer signing and platform
results in [PROGRESS.md](../PROGRESS.md) before any stable release.

## Platform follow-up

[GitHub Actions](https://github.com/hasanlitural/cybersentinel/actions/runs/50390287681)
confirmed the three previously failing Windows layout cases. All build jobs passed,
including Windows installation, two application launches and uninstallation.
See [the checkpoint](../PROGRESS.md) for the exact SHA, skipped cases and remaining
interactive checks. The beta designation still applies.

## Beta 2 review · December 20, 2026

The interval control has a keyboard regression test. Ten desktop tests
passed offscreen at scale 1.5. This does not assess a screen reader or
movement between physical displays. The two-record UTC exercise preserves
both source lines in a reader test. The false-positive exercise labels its
assumed authorization separately from the log. The [56-case evaluation](../docs/scenarios.md)
includes all 22 rules and reports six misses and six false positives.
The [bundle review](../docs/licensing.md) lists attribution gaps.

## Source review after Beta 2

Reviewed the 1366×800 Qt offscreen captures of Dark overview, Light
detections and AMOLED rules with real sample imports. All three showed
populated results, selected rows or grouped activity and usable actions.
The current 555-event session produced 178 detections and 47 anomaly
candidates. The Beta 2 screenshot shows 49 candidates, so it cannot be
used to validate the modified parser. One run took 224 ms to first paint
after imports and 2.159 s to populate the overview. The longest observed
20 ms timer gap was 67.9 ms. Physical display performance is unknown.

The active workspace was missing from the Qt accessible name. A failing
QAccessible regression prompted full case names, dynamic sidebar actions
and matching stop labels. A Space-key test checks both sidebar states
with reduced motion. These checks do not establish Narrator compatibility.

## Verification after the accessibility and reader changes

At ea35e2f the eleven desktop tests passed at QT_SCALE_FACTOR 1.25 and 2
in separate Linux offscreen runs. The additional folder monitor and indicator
checks subsequently passed at default scale. The live source tests confirm
folder scope, new file discovery and independent retries. The local IP result
dialog showed a subnet match without logging the queried address in activity.
The journal exercise yielded six literal matches but only five SSH records
in the behavioral finding. No live service, external reputation response or
real customer incident was simulated. See [evaluation](../docs/scenarios.md)
for the 20 unresolved held-out SSH sources and unchanged false alarm counts.
The [Windows review](../docs/licensing.md) leaves distribution gates open.

## Beta 3 Settings review

At 6855743, inspected actual Qt 6.12.1 offscreen captures at 1100 × 740,
125% scaling in Dark, Light and AMOLED. About showed the loaded runtime
versions and LGPL text below the model settings. The full 711 × 75
logical-pixel label was visible in all three captures. The Qt accessibility
interface exposed the name. Tests check keyboard selection and Tab focus.
These checks cannot establish Narrator speech, native focus appearance
or behavior when moving between physical monitors.

## Monitoring warning after Beta 3

Stopped a real worker after 500 of 501 synthetic lines. The earlier
checkout showed Stopped. In the updated application, the overview showed
Partial and the footer identified the five unread bytes. Inspected the
populated Qt 6.12.1 window offscreen at 125% in Dark, Light and AMOLED
at 1024 × 680 and 1366 × 800. The footer remained visible. A pytest-qt
check captured one accessible completion announcement without the file,
path or session name. Actual speech and cross-display focus need testing.

## Restored session warning

The first layout tried to fit the full reason in the State column.
At 1024 × 680 the cell truncated it. Moved State next to the session
name, left the short state visible and placed the reason first in
the plain-text details. Rechecked the three themes at both sizes
above with the same input. The stored reason is available through
the cell's accessible text and tooltip. After moving down with the
keyboard to a drained or older session, the old reason clears.

## Keyboard evidence navigation after 0c76cc2

On the extracted 7a879fb Windows wheel under Debian Qt offscreen, Tab
cycled inside a populated table for 50 presses. The targeted source test
failed at the transition to details. Row selection now uses arrows. Tab
moves between controls. In a two-finding exercise with reduced motion,
Ctrl+K and the Threat detection search placed focus on navigation.
The thirteenth Tab reached View evidence and Space showed records 33–37.
The accessible name and full button bounds were checked in Light and
AMOLED at 1024 × 720 and Dark at 1366 × 720 at each of 100%, 150% and
200% simulated scale. Separate tests cover reverse traversal, keeping
the second selection and leaving incident notes. Physical Windows
screen reader output remains untested.

## Beta 5 · December 21

Reviewed the wheel in Qt offscreen with the scheduled task exercise.
Light and AMOLED at requested 1024 × 720 and Dark at 1366 × 720 produced
one filtered rule and two findings after the worker finished. The narrow
rule column elides the identifier. The detail pane exposes the full value
and evidence reference. Space and Tab operated the new import choices.
[Populated screens and exercises](../docs/exercises.md) show what the
analyst can check. Physical display transitions, focus announcements
and motion comfort still need interactive review.

## Beta 6 review · December 21, 2026

Run `QT_QPA_PLATFORM=offscreen python -m benchmarks.desktop_review /tmp/siftwarden-review`
on Linux. The test uses a fresh temporary profile for each run. All 15
navigation headings opened in empty and populated cases at 1024×720 and
1366×768 across all three themes. The [evidence view](../docs/screens/beta6-evidence.png)
followed AUTH-001 to records 33–37. The small window requires horizontal
scrolling for later fields. The invalid extension dialog gives supported
formats and leaves the destination absent. A subsequent redacted export
succeeded. Cancelling the monitor dialog created no session.

The lowest calculated contrast for normal and secondary text against
canvas, rail and inset was 8.02:1 in Dark, 5.87:1 in Light and 11.57:1
in AMOLED. These palette checks exclude icons and transient states.
The original rail could access a deleted animation after enabling reduced
motion. The regression checks repeated toggles, accessible labels and
keyboard focus after expanding. Early reversal settled at full width.
The title and icon were present in all three themes. Original subjective
design requirements are unavailable. These tests do not simulate speech,
physical display movement or interactive keyboard navigation by a user.

## Beta 7 · December 21, 2026

Replayed [the desktop review](../benchmarks/desktop_review.py) on
Debian 13 using the real Qt event loop with the offscreen platform.
Each of Dark, Light and AMOLED reached all 15 navigation entries
with empty and populated workspaces at 1024×720 and 1366×768.
Minimum measured body text contrast was 8.02, 5.87 and 11.57 respectively.
Checked rendered empty, evidence and invalid-export images. The five
linked records and the selected JSON detail were distinct. At 1024
pixels some columns require horizontal scrolling. The error dialog
shows the supported extensions and retains the technical error class.
A subsequent aggregate export succeeded. Cancelled import created
no session. These images are available in the private review evidence.

A drill from findings to anomalies exposed stale event selection before
the next query completed. The regression stopped the query, confirmed
the previous record could still be selected and then verified the fix
clears both selection and details and disables incident creation until
the requested row arrives. Keyboard checks used Ctrl+K, Ctrl+L, Enter
and Ctrl+F in every theme. Navigation now describes the primary action
on result grids. The momentary loading state has a visible label.

The six runs exercised anomaly evidence, local IP relationships,
incident evidence, technique filtering, stored session reopening,
rule search, help, settings and blank-workspace isolation. Additional
[Qt tests](../tests/test_desktop.py) exercise live start and stop,
incident editing, overview filters and export. The original subjective
identity and motion criteria are unavailable. Narrator, physical mixed-DPI
transfers and the clean consumer installer walkthrough remain open.
