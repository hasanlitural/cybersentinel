# Exporting a case

Use a separate local workspace for the [synthetic authentication log](demo.log.sample).
Its 40 invented SSH records use documentation addresses from RFC 5737, example
accounts and an example hostname. They contain no real credentials or telemetry.
Do not use this fixture to estimate field accuracy.

## Walk through the evidence

1. Import the sample with automatic format detection, the built-in rules and
   the 5% anomaly setting. Verify 40 events and zero parse errors.
2. Open the two high-severity detections. The same source, `203.0.113.78`,
   made five unsuccessful attempts from 11:00:00 to 11:01:08 UTC on 14 October
   2025. Check events 33–37 for AUTH-001. For AUTH-004, inspect events 35–38.
   The final event records successful authentication as `example-ops`.
3. Compare the possible ATT&CK mappings T1110 and T1078 with the evidence.
   Five failures plus one success and two overlapping detections produced a
   local score of 48. The same events contributed to both findings.
   In the [recorded run](example.html), events 7, 37 and 38 were [model
   outliers](models.md). Event 7 belongs to a different source.
4. Create an incident from AUTH-004. Record the evidence IDs and investigate
   whether the account owner recognizes the source. An authorized user could
   have mistyped a password. Leave the case under investigation until there
   is corroborating evidence.
5. Include incidents and detections in a local report to preserve the analyst
   timeline and associated findings. Include events only if the recipient
   may see their raw contents. For aggregate sharing, enable redaction.

## What leaves the workspace

Full reports include session metadata and the requested sections. Source names,
account names, addresses, free-form notes and raw log entries may be sensitive.
Choose a private local directory and a new filename. Files are unencrypted.
Cancelled or failed renders leave the chosen destination unchanged. A process
crash may leave a temporary file in the output directory.

Redaction discards **all** individual records and original metadata. It retains
the export time, section counts, detection severity counts, truncation markers
and explanatory text. Even aggregate counts can identify small populations.
Review the exported file before sharing.

Desktop JSON, HTML and CSV exports stream every selected row from one SQLite
snapshot. Aggregate exports count all selected rows. Full PDF is limited to
10,000 records and four million stored JSON characters per section. Larger
PDF requests fail before replacement. The internal preview and older reports
can be truncated. Check `truncated_sections` before drawing conclusions.

| Format | Intended use |
| --- | --- |
| JSON | Preserve field types, nested findings, timelines and evidence IDs. |
| HTML | Read the standalone report offline. The exporter escapes values and disables scripts. |
| CSV | Import as UTF-8, comma-delimited text with double-quoted fields. One row per field. Potential formulas get a leading apostrophe. Use text mode because spreadsheet programs can reinterpret data after editing or resaving. |
| PDF | Print A4 reports. Unicode uses visible JSON escapes in the standard PDF font. For more than 1,500 pages select fewer sections or choose JSON. |

The original CLI has separate HTML and JSON formats. Its HTML report shows
at most 100 alerts. Desktop redaction does not apply to CLI output.

## Recreate the example

Run this Python code from the repository root with project dependencies
installed. The temporary database isolates the exercise from active cases.
The example captures the investigation before any analyst action. Export times
and anomaly scores can differ across runs and library versions.

```python
from pathlib import Path
from tempfile import TemporaryDirectory

from sentinel.export import write
from sentinel.service import analyze
from sentinel.store import Store

with TemporaryDirectory() as tmp:
    store = Store(Path(tmp))
    sid = analyze(store, [Path("docs/demo.log.sample")], "Synthetic demo")
    data = store.report(sid, ["detections", "ips", "anomalies"])
    write(Path("docs/example.html"), data)
```
