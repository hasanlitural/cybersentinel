# Desktop log import

Choose **Auto** for mixed text lines. The reader looks at the first 4,096 characters and common file suffixes for structured formats. If a first line is ambiguous, select a format explicitly. Import only regular files in trusted local directories. Keep original files for forensic use. A parsed session cannot replace them.

| Mode | Examples and scope |
|---|---|
| Text | Literal TXT or LOG lines, even when a line resembles JSON. |
| Syslog | Traditional month/day or ISO timestamp followed by host, process and message. Auto also inspects the payload. |
| Auth | OpenSSH Accepted and Failed messages, scoped Dovecot failures, some PAM and sudo messages, or ISO timestamp followed by IP, SUCCESS or FAILED, and user. The IP and result can be reversed. |
| Web | Apache and Nginx common or combined access lines and selected error prefixes with client addresses. The 5fc36bf build also recognizes HTTP 400 access records with a quoted incomplete request and complete status and size fields. |
| Firewall | Kernel or iptables records with SRC and DST, optional SPT, DPT and PROTO. |
| DNS | dnsmasq query[type] and BIND client query lines. |
| CSV | Comma-delimited header and one physical line per record, up to 256 distinct column names of at most 128 characters each. |
| JSON | One object, an array, or a list under events, logs, records, data or entries. Maximum 8 MiB per document. |
| JSON Lines | One JSON object per physical line, including structured application records or flat Windows event exports. Use this route for Beta 2 and Linux. |

Use UTF-8 with optional BOM or BOM-marked UTF-16. Newline-delimited records stream in source order. Blank lines are ignored. Oversized records (over 65,536 decoded characters), invalid encodings, binary data, unusable headers and malformed JSON documents stop the import. Malformed individual CSV and JSON Lines records remain visible with an error. Convert large arrays to JSON Lines. Live ingestion uses UTF-8 and complete individual lines only.

## Event semantics

- Raw holds the decoded record without line terminators for line inputs. JSON wrapper entries are re-serialized and carry `raw_reencoded`. For CSV and JSON, `extra` contains the source object. Duplicate records survive ingestion. Session row IDs are separate from the exported event code.
- `original_time` preserves the source timestamp. `time` is UTC ISO 8601 with microseconds. Missing offsets assume UTC and set `assumed_zone`. Traditional syslog uses the import year's UTC calendar year and marks `inferred_year`. Review these assumptions before correlating archived logs or crossing New Year. Invalid times leave `time` null with an error.
- Missing fields normalize to null. Text fields can retain empty strings. Empty or unavailable addresses and ports become null. Invalid addresses and out-of-range ports also generate an error. Raw or structured evidence distinguishes those cases. IPv6 zone IDs are unsupported.
- Structured field aliases are case-insensitive. Examples include TimeGenerated, EventID, IpAddress and TargetUserName. The reader interprets Windows-style 4624 and 4625 as login success and failure. Verify the originating provider before relying on these codes. WorkstationName is the host fallback. Other product-specific nested fields remain in `extra`.
- Detection depends on the source and normalized fields. A plain line without recognizable fields can still be searched. Unknown outcomes remain unknown. PAM records with ruser preserve the invoking user separately from the target.

## Adding a parser

For another syslog payload, write a pure matcher in `sentinel/ingest.py` returning normalized fields or None and register it in `_MATCHERS`. Avoid arbitrary source keys, executable expressions and unbounded regex backtracking. Check positive and negative examples, malformed fields, Auto and manual selection, and the four supplied sample totals with `python -m pytest tests/test_ingest.py`. Add a detector fixture if the matcher supplies new evidence.

## Linux journal exports · source after Beta 2

For authorized records, use journalctl's JSON output, one object per line.
Import the saved UTF-8 file as Auto or JSON Lines. The JSON reader runs no
commands and requests no elevated access. The [exercise](exercises.md)
needs no host logs. For saved binary .journal files use Auto on Linux with
/usr/bin/journalctl. Siftwarden passes only the selected file descriptor.
The input and rendered stream are each limited to 256 MiB with a 120-second
decoder timeout and the regular record size limit. Raw evidence in this
mode is rendered JSON. Preserve the original separately. See the
[archive exercise](beta7-comparison.md#journal-archives). Continuous journal
subscriptions remain unsupported. Protect exports as sensitive evidence.

A journal row requires a string __REALTIME_TIMESTAMP in microseconds since
the Unix epoch and a text MESSAGE. UTC normalization uses integer arithmetic.
_HOSTNAME and _COMM provide host and process when present. Only sshd,
sshd-session and sshd-auth select SSH message interpretation. Unsupported
binary, null or repeated messages and invalid clocks are flagged. The raw
record and extra fields remain available.

## Windows EVTX archives · source after Beta 2

On Windows, choose **Import logs**, select a saved .evtx file on a trusted
local drive and keep Auto. The preview checks the signature. Analysis
uses the local Windows Event Log API to read the file in forward order.
It does not subscribe to a live channel, execute the logged text or load
provider message resources. Use an up-to-date Windows installation and
a non-administrator account. Do not open archives of uncertain origin
outside an isolated environment.

The raw field contains Windows-rendered event XML. Preserve the original
archive separately for forensic examination. The XML timestamp retains
seven fractional digits if present. The normalized UTC timestamp has
microsecond precision. Security channel records from the Windows Security
Auditing provider map 4624 and 4625 to login outcomes. Other providers
retain their event ID in extra metadata to avoid collisions. Repeated
named data fields, oversized rendered records (65,536 UTF-16 units) and
unsupported archives stop the import. XML DTDs and external entities
are forbidden. Export JSON for Linux or the frozen Beta 2 application.
