# Investigating desktop detections

Start with a rule ID, the supporting event IDs and the triggering record's timestamp.
Check source clock, identity and the destination against the original records. A login
from a shared gateway, scheduled transfer or approved test can explain a finding.
Only an analyst should confirm an incident.

## Conditions

The desktop evaluates 22 versioned built-ins over normalized events. The CLI
keeps its original batch interface and separate rule definitions. Their counts
and ATT&CK assignments can differ. In particular the desktop uses these tests:

| Rules | Evidence and limitations |
|---|---|
| AUTH-001, AUTH-006 | Five failures per IP in 300 seconds, or four distinct failed accounts per IP in 600 seconds. Passwords are unavailable. Multi-user failures can suggest spraying, with no proof of reused credentials. |
| AUTH-002, AUTH-003, AUTH-005 | Root login attempt, explicit lockout message or Windows 4740, successful login before 06:00 or from 22:00 UTC. A blocked connection alone cannot establish a lockout. |
| AUTH-004 | Three failures then success within 300 seconds, same IP and username and equal host field. Missing hosts can agree. Each success resets the failure streak. |
| AUTH-007 | One user and IP log in to three distinct recorded hosts in 600 seconds. Windows WorkstationName alone is insufficient to identify a target. |
| PRIV-001, WIN-001, WIN-002 | Three logged sudo failures per account and host in 300 seconds, Windows account creation (4720) or group addition (4728, 4732, 4756). Verify group rights. Multiple records may describe one request. |
| SYS-001, SYS-002 | Specific shell or chmod strings in system, authentication, process or Windows messages. Quoted text can match without execution. |
| NET-001, NET-002 | Ten distinct denied ports per source and destination in 60 seconds, or a watchlisted destination port. Port numbers alone establish neither transfer direction nor service identity. |
| NET-003, NET-004 | Five distinct DNS names with a label of 48+ characters, or three 2xx responses of at least 10 MiB, per IP in 300 seconds. Check normal application traffic. |
| WEB-001, WEB-002, WEB-005, WEB-006 | Limited SQL, parent path, command and script markers in request targets after two URL decoding passes. Attempt indicators cannot establish exploitability or success. |
| WEB-003, WEB-004 | Scanner user agent or 20 HTTP errors (400–599) per IP in 300 seconds. User agents can be forged. |

A confidence score expresses the **kind of evidence** on a fixed ordinal scale.
A local literal match gets 30, a built-in single record 40, and a multi-record
built-in correlation 70. These weights have no statistical calibration.
Severity is a separate, editable triage priority.

## Correlation boundaries

Feed files in chronological order. Each analysis owns one engine. Correlation
retains only the most recent threshold-sized evidence set per rule and entity.
Where distinct values matter, a repeat refreshes its previous place. Other
repeated rows count separately. A window includes both boundaries and reports
at most once through the configured interval following its previous alert.
Single-event tests normally produce one finding per matching event. Events
older than the last match within a group are excluded from that window.
An event can support multiple findings.

Windowed rules need normalized timestamps and their grouping fields. Keys and
distinct string members over 256 characters are excluded. The 4,096 most
recently touched groups share a least-recently-used cache. Eviction, unordered
sources, missing identifiers and incorrect clocks can cause missed correlations.
The engine performs no cross-session matching or retrospective replay.

## Rule authoring

Export and review the current rule list before importing a replacement. An
empty list disables all rules. This minimal complete file activates only a local
synthetic condition. Append its object to an existing exported array to keep
the other rules.

```json
[
  {
    "id": "LOCAL-01", "version": 1, "name": "Lab error marker",
    "category": "Local", "severity": "LOW", "enabled": true,
    "description": "Review repeated lab errors.",
    "contains": "lab-error", "threshold": 2, "seconds": 60,
    "technique": "", "ignore_ips": ["192.0.2.10"]
  }
]
```

A custom rule matches a case-insensitive literal in raw text. Its threshold
above one groups by IP or, if unavailable, host plus user. No regular
expressions or executable conditions are supported.
Sigma field selections, Boolean conditions and modifiers cannot generally
be represented by a single substring. Review any manual translation on
positive and negative samples. Treat all custom labels and mappings as claims
from the rule author.

Use 0–64 rules. IDs start with an uppercase ASCII letter and contain up to 32
uppercase letters, digits, hyphens or underscores. Name, category, description
and literal allow 96, 64, 512 and 128 printable characters respectively.
Use INFO, LOW, MEDIUM, HIGH or CRITICAL. Thresholds range from 1 to 100,
windows from 1 to 86,400 seconds. Optional ignore_ips excludes up to 256 exact
source addresses per rule before correlation. Version defaults to 1. Only
known technique IDs or the empty string are accepted. Built-in semantics
are fixed in sentinel/detect.py. Add a new built-in there by defining its
metadata, predicate and grouping behavior, then test expiration, false positives,
missing fields and evidence linkage in tests/test_detect.py.

## Synthetic security evaluation

Run `python -m benchmarks.detection` from the checkout. The project-generated
fixtures use documentation IP addresses and fictional accounts. No third-party
logs are distributed in this benchmark. Twelve independent scripted scenarios
have intent labels assigned before evaluation. Any AUTH-001, AUTH-004 or
AUTH-006 finding predicts a positive scenario. This evaluates three of 22
built-ins together. It cannot estimate field accuracy, individual rule
precision or ML performance.

| TP | TN | FP | FN | Precision | Recall | F1 | False positive rate |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 4 | 5 | 1 | 2 | 0.800 | 0.667 | 0.727 | 0.167 |

Stale unattended credentials caused the false positive. Sparse and short
unauthorized sequences were missed. The benign two-error example and
unauthorized two-error example have identical observable events. Extra
context is necessary to distinguish them.

A separate run generated 100,000 normalized logins for 200 synthetic sources
on Debian 13 x86-64, Xeon Platinum 8573C, Python 3.12.14. With tracemalloc
active, the generation and detection loop took 9.357 s (10,687 events/s),
reported 66 findings and peaked at 357,174 traced bytes. This single run
excludes the interpreter, fixed fixtures, initialization, parsing, database,
models and GUI. Traced allocations are only a subset of process memory.

## ATT&CK references

The offline lookup contains 14 selected techniques with original short summaries
and one relevant tactic each. IDs, names and tactics checked against
[Enterprise ATT&CK v17.1](https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-17.1.json)
(SHA-256 `0d1c347a4d584cf7e11ef46556c33b7689341443bf86299188d46c307274323b`).
These are partial investigative links. For instance T1190 requires an exposed
service and exploitation, while a matching HTTP request alone supplies neither.
Unlisted techniques have no documented coverage. Custom mappings remain unverified.
No online lookup occurs during analysis.

### MITRE ATT&CK notice

License
-------
The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for research,
development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce
MITRE's copyright designation and this license in any such copy.

"© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."

Disclaimers
-----------
MITRE does not claim ATT&CK enumerates all possibilities for the types of actions and behaviors documented as part
of its adversary model and framework of techniques. Using the information contained within ATT&CK to address or cover
full categories of techniques will not guarantee full defensive coverage as there may be undisclosed techniques or
variations on existing techniques not documented by ATT&CK.

ALL DOCUMENTS AND THE INFORMATION CONTAINED THEREIN ARE PROVIDED ON AN "AS IS" BASIS AND THE CONTRIBUTOR, THE
ORGANIZATION HE/SHE REPRESENTS OR IS SPONSORED BY (IF ANY), THE MITRE CORPORATION, ITS BOARD OF TRUSTEES, OFFICERS,
AGENTS, AND EMPLOYEES, DISCLAIM ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT
THE USE OF THE INFORMATION THEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR
FITNESS FOR A PARTICULAR PURPOSE.

## Import one global Sigma keyword · source after Beta 2

Download the [training JSON](sigma-keyword.json). Open Detection rules,
choose Import rules and review Details before confirming. This object adds
one rule to the active set. The existing native JSON **list** format still
replaces the whole set after confirmation. Keep a backup before changes.

The accepted subset uses the six fields in the example. A canonical
lowercase UUID is encoded in base32 for a stable SIG- identifier. Use a
standard Sigma level, an explicitly empty logsource and one literal string
in the keywords list. The condition must equal keywords. The reader rejects
source restrictions on keywords, additional fields, patterns, escapes,
filters and compound conditions. Never remove a source restriction to force
a conversion. No external rule code runs.

The local rule performs a case-insensitive substring search on each raw
record in future analyses. Import [the journal exercise](journal.jsonl)
in a training workspace. The keyword matches six records including the copy
from logger. The built-in AUTH-001 uses only the five SSH observations.
Inspect why a text match and a behavioral indicator differ. Restore the
previous revision afterward. Export writes native rules, not Sigma.

## Windows Security Sigma subset

Choose Detection rules → Import rules and select the
[task change example](scheduled-task.yml). Inspect Details before
confirming. Import a Security channel export with source name
Microsoft-Windows-Security-Auditing. Look for T1053.005 in MITRE ATT&CK,
then select the finding and open View evidence. Check task ownership and
the change record. Creating a task alone does not establish misuse.

Use UTF-8 JSON or one YAML document up to 32 KiB, eight nesting levels
and 512 parser events. A Windows selection requires product windows,
service security and an exact EventID. Other fields are TaskName,
TargetUserName, SubjectUserName, TargetDomainName and IpAddress.
Match literal strings case-insensitively with equality, contains,
startswith or endswith. Field alternatives are OR, fields are AND.
The only conditions are `selection` and `selection and not filter`.
A missing field fails the corresponding field test. Use at most one
locally supported attack.t tag. No patterns, escapes, aliases, duplicate
keys or custom tags. Native export remains JSON. Imported conditions are
read-only. Reimport from the original in a new rule revision when changing
semantics. Earlier versions cannot read scoped revisions. Back up first.

[PyYAML](https://github.com/yaml/pyyaml) 6.0.5 (MIT) supplies a bounded
event and node reader. BaseLoader preserves scalar text without invoking
custom object constructors. Compared with [pySigma](https://github.com/SigmaHQ/pySigma)
(LGPL-2.1), this accepts fewer conditions and needs no backend or
pipeline. The desktop checks the subset against its normalized event
model and rejects unsupported semantics. See the [Sigma specification](https://github.com/SigmaHQ/sigma-specification/tree/main/specification).
The [exercise comparison](scenarios.md#windows-task-changes-across-five-independent-exercises)
measures the new input path. The previous importer accepted one unscoped
JSON keyword only.

Run `python -m benchmarks.attack /path/to/enterprise-attack-17.1.json`
against the [MITRE STIX bundle](https://github.com/mitre-attack/attack-stix-data/blob/master/enterprise-attack/enterprise-attack-17.1.json).
All 14 local IDs, names and selected tactics matched non-retired entries.
Each row shows one relevant tactic. Descriptions are local summaries.

## Sysmon task process exercise

Import [the process launch rule](task-process.yml) alongside
[the Security event rule](scheduled-task.yml) in a disposable training
workspace. The first requires the Microsoft-Windows-Sysmon provider,
Microsoft-Windows-Sysmon/Operational channel and process creation ID 1.
It uses Image with a case-insensitive path suffix beginning with a
backslash. An executable whose name merely ends with the same letters
fails the check. The Sysmon selection supports EventID, Image, ParentImage
and User. A single leading backslash is allowed for image suffixes.
The Windows Security grammar remains separate. Backup before saving
a new revision because older clients can reject newer scoped rules.

A process event indicates a launch. It cannot establish a successful
change, unauthorized activity or file authenticity. A Security event
records a change without proving intent. Always check who requested the
change and compare host, time and original source. See the
[external comparison](scenarios.md#beta-6-task-telemetry).
