# Desktop architecture

```mermaid
flowchart LR
    UI[PySide6 window and models] --> Q[Qt worker pools]
    Q --> S[Analysis service]
    Files[Local files] --> I[Bounded readers and normalization]
    I --> S
    S --> D[Rule engine and evidence windows]
    S --> M[IF and LOF sample]
    D --> DB[(SQLite workspace)]
    M --> DB
    S --> DB
    Q --> R[Paged reads and summaries]
    R --> DB
    DB --> E[Selected report sections]
    E --> O[HTML, JSON, CSV, PDF]
    UI --> A[Analyst notes and rule revisions]
    A --> DB
```

A file import runs in a transaction. Only committed sessions appear in history.
Each worker opens its own connection. Analysis owns the correlation state and
assigns session-local evidence IDs. A temporary digest index identifies repeated
records. Raw fields travel through plain-text views, with HTML escaping deferred
to report generation. Polling commits batches, so interruption can leave a partial
monitoring session. Stop explicitly to finalize address summaries.

The window coalesces queued searches and ignores stale read results after navigation.
Tables use 100-row pages. Large controls can scroll separately from navigation.
Theme roles and vector glyphs live in sentinel/theme.py. The application uses the
platform font and text labels for severity. Reduced motion bypasses sidebar animation.

To extend ingestion, add a mode and reader in sentinel/ingest.py, normalize through
the event constructor and test invalid values, bounds and provenance. Follow
[format conventions](formats.md). Add tested predicates and evidence groups
in sentinel/detect.py for built-in logic. Use the [rule guide](detection.md) for
literal rules. Include at least one negative control and an expected evidence
sequence. Keep presentation code independent of parsed field assumptions.

The historical CLI calls core modules and pandas directly. Preserve its three
script-based regression suites while evolving the desktop services. Compare
the [initial measurements](baseline.md) before interpreting changes.
