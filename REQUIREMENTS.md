# Recovered requirements and completion matrix

See [Beta 7 verification](docs/beta7.md), [comparison](docs/beta7-comparison.md), [security audit](docs/beta7-security.md) and [scope and recovery rules](MASTER_SPECIFICATION.md). Original details
beyond these checks remain unverified. The [December 21 acceptance checks](MASTER_SPECIFICATION.md#beta-6-acceptance-criteria-defined-december-21-2026)
are newly defined. IDs correspond one-to-one. Rows 8 and 10 retain U for
the unrecovered original criteria even where the new tests passed. V = Implemented and verified.
U = Implemented but unverified. P = Partially implemented. M = Missing.
B = Externally blocked. Evidence for the release baseline is in
[PROGRESS.md](PROGRESS.md). See [the roadmap](ROADMAP.md) for open gates.

| # | Original section | State | Recovered behavior, evidence or next check |
|---|---|---|---|
|1|Project Mission|V|Offline investigation from SSH sample to report in README|
|2|Existing Project Preservation|V|Earlier upgrade chain retained. Beta 4 wheel workspace and backup verified in Beta 5|
|3|Mandatory Engineering Principles|V|Beta 7 change trace and failures in PROGRESS.md. Scope is the recovered acceptance check only|
|4|Technology Stack|V|Python 3.11/3.12 and Windows 3.14.11, Qt, SQLite and sklearn in CI|
|5|Unlimited Extensible Engineering Skill System|V|Registry and eight SKILL.md files support added entries|
|6|Mandatory Anti-AI-Slop Standard|P|Three themes, monitor cancellation, report error and recovery captured. Interactive review of all changed paths pending|
|7|Professional Desktop Architecture|V|Qt workers and independent services in docs/architecture.md|
|8|Original Visual Identity|U|New checks passed for identity and body text contrast at two widths in three themes. Original rubric missing|
|9|Premium Desktop UI/UX|P|Evidence keyboard path in every theme. Complete keyboard-only walkthrough and physical display transfer pending|
|10|Application Juiciness|U|Fixed stale animation after Reduce motion. Reversal, immediate toggle and focus verified. Original rubric missing|
|11|Main Application Sections|V|benchmarks.desktop_review plus tests/test_desktop.py exercise the principal actions across all 15 entries and isolate stale data on workspace change|
|12|Security Overview|V|UTC interval keyboard drilldown and event counts tested|
|13|Advanced Log Analyzer|V|Bounded Linux journalctl descriptor import and corrupt archive rollback. Journal JSON, EVTX and existing text format checks retained|
|14|Normalized Security Event Model|V|Original records, source fields and timezone regression in test_ingest|
|15|Threat Detection Engine|P|Dovecot failure labels F1 0.163 to 0.548. Task exercise 0.615 to 0.875. Synthetic 0.786 unchanged. Independent incident labels missing|
|16|Security Event Correlation|V|test_beta5_workflows and test_resilience verify cross-file AUTH-004 and live replay before stopping with stable IDs|
|17|Detection Rule Manager|V|Scoped Security and Sysmon import, provider rejection, version restore and native comparisons retained. Two Security rules agree with pySigma on 40 decisions|
|18|Machine Learning and Anomaly Analysis|P|Seeded reservoir and prefix in desktop. IF and LOF both flag 12 late outliers in packaged exercise. Incident labels missing|
|19|IP Intelligence and Risk Scoring|P|Longest-prefix results match netaddr on six generated cases. Offline checks only. Remote disclosure workflow absent|
|20|MITRE ATT&CK Integration|V|14 local references validated against Enterprise v17.1. All mapped default families and task evidence reached original rows in test_attack_navigation. Other techniques unsupported|
|21|Incident Center|V|Timeline, evidence, notes and restored investigation checked|
|22|Live Monitoring|V|200,001 rotated rows and ordered export, two-file late writes, incomplete-input warnings and crash recovery verified. Deleted unread bytes cannot be recovered|
|23|Reporting and Export|V|Complete JSON, HTML, CSV, aggregate totals, oversized PDF refusal and cancellation in test_complete_export and test_export|
|24|Workspace and Analysis History|V|Workspace isolation and legacy checks retained. Beta 6 to 7 online restore and rollback preserved original bytes|
|25|Database and Local Storage|V|Integrity, source identity, failure rollback, POSIX modes and cross-account read/write denial on Windows database and backup verified. No at-rest encryption|
|26|Security Hardening|P|Pillow removed from the new kit. All 22 pins scanned and 531 native inputs matched. Full native advisory and redistribution review open. Private kit withheld|
|27|Offline-First and Privacy|V|Local analysis and non-networked container check|
|28|Performance Engineering|V|250,000 events, 50,000 addresses, cancellation, time and memory measured in Debian and installed Windows. Overview regression recorded|
|29|Reliability and Error Recovery|V|Crash recovery benchmark plus test_resilience and test_backup cover committed state, missing sources, interrupted batches and disk exhaustion|
|30|Accessibility and Desktop Usability|B|Tab loop fixed. Nine theme and scale combinations reached evidence. Narrator and physical mixed DPI require Windows|
|31|Automated Testing|V|Extended Python CI matrix, legacy scripts and security scans|
|32|Real Application GUI Testing|P|Six offscreen reviews, live Qt event loop and Windows installed GUI. Clean consumer OS pending|
|33|Realistic Security Benchmarks|P|External task exercises and 55 Dovecot filter labels. Reproducible scores in docs/beta7-comparison.md. No adjudicated incident set|
|34|Windows Standalone Application|P|[Private offline installer](docs/offline-windows.md) passed account-wide outbound denial, custom Unicode destination, launch and removal. Consumer Windows without development tools pending|
|35|Linux Desktop Distribution|P|91 Ubuntu hashes matched. Linux Qt metadata replacement tested. Native rights and portability pending|
|36|PyPI Packaging|P|Source inputs and pure wheel verified. Registry rights and publishing pending|
|37|Optional Docker Support|V|Non-root offline CLI workflow passed|
|38|GitHub Actions and CI/CD|V|Pinned workflow builds, hashes and checks artifacts|
|39|Open-Source Repository Standards|V|MIT, contribution templates and GitHub private reporting verified December 21|
|40|Professional README and Documentation|V|Installation, walkthrough, screenshots and contributor entry points|
|41|Professional Demonstration|V|benchmarks.desktop_review runs the synthetic case to report and captures screenshots in six configurations|
|42|Community and Genuine Public Adoption|B|Owner only in contributors endpoint and zero stars and forks on December 21. Issues 6 and 7 open. Outside use unverified|
|43|OpenAI Codex for Open Source Preparation|P|Six fields mapped. Evidence, public MIT metadata, ownership and profile verified. Private account confirmation remains personal|
|44|Context and Token Optimization|V|Single recovery procedure in MASTER_SPECIFICATION.md with tested revision, commands, failures and remaining gates in PROGRESS.md|
|45|Persistent Checkpoint and Recovery System|V|Git history, PROGRESS.md, master specification and this matrix|
|46|Development Phases|V|Beta 7 entry, workflow changes, evidence and exit gates recorded in PROGRESS.md. Stable promotion still requires section 49|
|47|Continuous Verification Loop|V|Tests, CI and recorded failures retained|
|48|Final Anti-AI-Slop Audit|P|Populated, empty and failed states reviewed in reports/ANTI_AI_SLOP_AUDIT.md. Physical keyboard and speech review pending|
|49|Final Release Quality Gates|B|Requires platform, legal and signing review before stable claims|
|50|Release Engineering|V|Beta 7 online EXE and ZIP verified after retrieval. Publisher pins, negative control, installed inventory and actual Beta 6 upgrade and rollback passed. Combined builds withheld|
|51|Final Required Deliverables|P|Beta 7 online installer, source, digests, notices, evidence and private draft prepared. Combined native and Linux distribution gates open|
|52|Final Completion Report|P|Beta 7 review records hosts, skips, evidence and unresolved decisions. Final release report awaits stable gates|
|53|Final Execution Directive|V|Verified remote main at 857cd20 with the tested application. Restricted binaries withheld, stable approval open and OSS application unsubmitted|
