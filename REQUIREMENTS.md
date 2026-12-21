# Recovered requirements and completion matrix

See [Beta 6 verification](docs/beta6.md) and [scope and recovery rules](MASTER_SPECIFICATION.md). Original details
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
|3|Mandatory Engineering Principles|P|Failure-first examples and checkpoint history retained. Original full rubric unavailable|
|4|Technology Stack|V|Python 3.11/3.12 and Windows 3.14.11, Qt, SQLite and sklearn in CI|
|5|Unlimited Extensible Engineering Skill System|V|Registry and eight SKILL.md files support added entries|
|6|Mandatory Anti-AI-Slop Standard|P|Three themes, monitor cancellation, report error and recovery captured. Interactive review of all changed paths pending|
|7|Professional Desktop Architecture|V|Qt workers and independent services in docs/architecture.md|
|8|Original Visual Identity|U|New checks passed for identity and body text contrast at two widths in three themes. Original rubric missing|
|9|Premium Desktop UI/UX|P|Navigation and evidence in six theme and width combinations. Complete keyboard-only and display transfer checks open|
|10|Application Juiciness|U|Fixed stale animation after Reduce motion. Reversal, immediate toggle and focus verified. Original rubric missing|
|11|Main Application Sections|P|All 15 headings reached in empty and populated states. Full principal action review pending|
|12|Security Overview|V|UTC interval keyboard drilldown and event counts tested|
|13|Advanced Log Analyzer|P|Journal JSON and 15 saved Windows EVTX files verified against native counts. Binary journals missing|
|14|Normalized Security Event Model|V|Original records, source fields and timezone regression in test_ingest|
|15|Threat Detection Engine|P|Task exercise F1 0.615 to 0.875. Original synthetic F1 0.786 unchanged. Independent incident verdicts unavailable|
|16|Security Event Correlation|V|test_beta5_workflows and test_resilience verify cross-file AUTH-004 and live replay before stopping with stable IDs|
|17|Detection Rule Manager|V|Constrained Security and Sysmon import, filter, provider rejection, backup restore, reopened findings and native comparisons passed|
|18|Machine Learning and Anomaly Analysis|P|Seeded reservoir and prefix in desktop. IF and LOF both flag 12 late outliers in packaged exercise. Incident labels missing|
|19|IP Intelligence and Risk Scoring|P|Offline third-party IP and CIDR comparison. No network provider|
|20|MITRE ATT&CK Integration|V|14 local references validated against Enterprise v17.1. All mapped default families and task evidence reached original rows in test_attack_navigation. Other techniques unsupported|
|21|Incident Center|V|Timeline, evidence, notes and restored investigation checked|
|22|Live Monitoring|P|200,001 two-file records survived a numbered rotation. Process exit preserved 500 committed rows. Unseen writes and deleted inputs can still be lost|
|23|Reporting and Export|V|Complete JSON, HTML, CSV, aggregate totals, oversized PDF refusal and cancellation in test_complete_export and test_export|
|24|Workspace and Analysis History|V|Legacy checks retained. Beta 5 to 6 direct reopen and restore with identical original bytes|
|25|Database and Local Storage|P|Substituted snapshot rejected at open. Integrity, backup, disk-full and POSIX permissions tested. Cross-account Windows ACL check open|
|26|Security Hardening|P|31 build pins audited and 311 frozen hashes compared. Online installer uses vendor originals. Native advisory and rights review pending|
|27|Offline-First and Privacy|V|Local analysis and non-networked container check|
|28|Performance Engineering|P|50k distinct address overview and 250k import measured on Debian. Other hosts pending|
|29|Reliability and Error Recovery|V|Crash recovery benchmark plus test_resilience and test_backup cover committed state, missing sources, interrupted batches and disk exhaustion|
|30|Accessibility and Desktop Usability|B|Tab loop fixed. Nine theme and scale combinations reached evidence. Narrator and physical mixed DPI require Windows|
|31|Automated Testing|V|Extended Python CI matrix, legacy scripts and security scans|
|32|Real Application GUI Testing|P|Six offscreen reviews, live Qt event loop and Windows installed GUI. Clean consumer OS pending|
|33|Realistic Security Benchmarks|P|15 EVTX exercises and six additional OTRF exercises with frozen labels. Incident dispositions still missing|
|34|Windows Standalone Application|P|Graphical publisher-download setup, Unicode profile, installed statistical checks and removal. Consumer Windows without development tools pending|
|35|Linux Desktop Distribution|P|91 Ubuntu hashes matched. Linux Qt metadata replacement tested. Native rights and portability pending|
|36|PyPI Packaging|P|Source inputs and pure wheel verified. Registry rights and publishing pending|
|37|Optional Docker Support|V|Non-root offline CLI workflow passed|
|38|GitHub Actions and CI/CD|V|Pinned workflow builds, hashes and checks artifacts|
|39|Open-Source Repository Standards|V|MIT, contribution templates and GitHub private reporting verified December 21|
|40|Professional README and Documentation|V|Installation, walkthrough, screenshots and contributor entry points|
|41|Professional Demonstration|V|benchmarks.desktop_review runs the synthetic case to report and captures screenshots in six configurations|
|42|Community and Genuine Public Adoption|B|Owner only in contributors endpoint and zero stars and forks on December 21. Issues 6 and 7 open. Outside use unverified|
|43|OpenAI Codex for Open Source Preparation|P|Six fields mapped. Evidence, public MIT metadata, ownership and profile verified. Private account confirmation remains personal|
|44|Context and Token Optimization|P|Checkpoint reuse. Original budget rules unknown|
|45|Persistent Checkpoint and Recovery System|V|Git history, PROGRESS.md, master specification and this matrix|
|46|Development Phases|P|Six beta checkpoints. Final release gates open|
|47|Continuous Verification Loop|V|Tests, CI and recorded failures retained|
|48|Final Anti-AI-Slop Audit|P|Populated, empty and failed states reviewed in reports/ANTI_AI_SLOP_AUDIT.md. Physical keyboard and speech review pending|
|49|Final Release Quality Gates|B|Requires platform, legal and signing review before stable claims|
|50|Release Engineering|P|Online installer digest refusal verified. Frozen Windows distribution withheld. Full rollback on clean hardware pending|
|51|Final Required Deliverables|P|Beta 6 online installer, source, digests, evidence and private draft prepared. Combined native and Linux distribution gates open|
|52|Final Completion Report|P|Evidence checkpoint available. No final acceptance claim|
|53|Final Execution Directive|P|Continue verified milestones under current maintainer instructions|
