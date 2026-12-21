# Recovered requirements and completion matrix

See [Beta 4 verification](docs/beta4.md) and [scope and recovery rules](MASTER_SPECIFICATION.md). Original details
beyond these checks remain unverified. V = Implemented and verified.
U = Implemented but unverified. P = Partially implemented. M = Missing.
B = Externally blocked. Evidence for the release baseline is in
[PROGRESS.md](PROGRESS.md). See [the roadmap](ROADMAP.md) for open gates.

| # | Original section | State | Recovered behavior, evidence or next check |
|---|---|---|---|
|1|Project Mission|V|Offline investigation from SSH sample to report in README|
|2|Existing Project Preservation|V|Betas 1–4 upgrade chain, original database digest and legacy CLI verified|
|3|Mandatory Engineering Principles|P|AGENTS.md and targeted regressions. Original full rubric unavailable|
|4|Technology Stack|V|Python 3.11/3.12 and Windows 3.14.11, Qt, SQLite and sklearn in CI|
|5|Unlimited Extensible Engineering Skill System|V|Registry and eight SKILL.md files support added entries|
|6|Mandatory Anti-AI-Slop Standard|P|Tracked audit, three-theme warning and history captures. Full original rubric unavailable|
|7|Professional Desktop Architecture|V|Qt workers and independent services in docs/architecture.md|
|8|Original Visual Identity|U|Siftwarden SVG, ICO and PNG rendered. Three themes inspected. Original design criteria unavailable|
|9|Premium Desktop UI/UX|P|Layout tests and populated screenshots. Mixed displays pending|
|10|Application Juiciness|U|Activity progress and feedback present. Original motion rubric unavailable|
|11|Main Application Sections|P|Desktop navigation present. Compare individual workflow gates below|
|12|Security Overview|V|UTC interval keyboard drilldown and event counts tested|
|13|Advanced Log Analyzer|P|Text, structured formats and journal JSON verified. Windows saved EVTX verified on synthetic runner record. Binary journals missing|
|14|Normalized Security Event Model|V|Original records, source fields and timezone regression in test_ingest|
|15|Threat Detection Engine|P|22 rules, SSH, PAM, Loghub and web peer attribution. More independent incident labels needed|
|16|Security Event Correlation|P|Entity windows available. Extend cross-source sequences|
|17|Detection Rule Manager|P|One unscoped Sigma JSON keyword supported. Scoped logic and YAML unsupported|
|18|Machine Learning and Anomaly Analysis|P|IF and LOF compared on 5,000-row prefix, reservoir and stride. Loghub queue overlap measured. Incident labels missing|
|19|IP Intelligence and Risk Scoring|P|Offline third-party IP and CIDR comparison. No network provider|
|20|MITRE ATT&CK Integration|P|Partial mappings and attribution in docs/detection.md|
|21|Incident Center|V|Timeline, evidence, notes and restored investigation checked|
|22|Live Monitoring|P|156k two-file backlog drain, 129,600 records across 17 drained rotations. Known unread input now stays Partial. Unseen writes can be lost|
|23|Reporting and Export|P|Four formats and redaction tested. Large reports can truncate|
|24|Workspace and Analysis History|V|Betas 1–3 direct workspace and backup checks on Debian. Coexistence tested|
|25|Database and Local Storage|P|250k restore and overflow rollback verified. Unencrypted files require OS protection|
|26|Security Hardening|P|Runtime pins, SBOM, project-only upload checks. Native advisory and licensing review open|
|27|Offline-First and Privacy|V|Local analysis and non-networked container check|
|28|Performance Engineering|P|50k distinct address overview and 250k import measured on Debian. Other hosts pending|
|29|Reliability and Error Recovery|P|Disk full, interrupted batches, unread stop and rotation checked. Long soak pending|
|30|Accessibility and Desktop Usability|B|Tab loop fixed. Nine theme and scale combinations reached evidence. Narrator and physical mixed DPI require Windows|
|31|Automated Testing|V|Extended Python CI matrix, legacy scripts and security scans|
|32|Real Application GUI Testing|P|Qt event loop and three themes. Interactive clean OS checks pending|
|33|Realistic Security Benchmarks|P|Loghub templates and 129 eligible web records across 15 fixtures. Incident-level labels missing|
|34|Windows Standalone Application|P|Beta 4 passed sequential upgrades, fresh Unicode standard-user install, shortcut, smoke and removal. Clean disconnected VM pending|
|35|Linux Desktop Distribution|P|91 Ubuntu hashes matched. Linux Qt metadata replacement tested. Native rights and portability pending|
|36|PyPI Packaging|P|Source inputs and pure wheel verified. Registry rights and publishing pending|
|37|Optional Docker Support|V|Non-root offline CLI workflow passed|
|38|GitHub Actions and CI/CD|V|Pinned workflow builds, hashes and checks artifacts|
|39|Open-Source Repository Standards|V|MIT, contribution templates and GitHub private reporting verified December 21|
|40|Professional README and Documentation|V|Installation, walkthrough, screenshots and contributor entry points|
|41|Professional Demonstration|P|Synthetic walkthrough and example report. Original media scope unknown|
|42|Community and Genuine Public Adoption|B|Issues 6 and 7 open. Issue 8 fixed. No verified external adoption|
|43|OpenAI Codex for Open Source Preparation|P|Six fields mapped privately. Account verification is personal|
|44|Context and Token Optimization|P|Checkpoint reuse. Original budget rules unknown|
|45|Persistent Checkpoint and Recovery System|V|Git history, PROGRESS.md, master specification and this matrix|
|46|Development Phases|P|Baseline and four beta checkpoints recorded. Stable gates open|
|47|Continuous Verification Loop|V|Tests, CI and recorded failures retained|
|48|Final Anti-AI-Slop Audit|P|Review in reports/ANTI_AI_SLOP_AUDIT.md. Final interactive checks pending|
|49|Final Release Quality Gates|B|Requires platform, legal and signing review before stable claims|
|50|Release Engineering|P|Public CI omits combined packages. Windows wheel verified. Setup retained only as CI hash. Rights gate remains|
|51|Final Required Deliverables|P|Beta 3 kits preserved. Siftwarden Beta 4 wheel, source and Windows SBOM verified. Public standalone release pending|
|52|Final Completion Report|P|Evidence checkpoint available. No final acceptance claim|
|53|Final Execution Directive|P|Continue verified milestones under current maintainer instructions|
