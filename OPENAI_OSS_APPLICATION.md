# Codex for Open Source application evidence

**Draft, unsubmitted. Eligibility remains unverified.** On 2026-12-13 and on revisiting the application form on 2026-12-18, the
network proxy denied access to the [OpenAI application page](https://openai.com/form/codex-for-oss/)
and developer community pages with HTTP 403. The [official Codex repository](https://github.com/openai/codex)
did not establish the current program requirements. Before applying, check the
current official form, record its date, terms and eligibility criteria, and
compare each requirement against public evidence. No approval, affiliation,
benefits or award is implied.

## Project and public record

[CyberSentinel](https://github.com/hasanlitural/cybersentinel) helps analysts
and students follow defensive indicators back to local log evidence. The
desktop beta aims to support investigations on machines where sensitive
records must stay offline.

On 2026-12-13 and on revisiting the application form on 2026-12-18, the [GitHub repository API](https://api.github.com/repos/hasanlitural/cybersentinel)
reported a public repository owned by `hasanlitural`, zero stars, zero forks,
zero open issues and no detected project license. The
[contributor endpoint](https://api.github.com/repos/hasanlitural/cybersentinel/contributors)
listed one account, `hasanlitural`, with one commit. The observed public
`main` revision was [8f8cc88](https://github.com/hasanlitural/cybersentinel/commit/8f8cc889065f4f5ae9a88b7fa7d0dc8e010e07e2),
the initial CLI commit dated 2026-11-07. Refresh these figures before
submitting. There is no verified downstream adoption or community impact
to report.

The applicant's identity, current maintainer responsibilities and authority
to speak for the project require confirmation. The owner account and original
commit establish authorship evidence only. Local development commits do
not establish additional public contributors.

## Development evidence for review

The public [desktop-beta-1 branch](https://github.com/hasanlitural/cybersentinel/tree/desktop-beta-1) added model scoring in `768cf23`, session storage in
`d65009a`, detection and correlation in `a9bbd16`, safe report handling in
`45efe6d` and bounded ingestion in `79b4202`. The PySide6 desktop uses
Python services independent of Qt and a local SQLite workspace. Input bounds,
parameterized storage, constrained rules and escaped exports address risks
from untrusted records. Review the [test and release checkpoint](PROGRESS.md)
before quoting a final test count, platform or package result.

The [CLI baseline](docs/baseline.md) recorded 201 authentication events in
1.730 seconds for a single CLI analysis on Debian 13 with Python 3.12.14.
In a separate local service check, the [synthetic exercise](docs/community.md)
produced 40 events, two rule matches, three statistical outliers and no parse
errors. Its built-in rules cited records 33–37 and 35–38 respectively.
The [model evaluation](docs/models.md) uses a deliberately planted outlier.
These small fixtures cannot establish production accuracy or user impact.

## Beta evidence as of 2026-12-18

The owner authorized the MIT license for the original project, copyright
Tural Hasanli. The public default branch still represents the CLI baseline.
The repository API reported zero stars, forks and open issues on recheck.
Automated commits and build downloads provide no evidence of adoption.

[Build 784d77f](https://github.com/hasanlitural/cybersentinel/actions/runs/50390287681)
passed 171 tests on each of Ubuntu Python 3.11 and 3.12. The local development
run measured 90% statement coverage of the sentinel package. A prior
[50,000-row synthetic run](docs/performance.md) took 5.133 seconds and peaked
at 125.6 MiB. The [three-rule exercise](docs/detection.md) produced one
false positive and two misses. Improving sequence detection with broader
labeled telemetry is a concrete maintenance need.

## Proposed maintenance work

A maintainer would review rule evidence and false positives, triage reports,
maintain compatibility across platforms, track dependency advisories and
verify release artifacts. The [roadmap](ROADMAP.md) prioritizes licensing,
Windows installation, failure recovery and reproducible evaluation.

- Codex could help turn sanitized bug reports into regression fixtures and
  compare parser changes across supported platforms.
- Codex Security could support review of input handling, workspace imports,
  report boundaries and CI permissions, with findings verified by maintainers.
- If offered, API credits could support a separate, opt-in development study
  comparing generated explanations with analyst-reviewed synthetic cases.
  Measure unsupported claims and missed evidence before any product proposal.
  Keep the desktop independent of cloud services. Never send private case data.

## Gaps before submission

1. Verify current official requirements and confirm the actual applicant's role.
2. The owner authorized MIT licensing for the original code. Verify third-party redistribution terms and the public license file.
   A public repository alone does not establish open-source status.
3. Link the reviewed release if one is published. Keep beta CI evidence separate from adoption metrics.
4. Recheck public activity and document genuine adoption if it exists.
   Assess the available evidence against the current selection criteria.
5. Require explicit authorization before submitting any application.
