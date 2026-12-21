# Siftwarden 1.0 Beta 7 · Codex for Open Source evidence

**Unsubmitted.** Reviewed December 21, 2026 against the program criteria
supplied by the maintainer on December 19. The form was inaccessible from
the build network. The applicant confirmed six visible fields. Name and
account email belong in the private application. The remaining public
references are the [maintainer profile](https://github.com/hasanlitural),
[repository](https://github.com/hasanlitural/cybersentinel) and the
self-attested role of **Primary maintainer**.

## What reviewers can verify

[Beta 7](docs/beta7.md) checks the graphical installation path and
[compares stored findings](docs/beta7-comparison.md) with upstream
pySigma queries. A [six-record tutorial](docs/exercises.md#how-many-mail-connections-failed)
teaches analysts to distinguish connection counts from retry counts.
The public repo, profile, private reporting setting and open issues
6 and 7 were rechecked December 21. GitHub returned zero stars, zero
forks and only the owner on its contributor endpoint. CI and fixture
counts document maintenance. External adoption remains unverified.


[Beta 6](docs/beta6.md) adds a Windows graphical installation route
with publisher downloads, [complete exports](docs/reports.md) and
[live correlation and recovery checks](docs/reliability.md#beta-6-live-correlation).
The [task exercise comparison](docs/scenarios.md#beta-6-task-telemetry)
shows how evidence changes across log sources. Of nine task-related
archives, four had qualifying Security events and three additional
archives contained Sysmon process evidence. A separate six-exercise
holdout contains just one target. No incident accuracy claim follows.
See [component decisions](docs/components.md) for reuse and attribution.

[Beta 5 verification](docs/beta5.md) links the installable project wheel.
The [Windows comparison](docs/scenarios.md#external-windows-event-archives)
shows why the absence of a scoped finding is weak evidence. Five task
exercises lacked qualifying Security change events. Contributors can reproduce this
comparison without uploading private logs. The [sampling exercise](docs/models.md#sampling-in-the-beta-5-desktop)
demonstrates why investigators should review events outside an anomaly queue.
[Screen reader testing](https://github.com/hasanlitural/cybersentinel/issues/6)
and [fixture review](https://github.com/hasanlitural/cybersentinel/issues/7)
remain open invitations. No external participation is assumed.

[Beta 4 verification](docs/beta4.md) links the exact Windows wheel, upgrade
checks and platform results. The [overview comparison](docs/performance.md#siftwarden-10-beta-4-overview)
and [rotation check](docs/reliability.md#beta-4-rotation-check) document
measured maintenance work. Reviewers can reproduce the [investigation](docs/community.md#soc-exercise-for-reviewers)
with the bundled log. External usage and ecosystem impact remain unverified.

Siftwarden continues CyberSentinel in the original repository. Historical
actions, commits and issued files retain their original names. The
[upgrade guide](docs/storage.md#upgrading-to-siftwarden) and
[compatibility tests](tests/test_identity.py) document the transition.
The rename does not establish new adoption or an additional project.

| Consideration | Evidence and limitations |
|---|---|
| Public open source | GitHub reports public visibility and MIT on main. The [license](LICENSE) names Tural Hasanli. Third-party terms remain separate. GitHub [private vulnerability reporting](SECURITY.md) was confirmed enabled on December 21. |
| Active maintenance | [Beta 2 checks](https://github.com/hasanlitural/cybersentinel/actions/runs/50597750806) passed at c1623fe. Ubuntu passed 182 tests per Python version. Windows passed 178 with four filesystem skips. [Upgrade regression](https://github.com/hasanlitural/cybersentinel/commit/c1623fe) and [concurrent monitoring](https://github.com/hasanlitural/cybersentinel/commit/36e0011) document recent work. |
| Responsibilities | The original creator and owner reports responsibility for direction, development oversight, architecture, security review, testing, documentation, releases and repository administration. GitHub confirms the public profile and repository owner. |
| Educational value | [Eight exercises](docs/exercises.md) cover time normalization, corroboration, journal provenance, offline address lists, PAM attribution conflicting web log fields, Windows provider scope and cross-file ordering. The [56-case benchmark](docs/scenarios.md) exposes six false alarms and six misses. It measures synthetic cases only. |
| Usage and impact | The [repository API](https://api.github.com/repos/hasanlitural/cybersentinel) showed zero stars and zero forks on December 21. The [contributors endpoint](https://api.github.com/repos/hasanlitural/cybersentinel/contributors) returned only the owner. Traffic data was unavailable. No verified downloads, deployments or downstream adoption are claimed. |

## Source milestones after Beta 2

[Earlier source checks](https://github.com/hasanlitural/cybersentinel/actions/runs/50600989025) passed at c9a1b02. Ubuntu passed 242 tests on both Python versions. Windows passed 239 including the extra EVTX check, with four platform skips.

- [Windows archive import](https://github.com/hasanlitural/cybersentinel/actions/runs/50600400899)
  uses an event generated and exported on a disposable CI runner. The
  [monitoring checks](https://github.com/hasanlitural/cybersentinel/actions/runs/50600159325)
  cover multi-file rotation and folder discovery.
- [Independent SSH parser evaluation](docs/scenarios.md#independent-ssh-source-benchmark)
  measures source addresses on an upstream test fixture. Held-out matches
  improved from four to eight of 28. Twenty remain unresolved. This result
  is separate from attack detection and provides no evidence of user adoption.
- [Sampling exercise](docs/models.md#sampling-sensitivity-after-beta-2)
  shows why looking at the first 5,000 events misses late outliers.
- [Installed component review](docs/licensing.md#installed-windows-review--december-20-2026)
  records native runtime concerns. The installer remains unsigned and the
  prerelease remains a draft. These newer source features are absent from it.

## Beta 3 maintenance evidence

[Candidate checks](https://github.com/hasanlitural/cybersentinel/actions/runs/50628889379)
at 5d8b970 passed 253 tests on each Ubuntu configuration and 250 with four
filesystem skips on each Windows configuration. The [native review](docs/licensing.md)
records 16 Ubuntu security updates, the Windows runtime changes and the
remaining limitations on standalone distribution.

[Windows wheel verification](https://github.com/hasanlitural/cybersentinel/actions/runs/50629285835)
tests an alternative to bundling third-party DLLs. Users can obtain
[locked dependencies separately](docs/windows-wheel.md). A
[2,000-record research comparison](docs/scenarios.md#independent-openssh-record-comparison)
using Loghub templates exposed overcounting of summary messages.
[Regression tests](https://github.com/hasanlitural/cybersentinel/commit/9fd3e0f)
distinguish individual attempts from summaries. The corrected parser
was evaluated on the same records. Independent incident validation is open.

The [PAM correction](https://github.com/hasanlitural/cybersentinel/commit/d8a45aa)
improved exact numeric source attribution from three to four of four
upstream examples. [Reproduction steps](docs/scenarios.md) also document
unchanged failures on other records. The [monitoring check](docs/reliability.md)
measures the time to drain 120,000 synthetic records across two watched files.
The [Windows build](https://github.com/hasanlitural/cybersentinel/commit/6855743)
pins and verifies native runtime inputs. These are maintenance examples.
They do not establish independent use or production safety.

## Recent verification

[Updated source verification](https://github.com/hasanlitural/cybersentinel/actions/runs/50659643536)
at d5af091 passed 268 tests per Ubuntu configuration and 265 per Windows
configuration with four documented filesystem skips. The
[Windows wheel check](https://github.com/hasanlitural/cybersentinel/actions/runs/50659485367)
tested the same application code. These updates postdate the archived
standalone installer.

- [Standard Windows account](https://github.com/hasanlitural/cybersentinel/actions/runs/50658650728)
  tested the archived installer in a fresh Unicode profile. A network-isolated
  clean consumer machine is still a manual check.
- [Web error comparison](docs/scenarios.md#independent-web-error-peer-check)
  recorded 56 correct peer addresses and one unresolved conflict in 57
  eligible records. Four were held out. The [sixth investigation](docs/exercises.md#when-should-a-client-address-stay-unknown)
  reproduces why ambiguous input should remain unattributed.
- [History issue 8](https://github.com/hasanlitural/cybersentinel/issues/8)
  and [its implementation](https://github.com/hasanlitural/cybersentinel/commit/0ba13e3)
  document a maintainer-led accessibility improvement. The change preserves
  a warning when a session is reopened and clears it on record changes.
  This work is not evidence of outside contributions.

## Readiness

This is an early project with evidence of maintenance. Independent usage
and ecosystem importance remain unproven. Offline inspection of synthetic
cases gives instructors a reproducible way to teach evidence review without
sharing sensitive logs. The strongest case is this potential value. Project
issues, automated dependency updates and CI downloads do not demonstrate adoption.

The supplied criteria describe rolling review, no numerical minimum for
stars, forks, contributors or downloads, and consideration of ecosystem
value outside the usual criteria. Acceptance is discretionary. The applicant
must verify a valid ChatGPT account, confirm all answers and review current
terms. The reported form has no separate project narrative field.

[Official form](https://openai.com/form/codex-for-oss/) ·
[Program](https://developers.openai.com/community/codex-for-oss) ·
[Terms](https://developers.openai.com/codex/codex-for-oss-terms)

## Investigation quality in the refreshed Beta 4 package

[Peer attribution on 72 additional records](docs/scenarios.md#rejected-http-requests-in-the-refreshed-beta-4-package)
improved from 66 to 71 correct on the same inputs. The remaining custom
format is unresolved. These are upstream filter examples. No external
deployment or improvement in incident-level accuracy is implied.

The [model comparison](docs/models.md#openssh-review-queue-overlap)
shows why analysts should retain the complete event timeline. Only 93
of 1,016 annotated single-failure messages appeared in either anomaly
queue. The evaluation uses external template annotations for interpretation
after scoring. No upstream records are distributed.
