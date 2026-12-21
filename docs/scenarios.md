# Beta 2 cross-rule evaluation

Run `python -m benchmarks.scenarios` from the source checkout. The report lists
every disagreement between a fictional analyst disposition and its designated
rule. The fixtures were authored for this project under its MIT license. All
accounts, hosts and log records are synthetic. The exercise requires no network.

Each of the 22 built-in rules has one direct example and a separate benign
control. Twelve additional cases model six authorized activities that resemble
suspicious behavior and six unauthorized activities with sparse evidence.
Labels reside in the fixture and never enter the event. Each case starts a
fresh engine with default rules. Records pass through desktop JSON normalization
in time order. A case counts as detected if its designated rule produces at
least one finding. Other rule hits do not affect that case's score.

On Debian 13 with Python 3.12.14, a single run on 165 records across 56 cases
took 12.8 ms after imports, including fixture generation and engine setup.

| True positives | True negatives | False positives | Misses | Precision | Recall | F1 | False positive rate |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 22 | 22 | 6 | 6 | 0.786 | 0.786 | 0.786 | 0.214 |

The false positives were stale scheduled credentials, a night shift, fleet
rollout, account onboarding, archive mirroring and a compliance scanner.
Misses involved short failure sequences, a login after one failure, two-host
access, partial firewall telemetry, a single large export and a short burst
of HTTP errors. Verify authorization, asset role and surrounding records before
assigning a verdict. The approved and unapproved night logins intentionally
produce identical records. A rule using those records alone cannot separate them.

The controls exercise software behavior against known conditions. The sample
includes repeated inputs and intentionally balanced classes. It was designed
with knowledge of the built-ins, so the scores cannot estimate operational
performance. This exercise covers JSON input and rule correlation only. It
does not measure anomaly models, other parsers or a deployment's base rates.
Keep the [earlier authentication benchmark](detection.md) separate because
its prediction criterion combines three rules.

## Disagreement review

The labels describe desired review decisions. Rules consume event evidence.
The following review keeps the original labels, thresholds and denominators.

| Case | Why the alert and disposition differ | Evidence to seek |
|---|---|---|
| AUTH-001 stale credential | Seven failures exceed five | Service owner and rotation history |
| AUTH-005 approved shift | UTC night matches the unauthorized twin | Staff schedule and host timezone |
| AUTH-007 fleet rollout | Three hosts meet the fan-out condition | Deployment authorization |
| WIN-001 onboarding | Event 4720 records creation regardless of approval | Request and actor privileges |
| NET-004 archive mirror | Repeated large successful responses meet the byte threshold | Asset role and transfer direction |
| WEB-003 compliance check | Scanner identification also matches approved tools | Scope, time and source of audit |
| AUTH-001 interrupted attempts | Two failures fall below five | Earlier attempts from other sensors |
| AUTH-004 one failure then success | Requires three failures | Independent device and session evidence |
| AUTH-007 two hosts | Requires three distinct targets | Normal host access for this user |
| NET-001 partial denial | Three ports fall below ten | Logging coverage and dropped rows |
| NET-004 single export | One large response falls below three | Sensitivity and authorization |
| WEB-004 brief errors | Three errors fall below twenty | Request context and application traces |

No threshold implementation defect emerged in these twelve cases.
Lowering a threshold cannot supply the missing authorization context. The
reader changes left all four baseline counts unchanged.

## Independent SSH source benchmark

Use the [Fail2ban 1.1.0 SSH test data](https://github.com/fail2ban/fail2ban/blob/61799e15e1dd4389dea0cc7595da0a287835a177/fail2ban/tests/files/logs/sshd)
under its [upstream license](https://github.com/fail2ban/fail2ban/blob/61799e15e1dd4389dea0cc7595da0a287835a177/COPYING).
Save the raw file separately as sshd. No upstream rows are redistributed.
Run `python -m benchmarks.ssh_sources /path/to/sshd`, then append
`--held-out` for the second partition. The script checks the source digest.

Out of 153 annotation lines, 52 lacked a directly usable positive label
and adjacent record with a literal expected address. The script groups
eligible rows by canonical address. A first SHA-256 byte below 85 places
that address in the held-out partition. It was scored after the parser
changes. Rows may share other properties across partitions.

| Partition | Correct before (617b44a) | Correct after | Missing after | Different after | Ambiguous after |
|---|---:|---:|---:|---:|---:|
| Development | 18/73 | 34/73 | 38 | 0 | 1 |
| Held out | 4/28 | 8/28 | 20 | 0 | 0 |

Before the change, the development group also had 54 missing and one
incorrect address. The held-out group had 24 missing. A login now separates
trailing protocol detail from the principal. If both parts name complete
peers the reader records an error. Selected SSH disconnects supply a peer
without implying authentication failure. Unsupported messages remain
unresolved. The upstream labels evaluate address extraction only. This
positive-only slice cannot estimate precision, attack recall or real-world
prevalence. Future parser tuning needs a new unseen evaluation set.

## PAM filter comparison · December 20, 2026

The [Fail2ban pam-generic fixture](https://github.com/fail2ban/fail2ban/blob/61799e15e1dd4389dea0cc7595da0a287835a177/fail2ban/tests/files/logs/pam-generic)
is a different upstream source from the SSH exercise. Obtain it separately
under the [upstream license](https://github.com/fail2ban/fail2ban/blob/61799e15e1dd4389dea0cc7595da0a287835a177/COPYING).
Save the unchanged raw bytes locally and run
`python -m benchmarks.pam_labels /path/to/pam-generic`. A digest check
prevents silent fixture changes. No external log rows are included here.

For each of nine filter annotations, the comparison predicts a match if
the next row parses as a failed authentication with a numeric address and
no error. It compares that prediction against the upstream filter label,
then separately checks whether an upstream positive has the expected
address. No DNS lookup runs.

| Source revision | TP | TN | FP | FN | Correct IP on numeric positives |
|---|---:|---:|---:|---:|---:|
| 08ea526 | 4 | 0 | 1 | 4 | 3 of 4 |
| After PAM field handling update | 4 | 0 | 1 | 4 | 4 of 4 |

Four positive rows carry hostnames. These now retain the name as
source_host without manufacturing an IP. The negative is an older PAM
format the upstream filter intentionally excludes. The reader recognizes
its failure text, so the disagreement remains. Free text in a trailing
account name previously overwrote a peer on one row. The regression checks
now cover peer-like text in both username positions. The updated parser
was developed using these disagreements. This is a development set, not
a blind test or a measure of incident detection accuracy.

## Independent OpenSSH record comparison

Research use only under the [Loghub license](https://github.com/logpai/loghub/blob/dd61d0952749ee7963bde24220d1be5ede023033/LICENSE).
See [Loghub](https://github.com/logpai/loghub) and Jieming Zhu, Shilin He,
Pinjia He, Jinyang Liu and Michael R. Lyu, *Loghub: A Large Collection of
System Log Datasets for AI-driven Log Analytics*, ISSRE 2023.

Obtain OpenSSH_2k.log and OpenSSH_2k.log_structured.csv from the
[pinned directory](https://github.com/logpai/loghub/tree/dd61d0952749ee7963bde24220d1be5ede023033/OpenSSH).
Retain the license with every dataset copy. No records ship here.
Run `python -m benchmarks.loghub /path/to/directory`. The script checks
both hashes and aligns line numbers and message suffixes, ignoring outer
whitespace in the alignment check only. It parses the original log lines.

The research question is whether one record reports an individual failed
authentication. Upstream provides template IDs. We selected E8–E10 and
E19–E20 as positives before running the comparison. The other 22 templates
are negative for this question, including summaries and disconnect notices.
A prediction requires a successfully parsed authentication failure.
A single underlying attempt may produce both SSH and PAM records.

| Parser | TP | TN | FP | FN | Parsing errors | TP with numeric peer |
|---|---:|---:|---:|---:|---:|---:|
| 4ecca80 | 1010 | 972 | 12 | 6 | 7 | 1010 |
| Beta 3 fd126df | 1016 | 971 | 13 | 0 | 0 | 1010 |
| Source after summary correction | 1016 | 984 | 0 | 0 | 0 | 1010 |

The hostname change recovered five E19 records and one E20. It also
exposed another false positive on E17. Six positives still lack numeric
peers. Ten PAM summaries (E15–E17) and three disconnects (E4–E5) had
matched a substring. The source correction keeps their evidence separate
from individual attempts. Two E14 compressed messages were already negative.
The first comparison was independent of the parser changes in Beta 3.
The final row reuses the records for development and needs fresh external
validation. The table measures record classification only. No incident
labels, user counts or operational accuracy can be inferred.

## Independent web error peer check

From [Fail2ban 1.1.0](https://github.com/fail2ban/fail2ban/tree/61799e15e1dd4389dea0cc7595da0a287835a177/fail2ban/tests/files/logs)
obtain the four named files separately under the
[upstream license](https://github.com/fail2ban/fail2ban/blob/61799e15e1dd4389dea0cc7595da0a287835a177/COPYING).
Keep them outside the checkout. Run `python -m benchmarks.web_peers`
followed by the paths. The check verifies their digests. Each positive
failJSON annotation with a numeric host is compared to the next line's
normalized web address. Five other annotations are excluded. No upstream
samples are bundled.

| File | Eligible | Correct at 7a10715 | Correct after | Wrong after | Unresolved after |
|---|---:|---:|---:|---:|---:|
| apache-auth | 41 | 35 | 41 | 0 | 0 |
| nginx-http-auth | 12 | 10 | 11 | 0 | 1 |
| apache-nohome | 2 | 2 | 2 | 0 | 0 |
| nginx-forbidden | 2 | 2 | 2 | 0 | 0 |

The first two files guided development. The last two were scored afterward
on both versions. Four held-out records are too few to establish generality.
The parser now recognizes bracketed IPv6, remote fields and selected server
prefixes. One Nginx record contained conflicting client fields. Previously
it attributed the wrong peer. It now retains the line with a parsing error.
A second field could also occur in a request. Guessing either address
could implicate an unrelated host. This check measures peer extraction,
not attack classification. The 56-case rule results are unchanged.

## Rejected HTTP requests in the refreshed Beta 4 package

At 7a879fb the unchanged peer evaluator scored the other eleven Apache
and Nginx files in the [same Fail2ban 1.1.0 corpus](https://github.com/fail2ban/fail2ban/tree/61799e15e1dd4389dea0cc7595da0a287835a177/fail2ban/tests/files/logs).
The upstream license and eligibility rules above apply. Download the files
outside Git and check the [hash list](../benchmarks/web_peers.sha256).
Run from the checkout with the fixture folder as the argument.

~~~bash
python -m benchmarks.web_peers /path/to/logs/{apache-badbots,apache-botsearch,apache-fakegooglebot,apache-modsecurity,apache-noscript,apache-overflows,apache-pass,apache-shellshock,nginx-bad-request,nginx-botsearch,nginx-limit-req}
~~~

| File group | Eligible | Correct before | Correct after | Unresolved after |
|---|---:|---:|---:|---:|
| nginx-bad-request | 8 | 3 | 8 | 0 |
| apache-fakegooglebot | 1 | 0 | 0 | 1 |
| Other nine files | 63 | 63 | 63 | 0 |
| Total | 72 | 66 | 71 | 1 |

Three annotations were excluded. No wrong numeric peer was assigned.
Five Nginx records contained a complete access log envelope and status
400 but lacked a complete request line. The new parser retains the peer,
time and status. It leaves missing request fields unset. The remaining
Apache line uses a custom prefix and an extra host field. Its field
mapping needs a documented log format. The original four fixtures remained
at 56 correct peers out of 57. The new eleven were unseen before the
first run. After inspecting misses, this became a regression comparison.
It cannot measure independent incident detection accuracy. The synthetic
56-case benchmark still has 22 true positives, 22 true negatives, six
false positives and six false negatives.

## Windows task changes across five independent exercises

The [Open Threat Research Forge Security Datasets](https://github.com/OTRF/Security-Datasets/tree/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows)
are [MIT licensed](https://github.com/OTRF/Security-Datasets/blob/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/LICENSE).
Keep the upstream notices with the archives. Only aggregate counts and
[file hashes](../benchmarks/otrf.sha256) are included. Obtain the five
host archives below from that revision, keep them outside Git and run
`python -m benchmarks.otrf /path/to/archives`. The offline runner checks
each digest, reads the single log member into a disposable workspace and
checks each finding against its stored event.

| Host archive under datasets/atomic/windows | Records | Task change expected | Scoped hits |
|---|---:|---|---:|
| lateral_movement/host/schtask_create.zip | 1,041 | Yes | 1 |
| lateral_movement/host/schtask_modification.zip | 2,657 | Yes | 1 |
| persistence/host/empire_schtasks_creation_standard_user.zip | 1,297 | Yes | 1 |
| discovery/host/cmd_seatbelt_group_user.zip | 451 | No | 0 |
| discovery/host/empire_shell_net_localgroup_administrators.zip | 884 | No | 0 |

The unit is one recorded exercise. The three task exercises generated
findings and the two unrelated discovery exercises did not. All 6,330
rows parsed without errors. The target was a task change, regardless
of authorization. The controls are other security exercises, not a
benign population. We inspected event identifiers before implementation.
These are development fixtures from an independent producer, not a blind
holdout or an incident verdict. Real incident dispositions remain missing.

## External Windows event archives

After freezing the task rule, we selected nine task-related titles and
six comparison titles from [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/tree/4ceed2f4706daf601c212a8f91c113dd85349a2c).
The [manifest](../benchmarks/evtx_cases.tsv) pins blob IDs, labels and
SHA-256 digests. Re-run the [Windows workflow](../.github/workflows/evtx-cases.yml)
with workflow_dispatch. It retrieves the external GPL-3.0 archives on
the runner and retains aggregate results only.

[Windows results](https://github.com/hasanlitural/cybersentinel/actions/runs/50758214056)
cover 183 events in 15 independent imports without parse errors or
truncation. Per-file record and finding counts agreed with Get-WinEvent
for the specified provider, channel and IDs. Both readers rely on Windows
event services, so they can share limitations.

| Exercise titles | Cases | At least one matching event |
|---|---|---:|
| Task-related | 05, 06, 08, 11 | 4 |
| Task-related | 01, 04, 07, 14, 15 | 0 |
| Other | 02, 03, 09, 10, 12, 13 | 0 |

The five misses all lack matching Security 4698 or 4702 records. A task
exercise can include other telemetry. Removing the provider check would
misattribute unrelated events. The denominator is archived exercises,
not independently adjudicated incidents. Contrast archives can also
contain malicious activity. Do not infer incident precision or recall.

## Beta 6 task telemetry

Compare **task-related activity** using the same nine target and six
contrast titles. Keep task changes separate from launches in the case
record. The panel now informed development and is no longer blind.

| Signals on the same 15 archives | TP | TN | FP | FN | Exercise F1 |
|---|---:|---:|---:|---:|---:|
| Security change | 4 | 6 | 0 | 5 | 0.615 |
| Security change or Sysmon launch | 7 | 6 | 0 | 2 | 0.875 |

[Get-WinEvent and the desktop service](https://github.com/hasanlitural/cybersentinel/actions/runs/50809905634)
agreed per archive on both channels. Cases 01, 04 and 14 add process
evidence. Cases 07 and 15 still lack both qualifying signals. An offline
cross-check with python-evtx 0.8.1 also yielded 7/9 and 0/6. The wider
question includes ordinary administrative launches. The six contrasts
cannot estimate false alarms in an enterprise.

### Additional OTRF holdout

After freezing the importer at f5ea2e1 we selected the previously unused
elevated task exercise and every previously unused discovery host ZIP
under 250,000 bytes from the same [OTRF revision](https://github.com/OTRF/Security-Datasets/tree/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87).
Save the six files in [this manifest](../benchmarks/otrf_holdout.txt)
by basename alongside their upstream MIT license. Run
`python -m benchmarks.otrf_holdout /path/to/folder`. The output shows
name, title label, total records, errors, Security hits and Sysmon hits.

The five comparison exercises had 4,976 records and no hits. The target
had 59,399 records, no matching Security event and one matching Sysmon
event. All 64,375 records parsed without error. There was one positive
exercise, so a general accuracy estimate would be misleading. Neither
panel provides adjudicated incident verdicts. The original 56 synthetic
case results remain 22/22/6/6 with F1 0.786.

To reproduce the decoder cross-check, install python-evtx 0.8.1 in a
separate analysis environment with the project dependencies. Run
`python -m benchmarks.evtx_crosscheck /path/to/cases` against only the
hash-pinned files from the Windows workflow. See [component decisions](components.md).
The application does not require this research dependency.
