# Beta 7 comparison and reproducible checks

Tested December 21, 2026 at 60e2e20. Use the project environment for
the commands below. Keep third-party records outside the repository.

## Mail server authentication

The [Fail2ban Dovecot fixture](https://github.com/fail2ban/fail2ban/blob/61799e15e1dd4389dea0cc7595da0a287835a177/fail2ban/tests/files/logs/dovecot)
contains filter annotations. Download the raw file as `dovecot` without
changing line endings. Use the upstream terms. No Fail2ban source, filters
or records are shipped. The [scorer](../benchmarks/mail.py) verifies SHA-256
`eefaeb757c1bd584f436e25332e1c8f89cf4017d067930ca00a9c96ccfabc1a8`.
Run `python -m benchmarks.mail /path/to/dovecot`. For the prior implementation
run the same script by path from outside the checkout in an environment
with the Beta 6 wheel. Check the imported sentinel version first.

The scorer reads exact `# failJSON:` annotations and the next physical line.
A positive requires an authentication failure without a parse error.
Peer correctness is checked separately. The raw file midpoint defines
the two groups. Related variants can occur together. The later rows
are a diagnostic split without a blinded holdout guarantee.

| Version and group | TP | TN | FP | FN | Correct peers among positives found |
|---|---:|---:|---:|---:|---:|
| Beta 6 first half |4|0|0|21|4/4|
| Beta 6 later half |0|10|0|20|0/0|
| Beta 7 first half |16|0|0|9|16/16|
| Beta 7 later half |1|10|0|19|1/1|

Across 55 labels precision remained 1.000, recall rose from 0.089 to
0.378 and F1 rose from 0.163 to 0.548. The later half still missed 19
of 20 positive examples. Treat unsupported message forms and missing
peer evidence as review targets. A summary with several password attempts
contributes one connection record. [Application tests](../tests/test_mail.py)
check five independent records through the stored AUTH-001 finding.

Run `python -m benchmarks.scenarios` for the unchanged synthetic baseline.
It still has 22 TP, 22 TN, six FP and six FN, F1 0.786. See the
[disagreements and external exercises](scenarios.md). Neither the
filter labels nor the scenario exercise establishes real incident accuracy.
Independent adjudication remains necessary for model comparisons.

## Sigma comparison

The [comparison](../benchmarks/sigma_reference.py) uses pySigma 2.5.0
(LGPL-2.1-only) and pysigma-backend-sqlite 2.3.0 (LGPL-3.0-only)
in an isolated reference environment. Its only inputs are the checked-in
[rule](scheduled-task.yml), one exclusion and generated Security records.
It runs generated queries on a disposable in-memory table with writes
disabled after seeding. Only row IDs pass into the application comparison.
Never use this harness to execute untrusted rules.

```sh
python -m venv /tmp/sift-reference
/tmp/sift-reference/bin/python -m pip install --only-binary=:all: pysigma==2.5.0 pysigma-backend-sqlite==2.3.0
/tmp/sift-reference/bin/python -m benchmarks.sigma_reference --reference | python -m benchmarks.sigma_reference
```

Both implementations selected 1–10 of 20 rows, then 1, 4, 5, 6, 9 and 10
after excluding names starting with train. All 40 decisions agreed,
including absent fields and case differences. The desktop side uses
the real rule importer, version store and analysis service. This small
comparison supports keeping the bounded evaluator. The upstream tools
remain optional test dependencies. See [component decisions](components.md).

## Journal archives

On Linux with systemd-journal-remote installed, run
[the generator](../benchmarks/journal.sh) in an empty scratch directory.
Set SIFTWARDEN_JOURNAL to the absolute training.journal path and run
`python -m pytest tests/test_binary_journal.py tests/test_journal.py`.
The [generator run](https://github.com/hasanlitural/cybersentinel/actions/runs/50885221628)
produced six rows. The Beta 6 reader handled exported JSON only.
Beta 7 uses the host journalctl for native archives. The desktop retained
six timestamps and cursors. SYSLOG_IDENTIFIER alone did not establish
trusted SSH process identity. A corrupt archive left no completed session.

## Session scale and recovery

Run `python -m benchmarks.scale` on an idle test machine. Each run checks
cancellation, imports 250,000 generated JSONL rows, checks 50,000 addresses
and reads a page. Debian 13, Python 3.12, three separate processes per
revision, median wall seconds and maximum observed process RSS follow.

| Implementation | Import | Overview and page | KiB |
|---|---:|---:|---:|
| Beta 6 wheel |12.207|0.385|24040|
| Beta 7 service |11.583|0.474|24560|

The updated writer serializes an event once. Imports ranged from 10.483
to 12.390 seconds in Beta 7. Overview latency increased in this sample.
These measurements do not establish a general speedup.

Run `python -m benchmarks.recovery` on disposable storage. A terminated
writer retained 500 committed records and marked the session partial.
A numbered backlog rotation preserved 200,001 ordered rows across two
files and exported 93,145,584 bytes of JSON in the 11.49 second combined
run. [Separate controlled polls](../tests/test_resilience.py) verified
late writes on both sources during rotation. See [remaining limits](reliability.md).

## Offline indicators

In the separate reference environment install netaddr 1.3.0 (BSD,
with additional notices for its data) and run
`/tmp/sift-reference/bin/python -m benchmarks.indicator_reference`.
The [comparison](../benchmarks/indicator_reference.py) exercises the
application's single-address operation, including rereading a new list
for every lookup. Six cases cover IPv4 and IPv6, overlapping networks,
an exact host and no match. Both implementations returned every expected
prefix over three repetitions on a generated list of 10,004 entries.
Debian median elapsed time was 27.10 ms for the current path and
43.65 ms for the netaddr adapter. This measures one implementation of
single lookups on valid data. It does not compare cached indexes or
external intelligence services. Keep the bounded, cancellable local
reader. No external addresses were queried.

## Installed Windows scale

The [Windows Server 2025 setup run](https://github.com/hasanlitural/cybersentinel/actions/runs/50887894043)
used the installed private interpreter with outbound traffic blocked.
The same count and cancellation assertions passed. Import took 31.416 s,
overview and first address page 0.739 s. Peak working set sampled by
the parent process reached 40,091,648 bytes. Hardware and operating
systems differ, so these values are separate from the Linux comparison.
