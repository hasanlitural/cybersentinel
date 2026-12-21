# Nine offline log investigation exercises

Use an empty training workspace. The included training inputs are fictional and can be shared
with a bug report. Keep real evidence private.

## Which event happened first?

Import [the two JSON Lines records](offsets.jsonl) using Auto. Inspect each
event and compare the source timestamp with the UTC time in the event list.

| Source | Source clock | UTC |
|---|---|---|
| Gateway | February 1 at 00:15 (+04:00) | January 31 at 20:15 |
| Application | January 31 at 15:15 (−05:00) | January 31 at 20:15 |

The local dates differ by a day. Subtract four hours from the first time and
add five hours to the second. Both records describe the same second in 2026.
The activity interval for that hour should contain two events. File order
alone cannot establish which service acted first. A shared trace with sequence
numbers could help. The [reader regression test](../tests/test_ingest.py)
checks that normalization preserves both original lines.

## Should this finding be closed?

In a separate session, follow the [sign-in walkthrough](../README.md#investigate-a-sign-in).
Read events 33–38 in [the SSH sample](demo.log.sample). Five password failures
for example-ops from 203.0.113.78 precede a success. Record these observations
in an incident and select **Investigating**. The log does not say who typed
the password or whether access was authorized.

For this exercise only, suppose that a change record documents a credential
rotation during this interval. Verify the source device, account, time window
and successful session with the owner through an independent channel. Review
subsequent activity before deciding. A change record alone leaves the case open.

If all checks confirm an authorized retry, select **False positive** and record
why. A sample note follows.

> Training assumption only. Owner and device audit confirm an approved rotation
> and subsequent login. Events 33–38 match the window. Keep the rule enabled
> because these same observations can occur during an account compromise.

Without that independent evidence, retain **Investigating**. Reopen the
workspace and check that the decision, evidence references and reason remain
available. Never present the assumed change record as part of the sample.

## Should a sixth failure count?

This exercise needs the source version after Beta 2. Import the
[synthetic systemd export](journal.jsonl) with Auto. Compare the raw JSON
and normalized fields of the first and last entries. The first timestamp
resolves to 2024-01-01 00:00:00.123456 UTC. The first five entries describe
SSH failures. Locate AUTH-001 and confirm that its evidence excludes row 6.

Row 6 repeats the wording and supplies an SSH identifier, but its process
field says logger. It stays available as a journal event. The distinction
matters when another service copies a message. The exported file itself can
be forged. Check provenance before relying on any sender field.

## Compare an address with a local indicator list

Use current source after Beta 2. Save the following synthetic data as
training.txt in a private folder.

```text
# Documentation networks only
203.0.113.0/24
203.0.113.78
2001:db8::/32
```

Import [the sign-in sample](demo.log.sample). In **IP intelligence** select
203.0.113.78 and choose **Check list…**. The expected match is
203.0.113.78/32 because the single address is more specific than /24.
Remove that single entry and repeat. The broader network now matches.
Neither result establishes that a system is malicious.

Use only authorized lists. Validate provenance, age and licensing yourself.
Each nonblank entry is an IPv4 or IPv6 literal or a network in strict CIDR
notation. A hash sign starts a comment. Mixed versions are allowed. The
whole list is checked even after a match. Malformed entries stop comparison.
Limits are 8 MiB, 100,000 nonblank entries including comments and 1,024
characters per entry. The comparison runs in a cancellable local worker.
The app does not download lists, send queries, save matches or alter scores.

## Attribute a PAM failure without a DNS lookup

Use Beta 3 or current source. Import [two synthetic PAM events](pam.log.sample)
in Auto mode. In Event explorer compare each raw record with its normalized
IP. Which peer would you include in a first-pass address search? Which
account field makes the first line ambiguous to a reader?

Check the parser directly from the repository root.

```python
from pathlib import Path
from sentinel.ingest import parse_line

for line in Path("docs/pam.log.sample").read_text(encoding="utf-8").splitlines():
    event = parse_line(line)
    print([event.get(k) for k in ("user", "target_user", "ip", "source_host")])
```

The first remote user is training. The target string includes the text
`alice rhost=198.51.100.5`. Preserve that string as evidence. The address
to search is 192.0.2.2. The second row supplies client.example with no
numeric address. A current DNS answer would not establish its address at
the event time. Request contemporaneous resolver or endpoint records.
Neither failure alone establishes a compromise. Compare the
[upstream filter evaluation](scenarios.md#pam-filter-comparison--december-20-2026)
before drawing conclusions about coverage.

## When should a client address stay unknown?

Use source from 0ba13e3 or later. Import the [web error sample](web-peers.log.sample)
in Auto mode. Before opening IP intelligence, write down which addresses
you would associate with each line. Inspect the raw evidence in Event
explorer and compare the parser result.

| Row | Expected client | Reason |
|---|---|---|
| 1 | 2001:db8::2 | Brackets enclose an IPv6 literal. The following 443 is a port. |
| 2 | 192.0.2.3 | A single client field identifies a peer. |
| 3 | Unknown | Two client fields conflict. The record is retained with an error. |

Expect three events, one record error and two observed client addresses.
The last record cannot justify an address-based action. Request a trusted
proxy log with an independent request identifier before attributing it.
A peer may itself be a proxy. Compare the
[external fixture results](scenarios.md#independent-web-error-peer-check).

## Can identical Windows event IDs mean different things?

In a new training workspace, open **Detection rules → Import rules** and
review [scheduled-task.yml](scheduled-task.yml) before saving. Import
[task-events.jsonl](task-events.jsonl) with Auto. Select the first task
finding and open **View evidence**. Compare the channel and provider in
events 1 and 2. Both say 4698. Only the first came from the scoped
Security provider. Event 3 updates the task. Check T1053.005 and record
what change approval or owner confirmation would justify closing the case.
The task name alone cannot establish authorization.

![Two matching task records with the first evidence reference selected](screens/task-finding.png)

## Can a success appear before its failures?

Save [login.jsonl](login.jsonl) and [gateway.log.sample](gateway.log.sample)
in one folder. Choose both with the success file first in the preview.
If the file picker sorts by name, prefix login with 1 and gateway with 2.
Import once with defaults, then repeat with **Correlate in UTC order
across files**. Keep the filenames distinct.

![Import dialog showing the two independent batch options](screens/ordered-import.png)

Input order misses the sequence. UTC replay produces AUTH-004 with evidence
2, 3, 4, 1. Record 1 is still the first imported event. Verify the address,
account and host across both sources. Check for clock skew before treating
the order as reliable. Ties retain input order and undated rows sort last.

## How many mail connections failed?

Save the fictional [mail log](mail.log.sample) and import it with Auto
in a fresh workspace using default rules. Press Ctrl+K, type Threat
detection and press Enter. Press Ctrl+L and Enter to follow the first
finding. Which evidence IDs belong to it? Would a password reset be
justified on those records alone?

The six rows produce one AUTH-001 finding with IDs 1–5. Each line
summarizes one failed connection reporting two attempts. The sixth
connection never attempted authentication. Check the raw summary
before quoting a count. A client retry loop and an unauthorized
attempt are both plausible. Create an incident, note the uncertainty
and request the client's sign-in history before escalating. Export
a redacted summary and verify that it omits the IPv6 address.

A useful contribution is an original, anonymized counterexample with
the expected peer, time and authentication outcome. Include a negative
case. Keep production usernames, addresses and raw logs private. See
the [independent comparison](beta7-comparison.md#mail-server-authentication).
