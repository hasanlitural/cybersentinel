# Two decisions in a log investigation

Use an empty training workspace. Both inputs are fictional and can be shared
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
