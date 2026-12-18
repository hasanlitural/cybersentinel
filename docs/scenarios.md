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
