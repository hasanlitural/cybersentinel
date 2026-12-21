# Interpreting local model results

The desktop ranks observations within a sample. A flag asks an analyst to inspect
the original event and compare it with its peers. Neither model establishes
malicious activity. The CLI retains its earlier pandas pipeline and Z-score
summary, so the two interfaces can return different counts.

## Anomaly ranking

The scorer accepts at most 5,000 normalized events. It skips parse errors and
needs at least 20 rows with some usable data. A constant sample yields no
candidates. Repeating an analysis with the same input order, parameters and
library versions gives reproducible rankings. Different samples can change
both the reference population and the scores.

The event details preserve the following values before preprocessing.

- UTC minute of day as sine and cosine, keeping midnight close to 23:59.
- Sample counts for the canonical source address and exact user string.
- A 400–599 HTTP error indicator when a valid HTTP status exists.
- Recorded transfer size in bytes and raw record length in characters.

An absent or invalid measurement stays null for inspection. Inside the model,
columns with no data are dropped, gaps use the sample column median, constant
columns are removed and features are standardized. The per-event features are
inputs, not estimates of causal importance. Mixed log formats and missing
measurements can distort the ranking.

Isolation Forest uses 100 trees and seed 42. It measures how easily an event
can be isolated. Local Outlier Factor (LOF) compares densities across nearby
feature vectors. Repeated vectors can produce zero-distance neighborhoods, so
LOF fits each distinct vector once. Its neighborhood size is the smaller of
20 and half the distinct count rounded down. The score is mapped back to each
matching event. This reduces LOF's sensitivity to repeated identical activity.

Both displayed scores reverse scikit-learn's sign. Larger means more unusual
within that model. Their scales differ. For a contamination setting of 5%,
each model flags scores strictly above its event-level 95th percentile. LOF
also requires a score above 1. Ties can reduce the count. Either model can
flag a row, so the combined count can exceed 5%. Even ordinary activity can
appear in the tail.

## Local address score

Each address receives 15 points per attributed detection, capped at 60, plus
`round(40 × failures / (events + 5))`. Five extra observations in the
denominator limit the influence of a single failure. A counted failure can
also contribute to a detection. The score is a prioritization heuristic.
High traffic alone earns no points. No provider is queried, and the score
cannot establish ownership, geolocation or reputation.

Private means RFC 1918 or IPv6 unique local. IPv4-mapped IPv6 is evaluated as
IPv4. The standard library classifies other scopes, including special-use
ranges. Classification may vary with Python's address registry updates.
Invalid addresses receive no numeric score.

## Reproducing a check

Run `python -m pytest -q tests/test_models.py`. The planted outlier test creates
99 small HTTP responses and one 4 GiB error from a different address at an
unusual time. With a 1% cutoff both models selected just that row on Debian 13,
Python 3.12.14, NumPy 2.5.5 and scikit-learn 1.10.0. This deliberately simple
case produced one true positive, 99 true negatives and zero false positives
or misses against the **synthetic outlier** label. Precision, recall and F1
were 1 and false-positive rate was 0 for that single fixture.

The labels never enter preprocessing or fitting. These are in-sample rankings,
with no estimate of future accuracy. For an independent evaluation, freeze the
parameters first, separate later sessions by host and time, rerun the ranking
within each new session, then compare against withheld analyst labels. Avoid
sharing duplicate events or frequency counts across the split. Report both
per-session and aggregate counts, including unscored observations.

## Sampling sensitivity after Beta 2

Run `python -m benchmarks.sampling`. The same 10,000 synthetic rows include
20 unusually large transfers at the very end. Both estimators run on the
same 5,000 selected rows, ordered by input position, with a 5% tail.
Seed 23 generates inputs and seed 42 drives reservoir replacement. The
stride example assumes a known total of exactly twice the capacity.

| Selection | Late rows retained | IF flagged late | LOF flagged late | Other rows flagged by either | Selection ms | Peak traced bytes |
|---|---:|---:|---:|---:|---:|---:|
| Prefix | 0 | 0 | 0 | 427 | 110.6 | 2126801 |
| Reservoir | 12 | 12 | 12 | 439 | 284.4 | 2144284 |
| Every second row | 10 | 10 | 10 | 448 | 199.4 | 2144222 |

One Debian 13 observation includes row generation, selection and ordering,
excluding models and native memory. Neither estimator can recover omitted
rows. Other flags can reflect variation among ordinary rows. These are
size outliers without threat labels. A stride can systematically miss
periodic activity. A reservoir changes peer frequencies and sacrifices
the complete initial sequence. The prefix remains the default.

## OpenSSH review queue overlap

Use the [pinned Loghub research files and license](scenarios.md#independent-openssh-record-comparison)
and run `python -m benchmarks.model_agreement /path/to/directory`.
The evaluator processes four consecutive groups of 500 in file order.
Each group gets its own frequency counts, scaling and model fits with
the default 5% tail. Only after scoring does it join template annotations
by line number and content. All 2,000 records parsed. No records ship here.

| Review queue | Distinct records |
|---|---:|
| Isolation Forest | 95 |
| Local Outlier Factor | 91 |
| Flagged by both | 18 |
| Flagged by either | 168 |

On Debian 13 with Python 3.12, combining queues added 73 records beyond
Isolation Forest alone. Of 1,016 records annotated as individual failures,
93 appeared in the combined queue. Ordinary authentication failures can be
frequent. Filtering an investigation to just anomaly flags would omit 923
of these failure records. Check the full event timeline and authentication
rules before making a case decision.

Template annotations describe messages. They cannot validate a compromise
or an analyst's decision. The groups share a corpus previously examined
during parser development and can contain related events. The comparison
measures queue overlap within samples. It gives no estimate of future
incident accuracy and uses no new production threshold.

## Sampling in the Beta 5 desktop

In a batch import, choose **Sample across the full session** to retain a
reservoir of up to 5,000 valid event IDs with seed 42. The scorer reads
selected records in original order, independently of UTC correlation.
A 16 MiB limit on serialized sample rows can omit large records and bias
the result. Check the session's sample_byte_limit and sampled fields.
Live monitoring does not offer this setting.

For an end-to-end check we wrote the stream from [the sampling experiment](../benchmarks/sampling.py)
to JSON Lines with time as timestamp, raw as message, bytes and status.
The Beta 5 wheel analyzed all 10,000 rows twice with a 5% tail.
Each run sampled 5,000. The prefix flagged 425 records and none of the
last 20 large transfers. The reservoir flagged 449 and both models flagged
12 of those last 20. Parsing changes the feature vectors relative to the
direct scorer experiment. The remaining eight transfers never entered
the sample. Use the full log for evidence review.
