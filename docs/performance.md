# Desktop service measurements

Measured on Linux at backend revision `79b4202`. Reproduce from the repository root using the project virtual environment.

```bash
set -e
for n in 201 555 10000 50000
do
    python -m benchmarks.performance "$n"
done
time python cli.py analyze data/sample_logs/auth.log.sample --limit 5
```

The [CLI baseline](baseline.md) at `8f8cc88` processed 201 events in 1.730 s. The same command at `79b4202` processed 201 events in 1.543 s. Each observation used one fresh process. Variation in cache state and competing work can explain the difference. The baseline had no desktop service or persistent workspace.

## Service results

| Events | Parser only, ms | Analysis, s | CPU, s | Model stage, s | Events/s | Peak RSS, MiB | SQLite, MiB |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 201 | 11.81 | 1.256 | 2.071 | 1.239 | 160 | 107.4 | 0.25 |
| 555 | 13.16 | 1.236 | 1.901 | 1.188 | 449 | 108.9 | 0.65 |
| 10,000 | 167.76 | 2.504 | 2.934 | 1.642 | 3,993 | 124.2 | 8.82 |
| 50,000 | 826.13 | 5.133 | 5.876 | 1.206 | 9,741 | 125.6 | 43.10 |

| Events | First page, ms | Search, ms | Overview, ms | JSON report, ms | Event rows exported |
|---:|---:|---:|---:|---:|---:|
| 201 | 0.78 | 1.16 | 1.48 | 9.61 | 201 |
| 555 | 0.84 | 1.93 | 3.57 | 35.34 | 555 |
| 10,000 | 1.31 | 8.37 | 59.29 | 278.86 | 5,888 |
| 50,000 | 2.65 | 37.19 | 317.65 | 263.67 | 5,888 |

### Inputs and timing

- The first run used the supplied auth sample. The second used all four bundled samples in filename order. The larger runs generated synthetic SSH records one second apart with 17 hosts, 53 account names, 200 documentation IPs and a failed password every tenth line. They exercise scale under bounded cardinality. They cannot establish detection accuracy or predict performance on arbitrary logs.
- Each process creates an empty temporary workspace and streams a parser-only pass. It then calls the same `service.analyze` used by the desktop, including a second parse, detection, correlation, SQLite writes, model work and address aggregation. The parser pass warms file caches. Setup, source generation, Qt and interpreter startup are excluded from analysis wall time.
- The model stage is measured between service progress notifications. It includes first imports of model dependencies and anomaly storage. Isolation Forest and LOF used a 5% tail on all 201 and 555 records and the first 5,000 in both larger runs. Each run checked the persisted event total, first page size, zero parse errors and model activation.
- CPU seconds are process time, which may include parallel threads. Peak RSS is Linux `getrusage` through analysis completion, including inputs and preparation. Database sizes exclude transient journals. Page, search and overview times are medians of five calls after import. The event page includes a count and the first 100 decoded rows. Search matches `sshd`. Overview aggregates the session. These are database latencies, excluding widget painting.
- Export times include fetching all report sections and writing one unredacted JSON report. The script then reads the report back to verify session size and event presence. Both larger reports flagged event truncation at the section character budget. A report cannot serve as a complete backup. The 50,000-event overview took over 300 ms, so large-session aggregation deserves attention before claiming interactive performance at higher volumes.

### Machine and limitations

Debian 13 x86-64, Xeon Platinum 8573C, five exposed CPUs with a four-core cgroup quota, 32 GiB memory limit. CPython 3.12.14, SQLite 3.53.1, NumPy 2.5.5, SciPy 1.18.1 and scikit-learn 1.10.0. The shared machine was also used for development. Single observations outside query medians give no latency distribution. This exercise covers the Linux backend only. Windows, end-to-end GUI timing, high-cardinality network logs and maximum session sizes require distinct measurements.

## GUI responsiveness

Run `python -m benchmarks.desktop` in a separate copy of the checkout because
it writes the three sample screenshots. On Debian 13 with Python 3.12.14 and
the Qt offscreen platform at revision 784d77f, one fresh process recorded
133 ms to first paint **after imports**, 1.68 s to import the four sample
files and display the overview, and 3.2 ms to close. During that import
a 20 ms Qt timer observed median and maximum gaps of 19.9 and 68.8 ms.
These values include worker scheduling and UI painting. They do not include
a user's file selection or characterize physical display latency.

At c1623fe the same offscreen exercise on the refreshed Debian 13 environment
recorded 216 ms after imports, 2.633 s to the overview, 20.1 ms median and
70.3 ms maximum timer gaps and 6.3 ms to close. A concurrent monitoring
exercise was active. The [captured overview](screens/overview.png) shows
555 events across four files with zero record errors. Separate hosts and
single observations preclude attributing the timing difference to code changes.

At fd126df on Debian 13 with Qt 6.12.1, an isolated offscreen run recorded
280 ms from imports to first paint, 2.96 s through overview, 20.0 ms median
and 82.7 ms maximum timer gaps, and 4.8 ms to close. This single observation
cannot establish a regression or a physical display frame rate.

## Siftwarden 1.0 Beta 4 overview

Using the 50,000-event generator above, open the same synthetic database
with each revision and time five calls to Store.overview after one warmup
per revision. On Debian 13, Python 3.12 and SQLite 3.53.1, the median fell
from 597.22 ms at d9e4c39 to 158.61 ms with a shared projection of hour,
source and outcome. All returned fields compared equal on this fixture.
SQLite still groups the rows and returns bounded chart results. No new
columns, indexes or persistent caches are required. This paired observation
does not measure other SQLite planners, import time or rendering.

### Distinct addresses and session capacity

On Debian 13 with Python 3.12 and SQLite 3.53.1, populated a single
session directly through the store with 50,000 synthetic events from
one file and 50,000 low-severity findings, each with a distinct IPv6
documentation address. All event times were identical. The top ten
addresses each had count one. The overview fields matched before and
after the shared projection. Five warm calls took a median 304.87 ms
at d9e4c39 and 197.03 ms at 5fc36bf. This isolates the query from parser
and model costs.

A separate 5fc36bf capacity check used one UTF-8 log with 250,000 unique
lines of the form `2026-01-01T12:00:00Z host app: event N` numbered from
zero, automatic parsing, default rules and models off. On a new case,
analysis took 10.62 s and the first overview 634 ms. The database occupied
162,766,848 bytes. Writing a 151,805,935-byte backup took 2.17 s and
restoring to a fresh case took 5.38 s. Both cases returned every raw row
in order, identical history and identical chart values. Integrity and
reference checks passed. Appending one extra line and attempting a new
import hit the session limit. The original database SHA-256 was unchanged
after rollback. These observations reflect short synthetic lines and
local storage. Large normalized records can hit byte limits much earlier.
