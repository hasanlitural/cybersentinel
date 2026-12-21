# Beta 2 recovery and monitoring

A running watcher reports activity in the current window. Its durable state is
**Partial** until a clean stop commits the address summaries. After interruption,
the last complete batch survives. Reopen the workspace to inspect that session.
A partial session can lack address scores. Preserve it before starting another
import. No watcher resumes automatically. Manual age pruning excludes partial cases.

Polling consumes at most 500 complete lines per interval. Idle polls avoid writes.
After observing a file, a missing pathname triggers up to three retries, each
one interval apart. An invalid record, an unsafe replacement or prolonged absence
can end monitoring. The final path component must be a regular file and the
opened descriptor must have matching identity. On supported platforms the
reader additionally requests O_NOFOLLOW and O_NONBLOCK. Use a trusted parent
directory. Rotation can lose unread lines. Overwriting a file with the same
suffix and length can evade copy-truncate detection.

Run `python -m pytest -q tests/test_resilience.py`. The disk test sets the
SQLite page cap to the current database size, attempts an oversized insertion,
requires SQLITE_FULL, reopens the store and checks the previous session and
SQLite integrity. This exercises a real database allocation failure. OS-level
journal write failures and power loss need separate qualification.

## Accelerated polling check

One Debian 13 Python 3.12.14 run completed 200 appends of 100 synthetic
records and 20 replacements in 1.535 seconds. The database held 20,000 unique
events, zero parsing errors and zero duplicates. Peak process RSS was 16.74 MiB.
The clock replaces sleeping with a deterministic producer. This checks
parser, transaction and rotation behavior without simulating real-time
concurrency or establishing long-duration production reliability.

Run from the repository root in the project environment.

```python
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import perf_counter
from resource import getrusage, RUSAGE_SELF
from sentinel.service import analyze
from sentinel.store import Store

with TemporaryDirectory() as root:
    store = Store(Path(root))
    log = Path(root) / 'live'
    log.touch()
    class Clock(Event):
        tick = 0
        def wait(self,timeout=None):
            self.tick += 1
            if self.tick > 200:
                self.set()
            else:
                if self.tick % 10 == 0:
                    log.replace(log.with_suffix('.old'))
                with log.open('ab') as f:
                    for i in range(100):
                        f.write(f'2026-01-01T12:00:00Z host app: record {self.tick}-{i}\n'.encode())
            return self.is_set()
    start = perf_counter()
    sid = analyze(store,[log],"Synthetic",stop=Clock(),interval=1)
    elapsed=perf_counter()-start
    with store.connect() as db:
        assert db.execute("SELECT count(DISTINCT json_extract(data,'$.raw')) FROM records WHERE kind='events'").fetchone()[0]==20000
    print(elapsed,getrusage(RUSAGE_SELF).ru_maxrss/1024,store.history()[0])
```

## Concurrent writer check

Run `python -m benchmarks.monitor` in a source checkout. This takes about
four minutes and uses a temporary workspace. A producer appends 50 unique
lines every second for 18 seconds and waits two seconds before the next
cycle. A separate worker polls every second. After 12 cycles the check
compares every stored raw line in insertion order with the input sequence.

On Debian 13 with Python 3.12.14 and the c1623fe reader, the run took
240.61 seconds. All 10,800 lines matched in order across 11 rotations.
This is a bounded concurrency check with time to drain the file. It does
not address sustained overload, immediate deletion or multi-day uptime.

## Higher sustained rate

Run `python -c 'from benchmarks.monitor import monitor; monitor(4,400)'`.
On Debian 13 the independent producer and reader preserved the exact
sequence of 28,800 records across three rotations in 80.21 seconds.
The producer issued 400 rows per second during active bursts, eight times
the earlier rate, retaining the two-second drain periods. This stays below
the configured 500-line poll bound. No overload guarantee follows.

## Folder monitoring in current source

In **Live monitoring**, choose individual files with distinct basenames,
or choose **Monitor a folder**. Confirm only a private local directory whose
current and future contents you are authorized to save. The reader uses
direct children with lowercase .log suffixes, excludes dot names, skips
symbolic links during discovery and never descends into subdirectories.
The extra folder confirmation includes the full selected path. Individual
file selection cannot silently become a directory subscription.

Try two small UTF-8 log files with trailing newlines. Add another .log file
during a folder session. Stop, open Event explorer and compare the source
column with each input. The session keeps basenames and raw evidence.
A session is limited to 32 distinct filenames and a folder to 1,024 entries.
Each poll divides 500 lines across the tracked files. An idle file does
not donate its share. Input order follows the selected files or sorted
discoveries, not global event time. Review cross-file timestamps before
interpreting correlations. No recursive discovery, chronological merge,
persistent watcher or lossless rotation guarantee is provided.

The reader rejects hard-linked inputs and a replaced directory. Missing
sources have independent retry counters. A missing source beyond the retry
limit stops the session. Previously committed batches stay Partial.
A file may disappear between discovery and its first open. The user must
trust the directory and parent path throughout the session.

## Sustained backlog

Run `python -m benchmarks.backlog` in an isolated checkout with room for
120,000 events. Two files each receive 400 lines per second for 150 ticks
while a worker polls once per second. In a Debian Python 3.12 run, 48,000
events were still pending after writing. Draining took 100.98 seconds
(251.29 seconds total). After stopping and reopening, the check verified
60,000 exact records per file in order, a Stopped session and SQLite
integrity. Keep inputs in place until counts catch up. Rotation or stopping
while behind can lose unread records. This test leaves both files intact.

A second concurrent run at 5d8b970 used
`python -c "from benchmarks.monitor import monitor; monitor(rounds=13, batch=400)"`.
The worker observed 93,600 records in exact order through 12 rotations
in 261.1 seconds. Each rotation followed a two-second drain period.
This exercises heavier steady writes. It does not test a writer rotating
away unread data.

## Incomplete reads in source after Beta 3

Monitoring reports the unread byte count observed when opening each file.
This includes an unfinished line. Wait for it to clear before stopping.
A stop with known unread data or a missing input saves a Partial session.
A detected rotation or truncation with unread bytes leaves the session
Partial even if the replacement drains. Preserve the rotated file for
separate investigation. The watcher does not reopen archives or guess the
number of missing events. Writes after the last observation and undetected
replacements can still be missed.

## Beta 4 rotation check

At 7a879fb on Debian 13, running
`python -c "from benchmarks.monitor import monitor; monitor(rounds=18, batch=400)"`
verified all 129,600 synthetic lines in insertion order over 17 rotations
in 360.8 seconds. The producer paused two seconds before rotating.
This run covers six minutes of drained rotations. A multi-hour soak and
rotation while the reader is behind remain separate checks.

## Two-file recovery at 5fc36bf

On Debian 13 with Python 3.12, ran
`python -c "from benchmarks.backlog import measure; measure(seconds=260, burst=300)"`.
Each file received 300 lines per second for 260 ticks. At the end of
writing, 29,500 of the 156,000 records remained pending. The backlog
drained in 60.70 seconds, with 320.99 seconds elapsed overall. After
reopening, both files had 78,000 exact records in order, SQLite integrity
passed and the session was Stopped. Inputs stayed available until drained.
This does not establish recovery of unread records after rotation.

## Beta 5 stop and rotation checks

At e1304cf on Debian 13, run
`python -c "from benchmarks.monitor import monitor; monitor(rounds=28, batch=400)"`.
The 561.02-second run matched all 201,600 synthetic lines in order across
27 rotations. Each cycle wrote 18 batches with a one-second pause after
each and another two seconds to drain before replacement.

Before reporting a clean stop the watcher rechecks file identity, size and
monitored directory membership. The late-write regression covers a change
after polling and before that check. Preserve the originals when a session
is Partial. Same-size rewrites and changes after the check can still escape
detection. A continuously busy producer may rotate before the reader drains.

## Beta 6 live correlation

Choose **Correlate in UTC order across files** to evaluate each poll
before committing it. A late timestamp replays the stored session and
replaces provisional findings in the same transaction. Ties follow
input order. Undated records sort last. Raw IDs stay fixed. Frequent
late arrivals can slow polling because replay includes prior history.

When an unread .log is renamed to .log.1 and the original is replaced,
the watcher checks for the same file identity and previous suffix before
draining it. The replacement may wait until the next poll. Keep archives
until the watcher catches up. An incomplete line, rapid second rotation,
deleted input or copy-truncate can still cost data. The watcher cannot
recover records it never observed. Review Partial sessions before use.

Run `python -m benchmarks.recovery` in a source checkout. The child exits
without closing SQLite after the first poll. The parent verified all 500
committed rows and a Partial state with one record still on disk, then
restored the case under a new name. A separate accelerated two-source
exercise rotated a file while the backlog was still large. All 200,001
records survived in order per source and were exported to JSON
(93,145,584 bytes in this run). The second exercise took 12.52 seconds
on Debian 13. It advances the poll clock directly and measures neither
real-time latency nor power failure resistance.
