# Baseline at 8f8cc88

One commit on origin/main and work. The published Debian 13 Python 3.12.14 environment
passed pip check. Wall clock, one sequential execution per command in the checkout.

|Command after python|Time (s)|Observed|
|---|---:|---|
|test_pipeline.py|2.997|201 auth, 177 web, 125 syslog, 52 Windows rows|
|test_custom_auth.py|1.507|passed|
|test_cli.py|22.569|13 passed|
|cli.py analyze data/sample_logs/auth.log.sample --limit 5|1.730|201 events, 32 composite anomalies|

The argparse entry points dispatch to pandas parsers, 14 detector functions and
18 catalog entries, alert aggregation, scikit-learn and statistics, local IP scoring,
Jinja reports and terminal tables. Plotly is required for the pipeline tests.
utils/helpers.py imports Streamlit but has no active CLI caller.
The legacy reader loads whole files, yearless timestamps require assumptions,
JSON lines can be skipped silently, several detector thresholds are fixed,
alert grouping ignores window_minutes, and template output requires escaping.
Rules and ATT&CK labels are heuristic. Tests cover samples, not general detection
accuracy. No persistent investigation state, native window or packaging existed.
Keep the batch interface for compatibility. Use bounded ingestion and explicit
evidence IDs for the separate desktop workflow. Do not compare the two alert
counts as if the implementations had identical semantics.
