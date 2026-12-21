# Component decisions for offline investigations

Beta 6 evaluates tools against the same constraints. An analyst must be
able to trace a finding to the original record, reproduce it offline,
cancel an import and restore older case data. Distribution must preserve
upstream terms. The comparison below describes scope and license fit.
No head-to-head performance advantage is claimed.

| Workflow | Upstream alternative | Decision and evidence |
|---|---|---|
| Sigma | [pySigma](https://github.com/SigmaHQ/pySigma) · LGPL-2.1 | Offers broader parsing, transformations and backend conversion. This desktop evaluates a small set of predicates directly against normalized rows. Keep [PyYAML](https://github.com/yaml/pyyaml) under MIT with bounded nodes, strict validation and no execution. Exercise both supported Windows channels through [saved rule revisions](../tests/test_sigma_windows.py). Do not promise general Sigma compatibility. |
| Detection | [Fail2ban](https://github.com/fail2ban/fail2ban) · GPL family | Its service filters and failure counts are useful references for SSH and PAM. Use [pinned labels](scenarios.md) for external comparisons. Copy no upstream filters. Automatic blocking would change the application's read-only investigation role. |
| Event archives | [python-evtx](https://github.com/williballenthin/python-evtx) · Apache-2.0 | Use the independent decoder in a separate evaluation environment. Check the same archive hashes and send rendered XML through the production normalization and detection functions. The Windows application keeps the OS event reader and avoids an additional parser for untrusted binary inputs. |
| Timeline and correlation | [Timesketch](https://github.com/google/timesketch) · Apache-2.0 and [DuckDB](https://github.com/duckdb/duckdb) · MIT | Collaborative timelines and columnar analytics can help larger investigations. Neither alone replaces workspace transactions, revisioned thresholds or evidence IDs. Reuse SQLite ordering and transactional replay for [late arrivals](../tests/test_resilience.py). No server or second native database. |
| Intelligence | [STIX 2 Python API](https://github.com/oasis-open/cti-python-stix2) · BSD-3-Clause | Appropriate for object relationships and STIX patterns. Current feeds contain literal IPs and networks. Keep Python's ipaddress longest-prefix lookup and [bounded local import](../tests/test_indicators.py). The [ATT&CK check](../benchmarks/attack.py) validates published IDs without interpreting external patterns. |
| Statistical triage | [scikit-learn](https://github.com/scikit-learn/scikit-learn) and [SciPy](https://github.com/scipy/scipy) · BSD-3-Clause with separate third-party notices | Keep the established estimators. Installed smoke now requires both methods to flag the same isolated point, and checks a known binomial probability. See [model limitations](models.md). |

## Beta 7 decisions

Use the host's systemd reader for saved journals on Linux. It decodes
a previously unavailable binary format through a local process with
an explicit input descriptor. No systemd library or executable is
distributed. The [measured comparisons](beta7-comparison.md) use
pySigma and netaddr as isolated references and Fail2ban's independently
annotated records under upstream terms. They do not expand the desktop
dependency set. Retain the current correlation and anomaly engines until
an alternative preserves evidence and rollback and improves investigation
outcomes on adjudicated cases. [Sampling limitations](models.md) still apply.
