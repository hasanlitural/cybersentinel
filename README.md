<img src="sentinel/siftwarden.svg" width="76" alt="">

# Siftwarden 1.0 Beta 7

Siftwarden is an offline desktop application for investigating security logs. Import authorized records, follow a detection to its supporting events and keep an investigation timeline in a local SQLite workspace. The optional batch CLI remains available.

[Create a private offline Windows installer](docs/offline-windows.md) with a selectable installation folder. The builder needs internet access once. The generated installer works offline.

[Original Beta 7 online setup](docs/beta7.md#graphical-installation). Setup obtains verified prerequisites online. No separate Python installation or terminal is needed. Use a disposable account and synthetic data. The application works offline after setup.

[Try a six-record mail investigation](docs/exercises.md#how-many-mail-connections-failed) · [Benchmark comparison](docs/beta7-comparison.md)

Combined native distribution is on hold pending [native security and license checks](docs/licensing.md#beta-3-review-boundaries--december-20-2026). For evaluation, use the source instructions below and synthetic data. No account, server or API key is required.

[Nine investigation exercises](docs/exercises.md) · [Candidate changes](CHANGELOG.md) · [Verification record](PROGRESS.md) · [Remaining gates](REQUIREMENTS.md)

![Dark overview showing the four included log samples](docs/screens/overview.png)

New to the project? [Investigate three web errors](docs/exercises.md#when-should-a-client-address-stay-unknown)
to see how the current parser handles conflicting evidence.
[Check an external fixture](docs/scenarios.md#independent-web-error-peer-check)
or [contribute a regression test](CONTRIBUTING.md#pick-a-first-contribution).

## Install and launch

**Upgrading from CyberSentinel?** [Back up your workspaces first](docs/storage.md#upgrading-to-siftwarden).
The repository stays at [hasanlitural/cybersentinel](https://github.com/hasanlitural/cybersentinel).
Earlier beta downloads retain their original names.

For a first investigation, [download the synthetic log](https://raw.githubusercontent.com/hasanlitural/cybersentinel/main/docs/demo.log.sample) and follow the [walkthrough](#investigate-a-sign-in). The unsigned standalone packages are under review. The source installation below is publicly available. For Python-free exercises, compare the [raw log](docs/demo.log.sample) with the [example report](docs/example.html).

[Contributor tasks](CONTRIBUTING.md#pick-a-first-contribution) · [Security policy](SECURITY.md) · [Project status](PROGRESS.md)

Use an unsigned review build only after confirming its provenance and SHA-256 digest. The [build guide](docs/release.md) describes platform requirements, artifact checks and removal.

- **Windows with Python** — [Install the project wheel](docs/windows-wheel.md) using 22 hash-locked dependencies obtained separately. The project wheel contains no native libraries.
- **Standalone Windows x64** — For authorized local builds only, verify the installer with `Get-FileHash .\Siftwarden-Setup.exe -Algorithm SHA256`. Follow the [Windows test guide](docs/windows-test.md) as a normal user. Launch Siftwarden from Start. To uninstall, use Installed apps. Manage evidence separately under Workspaces.
- **Linux x86-64** — Extract the Linux tarball into a private folder and run `./Siftwarden/Siftwarden`. Keep the adjacent libraries and notices. A graphical desktop with Qt platform dependencies is required. Remove the extracted directory to uninstall.
- **From this checkout** — Use Python 3.11 or 3.12 with a dedicated virtual environment. Build `siftwarden-desktop` from this repository. We have not published it to PyPI.

[Download the current source](https://github.com/hasanlitural/cybersentinel/archive/refs/heads/main.zip)
or clone the repository. Extract the archive first. Open a terminal in the
folder containing pyproject.toml. The package version is `1.0.0b7`. Record the commit when reporting issues.

**Windows PowerShell** with Python 3.12

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\siftwarden.exe
```

**Linux** with Python 3.11 or 3.12 and the [Qt runtime libraries](docs/release.md#python-and-linux)

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/siftwarden
```

Installation can download dependencies. Analysis can run offline afterward.
A successful first launch shows the import view. No sign-in is required.

For existing development environments, run `python -m sentinel.desktop`. A verified local wheel can replace the dot in the install command.

## Investigate a sign-in

The current source also supports [offline systemd JSON exports](docs/formats.md#linux-journal-exports--source-after-beta-2). This feature postdates the Beta 2 installer.

1. Create a training workspace. Import [the synthetic SSH sample](docs/demo.log.sample) with Ctrl+O. Keep Auto, default rules and the 5% model tail.
2. Select **Threat detection**. Open AUTH-001 for the five failures at events 33–37. Compare AUTH-004 with events 35–38. A later success warrants checking the account owner's activity.
3. Inspect the address in **IP intelligence**. Compare the three outlier candidates under **Anomalies**. Isolation Forest and Local Outlier Factor rank relative behavior within the sample. Neither proves compromise.
4. Search **MITRE ATT&CK** for T1078. Review the partial mapping and follow the related finding. Choose **Create incident**, record the evidence and update the status when corroboration is available.
5. Open **Reports**. Select sections and export HTML, JSON, CSV or PDF. Redaction defaults to aggregate counts. Compare with the [example HTML report](docs/example.html) and [export guide](docs/reports.md).

Try two short [investigation exercises](docs/exercises.md) on time zones and false positives.

[Light detection view](docs/screens/detections.png) · [AMOLED rule editor](docs/screens/rules.png)

## Analysis boundaries

- [Import formats](docs/formats.md) include OpenSSH, PAM, traditional syslog, Apache/Nginx, selected firewall and DNS records, CSV, JSON, JSON Lines, Windows JSON exports and plain text. The current Windows source reads saved EVTX files in Auto mode. Beta 2 and Linux require JSON exports. Yearless records assume the current UTC year. Review time assumptions before combining sources.
- Each session accepts up to 32 files and 256 MiB. The desktop limits event and finding counts to approximately 250,000 each. Choose UTC ordering for cross-file chronology. Repeats remain visible and can contribute to thresholds.
- The desktop has [22 built-in indicators](docs/detection.md), constrained literal and [scoped Sigma rules](docs/detection.md#sysmon-task-process-exercise) and 14 offline Enterprise ATT&CK v17.1 references. IP scores reflect local observations. [Model limits](docs/models.md) include a bounded sample and a 20-row minimum. Disable models in Settings by setting the tail to zero.
- **Live monitoring** reads authorized UTF-8 files from the beginning, then polls for complete appended lines. Current source supports [multiple files or a folder](docs/reliability.md#folder-monitoring-in-current-source). Beta 2 reads one file. Stop to finalize address scores. Rotation can lose or repeat records. There is no background daemon.
- [Workspaces](docs/storage.md), notes, original records and backups are unencrypted. Use a private account and trusted storage. Review [security assumptions](docs/security.md) before importing sensitive data. [Compare a local indicator list](docs/exercises.md#compare-an-address-with-a-local-indicator-list) without sending queried IPs or changing scores. No telemetry or automatic remote lookup runs during analysis.

## Engineering and evaluation

The [Qt shell](docs/architecture.md) submits work to background services. The event explorer pages through SQLite results. In one [Linux benchmark](docs/performance.md), 50,000 synthetic SSH events took 5.133 seconds and peaked at 125.6 MiB. In [12 controlled authentication scenarios](docs/detection.md), three rules yielded four true positives, five true negatives, one false positive and two misses. Those results describe these fixtures only.

For automation, run `siftwarden-cli analyze data/sample_logs/auth.log.sample --limit 5`, `python cli.py rules` or use the [headless container](docs/docker.md). The CLI retains its separate batch parsers and rule set. Counts can differ from desktop results.

[Contribute](CONTRIBUTING.md) · [Report a vulnerability](SECURITY.md) · [Get support](SUPPORT.md) · [Changes](CHANGELOG.md)

Original Siftwarden code is [MIT licensed](LICENSE), copyright 2026 Tural Hasanli. Third-party software and ATT&CK content retain their own [notices](packaging/notices/README.md).

## Historical Beta 3 verification

[Candidate 5d8b970](https://github.com/hasanlitural/cybersentinel/actions/runs/50628889379)
uses a Windows build with CPython 3.14.11, Qt 6.12.1, SQLite 3.55.0
and OpenSSL 3.5.10. Settings shows the versions loaded by your installation.
For an authorized review copy, follow the [private test procedure](docs/windows-test.md)
in a disposable offline VM. Keep Beta 2 for upgrade testing only.

Use the interval selector beside the activity plot to inspect a UTC hour or day
with the keyboard. Monitoring now retries briefly after rotation and identifies
unfinished sessions as Partial. See [reliability checks](docs/reliability.md),
[all-rule synthetic evaluation](docs/scenarios.md) and the
[native license review](docs/licensing.md).
