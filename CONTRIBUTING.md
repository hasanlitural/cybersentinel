# Contributing to CyberSentinel

Start with a small, reproducible problem. [The roadmap](ROADMAP.md) lists tasks
with acceptance checks. Search [existing issues](https://github.com/hasanlitural/cybersentinel/issues)
before proposing a change. Send suspected vulnerabilities through the
[security process](SECURITY.md). Follow the [code of conduct](CODE_OF_CONDUCT.md).

Original CyberSentinel code is available under the [MIT License](LICENSE).
Submit only code you have the right to contribute under these terms. Include
third-party notices. Never submit data you lack permission to share.

## Local verification

Use the existing environment when provisioned. For a new authorized checkout,
use CPython 3.12 and a virtual environment. From the project root run
`python -m venv .venv`, then activate with `source .venv/bin/activate` on Linux
or `.\.venv\Scripts\Activate.ps1` in PowerShell.

```sh
python -m pip install -r requirements-dev.txt -c packaging/constraints-py312.txt
python -m pip check
python -m pytest tests
python test_cli.py
python test_custom_auth.py
python test_pipeline.py
```

Use `QT_QPA_PLATFORM=offscreen` for headless Qt tests. Verify actual keyboard
focus, scaling and window interactions on the desktop for UI changes.
Run the [CI checks](.github/workflows/verify.yml) relevant to your diff,
including lint and formatting. Record any network-dependent checks that
couldn't run. Never silence failures to pass CI.

## Review criteria

- Reproduce the problem with a synthetic fixture. Include the expected and
  observed result, rollback behavior and a regression test.
- Preserve raw evidence in the workspace. Keep parsers, scoring and storage
  independent of Qt. Validate sizes, escapes, missing data and cancellation.
- For a rule, document required fields, evidence IDs, time bounds, benign
  lookalikes and the source for any ATT&CK mapping. Test both positive and
  negative cases. For a model, describe the sample, labels and error rates.
- Include synthetic-only screenshots for UI changes. Review all themes, a
  narrow window, keyboard navigation and clear empty and error states.
- State why a new dependency is needed. Review its license, upstream source
  and advisories. Keep CI actions pinned to reviewed commit hashes.
- Review `git diff --cached` before committing. Exclude local settings, real
  reports, workspace databases, secrets, compiled binaries and private paths.

Keep a pull request focused on one outcome. Describe the analyst's workflow,
verification commands, platform, remaining limitations and migration impact.

## Pick a first contribution

- [Test keyboard access with Narrator](https://github.com/hasanlitural/cybersentinel/issues/6) using the synthetic sign-in sample.
- [Compare two authentication formats](https://github.com/hasanlitural/cybersentinel/issues/7) with independently labeled records.

For a first local change, run the [web peer exercise](docs/exercises.md#when-should-a-client-address-stay-unknown).
Choose a valid error envelope with an unusual but documented client format.
Provide a synthetic documentation address, a reference for the format and
a negative control where similar text occurs inside the request. Verify the
raw event survives and a rejected address never appears in IP intelligence.
Keep the upstream comparison files unchanged. A new external comparison
should use fresh, licensed annotations selected before evaluating the parser.

Start with a focused check such as `python -m pytest -q tests/test_ingest.py`.
Use a disposable checkout for the three legacy scripts if you have personal
settings in .env. Exclude local data from commits and issue attachments.
