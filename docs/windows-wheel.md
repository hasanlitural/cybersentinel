# Installing the Siftwarden 1.0 Beta 7 Windows wheel without redistributing native runtimes

For graphical setup without installation-time downloads, use the [offline builder](offline-windows.md).

For the maintainer's Windows x64 evaluation, the project wheel can be
shared independently of Python and the native dependencies. This option
requires an existing, trusted CPython installation. The standalone installer
is a different artifact and remains under review. Use a disposable account
and synthetic data. Keep security controls enabled.

## Personal installation

Use the standard x64 build of CPython 3.14.11 with the GIL from
[Python's Windows downloads](https://www.python.org/downloads/windows/).
Check the publisher signature and local policy. The test used this patch
version. Do not downgrade a patched interpreter. Review new versions before
deploying. This route uses the interpreter's own SQLite, OpenSSL and other
runtime libraries. It does not apply the standalone SQLite replacement.
Check Settings after launch. Ordinary upstream wheels can include their
own older native dependencies, including Shiboken's OpenMP copy.

Put the project wheel, [lock file](../packaging/windows-py314.lock) and
SHA256SUMS in a new folder. Compare the project wheel and lock digests
to the maintainer's trusted manifest independently of the download.
Use PowerShell without administrator privileges. Stop on any failure.

```powershell
Get-FileHash .\*.whl, .\windows-py314.lock -Algorithm SHA256
py -3.14 -m pip --isolated download --only-binary=:all: --require-hashes -r windows-py314.lock -d deps
```

This first step needs PyPI access. Only the dependency names and download
requests are required. Keep deps local. Do not post or mirror the vendor
wheels. Disconnect the network before the next step.

```powershell
py -3.14 -m venv review
.\review\Scripts\python.exe -m pip --isolated install --no-index --find-links=deps --only-binary=:all: --require-hashes -r windows-py314.lock
.\review\Scripts\python.exe -m pip --isolated install --no-deps --no-index .\siftwarden_desktop-1.0.0b7-py3-none-any.whl
.\review\Scripts\python.exe -m pip check
.\review\Scripts\siftwarden.exe
```

Try the [40-event exercise](windows-test.md) starting at import. Skip the
standalone version assertions and installer removal checks. To uninstall
the wheel, close the application and run
`./review/Scripts/python.exe -m pip uninstall siftwarden-desktop`.
Data persists separately. Retire the dedicated environment according to
local policy. Never remove another Python installation for this test.

## Deployment decisions

| Approach | Observed dependency or prerequisite | Decision |
|---|---|---|
| Project wheel with separately obtained dependencies | The user obtains Python and wheels directly from their providers. Compare hashes and check the original terms. | Avoids shipping those native files in the project artifact. No clearance of upstream software is implied. |
| [Microsoft Visual C++ v14 Redistributable](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist) | For ordinary MSVC imports use Microsoft's current supported x64 installer, at least as recent as the build tools. An administrator may be required. | A prerequisite alone cannot satisfy all current wheel imports. Never download individual DLLs or rename system files. |
| Native open-source toolchain | A separate [MSYS2 CLANG64](https://www.msys2.org/docs/environments/) build could use MinGW-w64, LLVM libc++ and LLVM OpenMP with Windows' system UCRT. | Requires a coherent Python, Qt, scientific stack and extension build. Verify availability, ABI, licenses, performance and the complete test matrix before recommending it. No drop-in replacement has been validated. |
| Linux source environment | Use a supported Linux distribution and the source installation in README. | Avoids Windows DLLs. Distribution packages and Qt still require their own security and rights review. |

In the fd126df Windows review, NumPy's FFT and core extensions and the
pandas window aggregation extension imported
`msvcp140-a4c2229bdc2a2a630acdc095b4d86008.dll`. The name is embedded in
the PE import tables. Removing it from the frozen directory would break
loading on a clean system. Eighteen inspected modules imported vcomp140.dll.
Changing to LLVM OpenMP would require rebuilding and testing consumers.
No license grant has been confirmed for repackaging Microsoft's files.
Keep the combined installer outside public releases.

The historical Beta 3 [Windows runner](https://github.com/hasanlitural/cybersentinel/actions/runs/50629285835)
built a project-only wheel, checked for native payloads and installed the
locked dependencies into a new environment with the package index disabled.
The installed entry point completed its desktop smoke check outside the
source directory. The runner had network access and developer tools.
A physically offline clean Windows installation remains unverified.

## Keyboard check for the refreshed Beta 7 wheel

From a fresh training workspace, import demo.log.sample with Auto.
Press Ctrl+K, type Threat detection and press Enter. Press Tab until the
table has focus. Use Up or Down to select AUTH-001. Tab should move to
record details and Shift+Tab should return to the same row. Continue to
View evidence and press Space. Expect IDs 33 through 37. Repeat for
AUTH-004 and expect IDs 35 through 38.

Open an incident on a synthetic finding. Tab out of the timeline note.
Confirm that focus leaves the field and the note text is unchanged.
If using Narrator, record the announced label and selected row at each
step. Use only synthetic data in accessibility reports.

## Try the scoped rule

In a disposable training workspace open Detection rules, choose Import
rules and select scheduled-task.yml. Check Details before confirming.
Import task-events.jsonl using Auto. Expect three events and two task
findings for records 1 and 3. Open MITRE ATT&CK and inspect T1053.005.
The middle event has the same identifier but a different provider.
Inspect its original record before deciding what the other findings mean.
Older versions cannot open rule sets with scoped Sigma selections.
Retain a separate backup from before your upgrade.
