# Recovery checkpoint · 1.0.0b1

Use the existing work checkout. Read git status and git log -1 for the exact current revision.
The local Python 3.12 environment is /workspace/cybersentinel-venv. Use QT_QPA_PLATFORM=offscreen
for automated Qt tests. No installation is needed on this machine.

- 245c768 recorded the baseline (8f8cc88), skills and audit.
- 768cf23, c00c04b, d65009a, a9bbd16, 45efe6d, 79b4202 and 080d91d added the local analysis services, rule editor, reports, parser, model tests and recovery. See docs/ for scope.
- 9c0108e and 444e622 established build, community and application drafts.
- eb2b28c measured the backend. The 50k synthetic run took 5.133 s and peaked at 125.6 MiB.
- On recovery all 14 legacy security regressions and all three original scripts passed, including 13 CLI checks. The scripts ran from a fresh temporary copy to protect local settings.

Next gate is the integrated Qt workflow, including async navigation, cancellation and screenshots. Then complete package installation tests, scans, documentation and rights review. Do not publish an unverified build.

## License checkpoint after 868cce0

Tural Hasanli confirmed ownership/control and authorized MIT licensing for original code.
The packaging notice collector reproduced the license byte-for-byte alongside Python and upstream notices.
The dependency inventory uses permissive licensing, Qt LGPL terms and PyInstaller's bundler exception.
Retain the MITRE notice, Qt notices and replacement rights. Inspect native bundle contents before any public distribution.

## Native application checkpoint after e07cef8

All eight integrated pytest-qt tests passed on Linux offscreen, including the three themes at
1024×720 and 1366×768, search, file selection, drag/drop, evidence, incidents, report export,
session switching, live stop, cancellation, recovery, restart and worker shutdown.
The installed entry point supports --smoke with a disposable analysis and PDF. Source smoke passed.
Next verify the frozen Linux build, distribution archives, screenshots and final regression gates.
