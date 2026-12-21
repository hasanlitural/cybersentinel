#!/bin/bash
set -euo pipefail
python - <<'PY' > records.export
for i in range(6):
    print(f"__REALTIME_TIMESTAMP={1735689600000000+i*1000000}")
    print(f"__MONOTONIC_TIMESTAMP={1000000+i*1000000}")
    print("_BOOT_ID=abcd1234abcd1234abcd1234abcd1234")
    print("_HOSTNAME=training")
    print("SYSLOG_IDENTIFIER=sshd")
    result = "Failed" if i < 5 else "Accepted"
    print(f"MESSAGE={result} password for trainee from 192.0.2.44 port {1024+i} ssh2")
    print()
PY
/usr/lib/systemd/systemd-journal-remote --output="$PWD/training.journal" - < records.export
test "$(journalctl --file=training.journal --no-pager -o json | wc -l)" -eq 6
