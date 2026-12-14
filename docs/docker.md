# Optional offline CLI container

The desktop does not need Docker. Use this Linux image for the existing
batch CLI, including its legacy parser, rule set and JSON/HTML reports.
It does not include Qt, the desktop engine or workspaces.

Build from the repository root. Docker needs network access to fetch the
pinned Python base image and binary dependencies. The build context admits
only the CLI code, rules, license and dependency constraints.

```sh
docker build -t cybersentinel-cli:local .
```

If the build network uses a private certificate authority, provide the
trusted CA bundle as a temporary BuildKit secret. Keep TLS checks enabled.

```sh
docker build --secret id=ca_bundle,src=/etc/ssl/certs/ca-certificates.crt \
  -t cybersentinel-cli:local .
```

## Analyze one sample

Run the following in a shell from the repository root. The sample copy is
readable by container UID 10001 within a private host directory. Only that
file is mounted. A disposable Docker volume receives the report, then
`docker cp` writes a private host copy before cleanup.

```sh
(
  set -eu
  umask 077
  work=$(mktemp -d)
  install -m 0444 data/sample_logs/auth.log.sample "$work/auth.log"
  cid=$(docker create --read-only --network none --cap-drop ALL \
    --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m \
    --memory 1g --cpus 2 --pids-limit 128 \
    --mount "type=bind,src=$work/auth.log,dst=/auth.log,readonly" \
    --mount type=volume,dst=/reports \
    cybersentinel-cli:local report /auth.log -t json -o /reports/report.json)
  trap 'docker rm -v "$cid" >/dev/null' EXIT
  docker start -a "$cid"
  docker cp "$cid:/reports/report.json" "$work/report.json"
  printf 'Sample and report retained in %s\n' "$work"
)
```

Use only authorized logs. Protect and remove the staging directory and
host report when no longer required. The daemon and anyone with access
to it can inspect mounted data. The legacy reader loads the entire input.
Split large logs. On some rootless installations Docker may not enforce
resource flags without cgroup delegation. Verify enforcement on the host.
Never expose the daemon socket or add elevated privileges.

## Local verification

On 2026-12-14, the Docker workflow command sequence ran on Debian 13
x86-64, rootless Docker 29.9.2. The host CA bundle was supplied at build
time. The runtime reported UID 10001. Neither the CA secret nor a project
.env was present in the container. With networking disabled, the sample
produced 201 events, 57 alerts including AUTH-001 and 32 model anomalies.
The copied report had mode 0600. Alert counts can vary with timestamp
interpretation and the legacy detection rules. The workflow checks the
event count, alert consistency, an authentication rule and ML output.
