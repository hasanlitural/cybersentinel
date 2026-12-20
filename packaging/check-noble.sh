#!/usr/bin/env bash
# Compare the installed or inventoried Ubuntu packages to the reviewed floor.
set -euo pipefail
cd_root="$(dirname "$0")"
while IFS=$'\t' read -r name minimum; do
    if [[ $# == 0 ]]; then
        version=$(dpkg-query -W -f='${Version}' "$name")
    else
        version=$(awk -F '\t' -v name="$name" '$1==name || $1==name":amd64" {print $2}' "$1")
    fi
    if [[ -z $version || $version == *$'\n'* ]] || ! dpkg --compare-versions "$version" ge "$minimum"; then
        echo "Missing, ambiguous or outdated $name ($version), expected at least $minimum" >&2
        exit 1
    fi
done < "$cd_root/noble-security.tsv"
