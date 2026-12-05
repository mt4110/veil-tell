#!/usr/bin/env bash
# Dispatch inputs.command cleanly via veil-tell ci without invoking a shell for plain package-manager invocations.
set -euo pipefail

cli="$1"
baseline="$2"
report_path="$3"
veil_command="$4"

if [[ "$veil_command" =~ ^(npm|pnpm|yarn|bun|cargo)([[:space:]][a-zA-Z0-9_./=:-]+)+$ ]]; then
  read -r -a argv <<< "$veil_command"
  "$cli" ci --baseline "$baseline" --report "$report_path" -- "${argv[@]}"
else
  "$cli" ci --attribute-npm --baseline "$baseline" \
    --report "$report_path" -- /bin/sh -ec "$veil_command"
fi
