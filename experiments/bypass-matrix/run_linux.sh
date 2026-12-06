#!/usr/bin/env bash
# Linux (local verification host) closed-environment runner for bypass-matrix.
# Records kernel, bubblewrap, userns, AppArmor, and glibc NSS state before running the matrix.
set -euo pipefail

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "run_linux.sh must be executed on Linux." >&2
  exit 125
fi

ROOT_DIR=$(cd "$(dirname "$0")/../.." && pwd)
MATRIX_DIR="$ROOT_DIR/experiments/bypass-matrix"
STAMP=$(date -u +"%Y%m%dT%H%M%SZ")
RUN_DIR="$MATRIX_DIR/results/$STAMP"
mkdir -p "$RUN_DIR"
ENV_FILE="$RUN_DIR/env.txt"

if [[ ! -x /usr/bin/bwrap ]] && ! command -v bwrap >/dev/null 2>&1; then
  echo "sudo apt install bubblewrap が必要" >&2
  exit 125
fi

BWRAP_PATH=$(command -v bwrap || echo /usr/bin/bwrap)
USERNS_OK="unknown"
if "$BWRAP_PATH" --unshare-user --unshare-net --ro-bind / / -- /bin/true >/dev/null 2>&1; then
  USERNS_OK="ok"
else
  USERNS_OK="failed"
fi

{
  echo "=== Timestamp (UTC) ==="
  date -u +"%Y-%m-%dT%H:%M:%SZ"
  echo ""
  echo "=== Kernel & OS ==="
  uname -a
  cat /etc/os-release 2>/dev/null || true
  echo ""
  echo "=== bubblewrap ==="
  echo "path=$BWRAP_PATH"
  ls -l "$BWRAP_PATH" || true
  "$BWRAP_PATH" --version || true
  echo ""
  echo "=== user namespace ==="
  echo "bwrap_unshare_check=$USERNS_OK"
  cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null || echo "unprivileged_userns_clone=N/A"
  echo ""
  echo "=== AppArmor ==="
  cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo "apparmor_restrict_unprivileged_userns=N/A"
  cat /sys/module/apparmor/parameters/enabled 2>/dev/null || echo "apparmor_module=N/A"
  echo ""
  echo "=== NSS / dns_sensor default ==="
  echo "default_dns_sensor=auto (glibc_nss via built-in libnss_hesiod.so.2 in isolation)"
  ldd --version 2>/dev/null | head -n 2 || true
  echo ""
  echo "=== Toolchains ==="
  rustc --version || true
  cargo --version || true
  go version 2>/dev/null || echo "go=not_installed (case 04_go_static will be skipped)"
  node --version 2>/dev/null || echo "node=not_installed"
  curl --version 2>/dev/null | head -n 1 || echo "curl=not_installed"
} >"$ENV_FILE"

cat "$ENV_FILE"

if [[ "$USERNS_OK" != "ok" ]]; then
  echo "Unprivileged user/network namespaces via $BWRAP_PATH failed. Check $ENV_FILE (e.g. AppArmor userns restriction)." >&2
  exit 125
fi

# Build offline/locked binaries if not already present, then run the matrix into the same STAMP dir.
(cd "$ROOT_DIR" && cargo build --locked --bins --examples)
(cd "$MATRIX_DIR" && cargo build --locked --offline)

MATRIX_STAMP="$STAMP" "$MATRIX_DIR/run_matrix.sh" "$@"
echo "Linux environment log: $ENV_FILE"
