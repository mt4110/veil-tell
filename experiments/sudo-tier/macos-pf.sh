#!/usr/bin/env bash
# Optional sudo-tier firewall isolation for macOS using an isolated pf anchor.
# Never invoked by the veil-tell binary.
set -euo pipefail

ANCHOR="com.veil-tell.sudo-tier"
USER_NAME="${2:-}"
PROXY_PORT="${3:-0}"
AUTO_YES=false
for arg in "$@"; do
  [[ "$arg" == "--yes" ]] && AUTO_YES=true
done

usage() {
  cat <<EOF
Usage:
  $0 --apply <username> <proxy_port> [--yes]
  $0 --status
  $0 --remove
EOF
}

case "${1:-}" in
  --status)
    sudo pfctl -a "$ANCHOR" -sr 2>/dev/null || echo "Anchor $ANCHOR has no rules."
    ;;
  --remove)
    sudo pfctl -a "$ANCHOR" -F all 2>/dev/null || true
    echo "Flushed pf anchor $ANCHOR."
    ;;
  --apply)
    if [[ -z "$USER_NAME" || "$PROXY_PORT" == "0" ]]; then
      usage
      exit 2
    fi
    RULES=$(cat <<PF
pass out quick on lo0 proto tcp from any to 127.0.0.1 port $PROXY_PORT user $USER_NAME
block out quick proto { tcp udp } user $USER_NAME
PF
)
    echo "Proposed pf anchor rules ($ANCHOR) for user '$USER_NAME':"
    echo "$RULES"
    echo "NOTE: Ensure '/etc/pf.conf' (or loaded pf config) references 'anchor \"$ANCHOR\"'."
    if [[ "$AUTO_YES" != true ]]; then
      read -r -p "Load anchor rules with sudo pfctl? [y/N] " ans
      [[ "$ans" == "y" || "$ans" == "Y" ]] || exit 1
    fi
    printf '%s\n' "$RULES" | sudo pfctl -a "$ANCHOR" -f -
    sudo pfctl -E 2>/dev/null || true
    sudo pfctl -a "$ANCHOR" -sr
    ;;
  *)
    usage
    exit 2
    ;;
esac
