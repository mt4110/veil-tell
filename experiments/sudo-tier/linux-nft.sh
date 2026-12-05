#!/usr/bin/env bash
# Optional sudo-tier firewall isolation for Linux using a dedicated nftables table.
# Never invoked by the veil-tell binary.
set -euo pipefail

TABLE="veil_tell_sudo_tier"
USER_NAME="${2:-veilagent}"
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
    sudo nft list table inet "$TABLE" 2>/dev/null || echo "Table inet $TABLE is not loaded."
    ;;
  --remove)
    sudo nft delete table inet "$TABLE" 2>/dev/null || true
    echo "Removed table inet $TABLE (if present)."
    ;;
  --apply)
    if [[ "$PROXY_PORT" == "0" ]]; then
      usage
      exit 2
    fi
    UID_NUM=$(id -u "$USER_NAME")
    RULESET=$(cat <<NFT
table inet $TABLE {
  chain output {
    type filter hook output priority 0; policy accept;
    meta skuid $UID_NUM oifname "lo" ip daddr 127.0.0.1 tcp dport $PROXY_PORT accept
    meta skuid $UID_NUM oifname "lo" ip6 daddr ::1 tcp dport $PROXY_PORT accept
    meta skuid $UID_NUM counter drop
  }
}
NFT
)
    echo "Proposed nftables ruleset for user '$USER_NAME' (uid $UID_NUM):"
    echo "$RULESET"
    if [[ "$AUTO_YES" != true ]]; then
      read -r -p "Apply this ruleset with sudo nft? [y/N] " ans
      [[ "$ans" == "y" || "$ans" == "Y" ]] || exit 1
    fi
    printf '%s\n' "$RULESET" | sudo nft -f -
    sudo nft list table inet "$TABLE"
    ;;
  *)
    usage
    exit 2
    ;;
esac
