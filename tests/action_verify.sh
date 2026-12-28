#!/usr/bin/env bash
# Offline verification suite for scripts/install-release.sh (6 cases, zero network).
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "$0")/.." && pwd)
INSTALL_SCRIPT="$ROOT_DIR/scripts/install-release.sh"

TMP_ROOT=$(mktemp -d /tmp/veil-action-verify.XXXXXX)
trap 'rm -rf "$TMP_ROOT"' EXIT

OS_NAME=$(uname -s)
ARCH_NAME=$(uname -m)
case "$OS_NAME/$ARCH_NAME" in
  Darwin/arm64) PLATFORM="macos-arm64" ;;
  Linux/aarch64|Linux/arm64) PLATFORM="linux-aarch64-gnu" ;;
  Linux/x86_64) PLATFORM="linux-x86_64-gnu" ;;
  *) echo "Unsupported host for test: $OS_NAME/$ARCH_NAME" >&2; exit 1 ;;
esac

# Mock cosign that verifies bundle JSON identity, issuer, and sha256 digest of the target file.
MOCK_BIN="$TMP_ROOT/mock-bin"
mkdir -p "$MOCK_BIN"
cat >"$MOCK_BIN/cosign" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
sub="${1:-}"
shift || true
if [[ "$sub" != "verify-blob" ]]; then
  exit 2
fi
bundle=""
exp_id=""
exp_issuer=""
target=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --bundle) bundle="${2:-}"; shift 2 ;;
    --certificate-identity) exp_id="${2:-}"; shift 2 ;;
    --certificate-oidc-issuer) exp_issuer="${2:-}"; shift 2 ;;
    *) target="$1"; shift ;;
  esac
done
[[ -f "$bundle" && -f "$target" ]] || exit 1
id=$(jq -r '.identity // ""' "$bundle")
issuer=$(jq -r '.issuer // ""' "$bundle")
digest=$(jq -r '.sha256 // ""' "$bundle")
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$target" | awk '{print $1}')
else
  actual=$(shasum -a 256 "$target" | awk '{print $1}')
fi
[[ "$id" == "$exp_id" && "$issuer" == "$exp_issuer" && "$digest" == "$actual" ]]
SH
chmod +x "$MOCK_BIN/cosign"
export PATH="$MOCK_BIN:$PATH"

make_release_dir() {
  local dir="$1" ver="$2" bin_ver="$3" identity="$4"
  local pkg="veil-tell-${ver}-${PLATFORM}"
  local archive="${pkg}.tar.gz"
  mkdir -p "$dir/$pkg"
  cat >"$dir/$pkg/veil-tell" <<SH
#!/usr/bin/env bash
echo "veil-tell ${bin_ver}"
SH
  chmod +x "$dir/$pkg/veil-tell"
  (cd "$dir" && tar -czf "$archive" "$pkg")
  rm -rf "$dir/$pkg"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$dir" && sha256sum "$archive" > SHA256SUMS)
  else
    (cd "$dir" && shasum -a 256 "$archive" > SHA256SUMS)
  fi
  sign_file() {
    local f="$1"
    local h
    if command -v sha256sum >/dev/null 2>&1; then
      h=$(sha256sum "$dir/$f" | awk '{print $1}')
    else
      h=$(shasum -a 256 "$dir/$f" | awk '{print $1}')
    fi
    jq -n --arg id "$identity" --arg iss "https://token.actions.githubusercontent.com" --arg sha "$h" \
      '{identity: $id, issuer: $iss, sha256: $sha}' > "$dir/${f}.sigstore.json"
  }
  sign_file "$archive"
  sign_file "SHA256SUMS"
}

GOOD_ID="https://github.com/mt4110/veil-tell/.github/workflows/release-build.yml@refs/tags/v0.7.0"

# 1. Valid release
make_release_dir "$TMP_ROOT/rel-ok" "0.7.0" "0.7.0" "$GOOD_ID"
"$INSTALL_SCRIPT" --version v0.7.0 --install-dir "$TMP_ROOT/inst-ok" --local-dir "$TMP_ROOT/rel-ok"
echo "PASS 1/6: valid signed release"

# 2. Checksum mismatch
make_release_dir "$TMP_ROOT/rel-badsum" "0.7.0" "0.7.0" "$GOOD_ID"
printf 'corrupted' >> "$TMP_ROOT/rel-badsum/veil-tell-0.7.0-${PLATFORM}.tar.gz"
if "$INSTALL_SCRIPT" --version v0.7.0 --install-dir "$TMP_ROOT/inst-badsum" --local-dir "$TMP_ROOT/rel-badsum" >/dev/null 2>&1; then
  echo "FAIL 2/6: expected checksum mismatch failure" >&2; exit 1
fi
echo "PASS 2/6: checksum mismatch rejected"

# 3. Missing signature bundle
make_release_dir "$TMP_ROOT/rel-nosig" "0.7.0" "0.7.0" "$GOOD_ID"
rm -f "$TMP_ROOT/rel-nosig/SHA256SUMS.sigstore.json"
if "$INSTALL_SCRIPT" --version v0.7.0 --install-dir "$TMP_ROOT/inst-nosig" --local-dir "$TMP_ROOT/rel-nosig" >/dev/null 2>&1; then
  echo "FAIL 3/6: expected missing signature failure" >&2; exit 1
fi
echo "PASS 3/6: missing signature rejected"

# 4. Wrong signer identity
make_release_dir "$TMP_ROOT/rel-badid" "0.7.0" "0.7.0" "https://github.com/attacker/fork/.github/workflows/evil.yml@refs/tags/v0.7.0"
if "$INSTALL_SCRIPT" --version v0.7.0 --install-dir "$TMP_ROOT/inst-badid" --local-dir "$TMP_ROOT/rel-badid" >/dev/null 2>&1; then
  echo "FAIL 4/6: expected wrong identity failure" >&2; exit 1
fi
echo "PASS 4/6: wrong identity rejected"

# 5. Binary --version mismatch
make_release_dir "$TMP_ROOT/rel-badver" "0.7.0" "0.6.0" "$GOOD_ID"
if "$INSTALL_SCRIPT" --version v0.7.0 --install-dir "$TMP_ROOT/inst-badver" --local-dir "$TMP_ROOT/rel-badver" >/dev/null 2>&1; then
  echo "FAIL 5/6: expected binary version mismatch failure" >&2; exit 1
fi
echo "PASS 5/6: version mismatch rejected"

# 6. Unsupported OS
if "$INSTALL_SCRIPT" --version v0.7.0 --install-dir "$TMP_ROOT/inst-bad-os" --local-dir "$TMP_ROOT/rel-ok" --os FreeBSD --arch x86_64 >/dev/null 2>&1; then
  echo "FAIL 6/6: expected unsupported OS failure" >&2; exit 1
fi
echo "PASS 6/6: unsupported OS rejected"

# 7. Valid release with commit suffix in --version output
make_release_dir "$TMP_ROOT/rel-commit" "0.7.0" "0.7.0 (commit abc1234)" "$GOOD_ID"
"$INSTALL_SCRIPT" --version v0.7.0 --install-dir "$TMP_ROOT/inst-commit" --local-dir "$TMP_ROOT/rel-commit"
echo "PASS 7/8: valid release with commit suffix accepted"

# 8. Prefix-matching wrong version with commit suffix rejected
make_release_dir "$TMP_ROOT/rel-badver-suffix" "0.7.0" "0.7.00 (commit abc1234)" "$GOOD_ID"
if "$INSTALL_SCRIPT" --version v0.7.0 --install-dir "$TMP_ROOT/inst-badver-suffix" --local-dir "$TMP_ROOT/rel-badver-suffix" >/dev/null 2>&1; then
  echo "FAIL 8/8: expected prefix-matching wrong version failure" >&2; exit 1
fi
echo "PASS 8/8: prefix-matching wrong version rejected"
