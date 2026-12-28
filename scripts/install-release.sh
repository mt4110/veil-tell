#!/usr/bin/env bash
# Download and verify a signed prebuilt veil-tell release binary (no source build fallback).
set -euo pipefail

VERSION=""
INSTALL_DIR=""
LOCAL_DIR=""
OVERRIDE_OS=""
OVERRIDE_ARCH=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="${2:-}"; shift 2 ;;
    --install-dir) INSTALL_DIR="${2:-}"; shift 2 ;;
    --local-dir) LOCAL_DIR="${2:-}"; shift 2 ;;
    --os) OVERRIDE_OS="${2:-}"; shift 2 ;;
    --arch) OVERRIDE_ARCH="${2:-}"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "$INSTALL_DIR" ]]; then
  echo "Missing --install-dir" >&2
  exit 1
fi

if [[ ! "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Invalid release version '$VERSION' (expected ^v[0-9]+.[0-9]+.[0-9]+$)" >&2
  exit 1
fi
PLAIN_VERSION="${VERSION#v}"

OS_NAME="${OVERRIDE_OS:-$(uname -s)}"
ARCH_NAME="${OVERRIDE_ARCH:-$(uname -m)}"
case "$OS_NAME/$ARCH_NAME" in
  Darwin/arm64) PLATFORM="macos-arm64" ;;
  Linux/aarch64|Linux/arm64) PLATFORM="linux-aarch64-gnu" ;;
  Linux/x86_64) PLATFORM="linux-x86_64-gnu" ;;
  *)
    echo "Unsupported OS/arch: $OS_NAME/$ARCH_NAME" >&2
    exit 1
    ;;
esac

ARCHIVE="veil-tell-${PLAIN_VERSION}-${PLATFORM}.tar.gz"
ARCHIVE_BUNDLE="${ARCHIVE}.sigstore.json"
SUMS_FILE="SHA256SUMS"
SUMS_BUNDLE="SHA256SUMS.sigstore.json"
BASE_URL="https://github.com/mt4110/veil-tell/releases/download/${VERSION}"
IDENTITY="https://github.com/mt4110/veil-tell/.github/workflows/release-build.yml@refs/tags/${VERSION}"
OIDC_ISSUER="https://token.actions.githubusercontent.com"

mkdir -p "$INSTALL_DIR/bin"
cd "$INSTALL_DIR"

fetch_asset() {
  local name="$1"
  if [[ -n "$LOCAL_DIR" ]]; then
    if [[ ! -f "$LOCAL_DIR/$name" ]]; then
      echo "Missing local release asset: $LOCAL_DIR/$name" >&2
      return 1
    fi
    cp -- "$LOCAL_DIR/$name" "$INSTALL_DIR/$name"
  else
    curl --fail --silent --show-error --location "${BASE_URL}/${name}" -o "$INSTALL_DIR/$name"
  fi
}

fetch_asset "$SUMS_FILE"
fetch_asset "$SUMS_BUNDLE"
fetch_asset "$ARCHIVE"
fetch_asset "$ARCHIVE_BUNDLE"

# Verify SHA256SUMS checksum entry for the selected archive first, then verify cosign signatures.
EXPECTED_SHA=$(awk -v f="$ARCHIVE" '$2 == f { print $1 }' "$SUMS_FILE")
if [[ -z "$EXPECTED_SHA" ]]; then
  echo "Missing checksum entry for $ARCHIVE in $SUMS_FILE" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA=$(sha256sum "$ARCHIVE" | awk '{print $1}')
else
  ACTUAL_SHA=$(shasum -a 256 "$ARCHIVE" | awk '{print $1}')
fi
if [[ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]]; then
  echo "Checksum mismatch for $ARCHIVE: expected $EXPECTED_SHA, got $ACTUAL_SHA" >&2
  exit 1
fi

cosign verify-blob \
  --bundle "$SUMS_BUNDLE" \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer "$OIDC_ISSUER" \
  "$SUMS_FILE"

cosign verify-blob \
  --bundle "$ARCHIVE_BUNDLE" \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer "$OIDC_ISSUER" \
  "$ARCHIVE"

tar -xzf "$ARCHIVE"
install -m 755 "veil-tell-${PLAIN_VERSION}-${PLATFORM}/veil-tell" bin/veil-tell

BIN_VER=$(bin/veil-tell --version 2>/dev/null || true)
if [[ "$BIN_VER" != "veil-tell ${PLAIN_VERSION}" && "$BIN_VER" != "${PLAIN_VERSION}" && "$BIN_VER" != "veil-tell ${PLAIN_VERSION} ("* ]]; then
  echo "Binary version mismatch: expected '${PLAIN_VERSION}', got '${BIN_VER}'" >&2
  exit 1
fi

printf '%s\n' "$ACTUAL_SHA" > bin/veil-tell.sha256
printf '%s\n' "$BIN_VER" > bin/veil-tell.version
