#!/usr/bin/env bash
# Linux pass for Vaulte. Run this on a Linux VPS, not on the Mac.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

echo "Vaulte Linux tests"
echo "Linux is untested until this script finishes on Linux."
echo

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "This script must run on Linux. Current system: $(uname -s)"
  exit 1
fi

arch="$(uname -m)"
case "$arch" in
  x86_64|amd64|aarch64|arm64) echo "Architecture: $arch" ;;
  *)
    echo "Unsupported architecture: $arch. Need x86_64 or ARM."
    exit 1
    ;;
esac

if ! command -v docker >/dev/null; then
  echo "Docker is missing."
  exit 1
fi
if ! docker info >/dev/null 2>&1; then
  echo "Docker is not running."
  exit 1
fi

engine="$(docker version --format '{{.Server.Version}}')"
echo "Docker Engine: $engine"
major="${engine%%.*}"
if [[ "$major" -lt 28 ]]; then
  echo "Docker Engine 28 or later is required for isolated gateway mode."
  exit 1
fi

if ! command -v cargo >/dev/null; then
  echo "Rust cargo is missing."
  exit 1
fi

echo
echo "Scanner images must already be present. Install them one at a time:"
echo "  scripts/install-scanners.sh"
echo

if ! docker image inspect "aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36" >/dev/null 2>&1; then
  echo "Trivy image is missing."
  exit 1
fi
if ! docker image inspect "semgrep/semgrep:1.190.0@sha256:7addb2e70ff1a67e571b3b5ace219c6148b3cb0ba533008a6e1cf5d6ef164402" >/dev/null 2>&1; then
  echo "Semgrep image is missing."
  exit 1
fi

echo "Running the workspace tests one at a time..."
cargo test --workspace -- --test-threads=1 --nocapture

echo
echo "Linux tests finished. Nothing is approved for production until the owner says so."
