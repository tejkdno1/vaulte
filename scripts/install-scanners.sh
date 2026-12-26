#!/usr/bin/env bash
# Pull the pinned Linux scanner images one at a time.
# Works on macOS development hosts and on Linux x86_64 or ARM.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

echo "This Mac or Linux host should have about 3 GB free disk before installing scanners."
echo "Trivy 0.77.0: about 60 MB image plus the vulnerability database, about 0.5 to 1 GB memory."
echo "Semgrep 1.190.0: about 440 MB compressed image, cap 2 GB memory, one job."
echo "Run the two pulls one after the other. Do not start both scanners together."
echo

if ! docker info >/dev/null 2>&1; then
  echo "Docker is not running."
  exit 1
fi

echo "Free disk now:"
df -h . | tail -1
echo

echo "Pulling Trivy..."
docker pull "aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
echo "Trivy image is present."
echo

echo "Pulling Semgrep..."
docker pull "semgrep/semgrep:1.190.0@sha256:7addb2e70ff1a67e571b3b5ace219c6148b3cb0ba533008a6e1cf5d6ef164402"
echo "Semgrep image is present."
echo
echo "Scanner images are Linux containers for x86_64 and ARM."
echo "Linux is untested. Nothing is approved for production."
