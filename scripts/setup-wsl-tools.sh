#!/usr/bin/env bash
# Installs the Linux scanners Sential AI runs inside WSL when Windows cannot run the native ones
# (Windows Smart App Control blocks Semgrep's unsigned engine and WPScan's native Ruby extensions;
# CodeQL is used from its Linux bundle).
#
# Run once, from Windows PowerShell, after WSL + Ubuntu are installed:
#   wsl -d Ubuntu -u root -e bash "/mnt/d/Sential AI/scripts/setup-wsl-tools.sh"
# Safe to re-run: tools already at the pinned version are left alone.
set -euo pipefail

SEMGREP_VERSION="1.189.0"
CODEQL_VERSION="2.27.6"
CODEQL_DIR=/opt/sential/codeql

export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y --no-install-recommends python3 python3-venv ca-certificates curl

# Semgrep in its own virtual environment, exposed on PATH as /usr/local/bin/semgrep
if [ "$(/usr/local/bin/semgrep --version 2>/dev/null || true)" != "$SEMGREP_VERSION" ]; then
  python3 -m venv /opt/sential/semgrep
  /opt/sential/semgrep/bin/pip install --upgrade pip
  /opt/sential/semgrep/bin/pip install "semgrep==${SEMGREP_VERSION}"
  ln -sf /opt/sential/semgrep/bin/semgrep /usr/local/bin/semgrep
fi

# CodeQL: GitHub's official bundle (CLI + standard query packs), exposed as /usr/local/bin/codeql.
# Licence: free for open-source code and for academic research; see GitHub's CodeQL terms.
if [ ! -x "$CODEQL_DIR/codeql" ]; then
  tmp=$(mktemp -d)
  curl -fL --retry 3 -o "$tmp/codeql-bundle.tar.gz" \
    "https://github.com/github/codeql-action/releases/download/codeql-bundle-v${CODEQL_VERSION}/codeql-bundle-linux64.tar.gz"
  mkdir -p /opt/sential
  # Not GNU tar: recent tar uses openat2(), which WSL1 does not implement ("Function not implemented").
  python3 -c 'import sys, tarfile; tarfile.open(sys.argv[1]).extractall("/opt/sential", filter="tar")' "$tmp/codeql-bundle.tar.gz"
  rm -rf "$tmp"
fi
ln -sf "$CODEQL_DIR/codeql" /usr/local/bin/codeql

# WPScan (Ruby gem) with the Linux Ruby, exposed as /usr/local/bin/wpscan
if ! /usr/local/bin/wpscan --version >/dev/null 2>&1; then
  apt-get install -y --no-install-recommends ruby-full build-essential libcurl4-openssl-dev zlib1g-dev liblzma-dev patch
  gem install wpscan --no-document
fi

# OSV-Scanner: Google's official Linux build, exposed as /usr/local/bin/osv-scanner
if ! /usr/local/bin/osv-scanner --version >/dev/null 2>&1; then
  curl -fsSL --retry 3 -o /usr/local/bin/osv-scanner \
    https://github.com/google/osv-scanner/releases/latest/download/osv-scanner_linux_amd64
  chmod +x /usr/local/bin/osv-scanner
fi

semgrep --version
codeql --version | head -n 1
/usr/local/bin/osv-scanner --version | head -n 1
/usr/local/bin/wpscan --version | grep -i 'current version'
echo "Sential AI WSL tools ready."
