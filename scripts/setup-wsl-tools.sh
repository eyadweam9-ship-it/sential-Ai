#!/usr/bin/env bash
# Installs the Linux scanners Sential AI runs inside WSL when Windows blocks the native ones
# (Windows Smart App Control blocks Semgrep's unsigned engine).
#
# Run once, from Windows PowerShell, after WSL + Ubuntu are installed:
#   wsl -d Ubuntu -u root -e bash "/mnt/d/Sential AI/scripts/setup-wsl-tools.sh"
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y --no-install-recommends python3 python3-venv ca-certificates

# Semgrep in its own virtual environment, exposed on PATH as /usr/local/bin/semgrep
python3 -m venv /opt/sential/semgrep
/opt/sential/semgrep/bin/pip install --upgrade pip
/opt/sential/semgrep/bin/pip install "semgrep==1.189.0"
ln -sf /opt/sential/semgrep/bin/semgrep /usr/local/bin/semgrep

semgrep --version
echo "Sential AI WSL tools ready."
