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
SQLMAP_VERSION="1.10.12"
DALFOX_VERSION="3.3.0"
FFUF_VERSION="2.3.0"
SECLISTS_COMMIT="bdfc3d03ea5ddba63d991c501f8da7a40da1a26c"
WORDLIST_SHA256="06e1ac7b390c17eb9e0da416d0599c785a1541813daa95b01c676bc92d55185f"

export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y --no-install-recommends python3 python3-venv ca-certificates curl

# Node.js: CodeQL's JavaScript extractor needs it to parse TypeScript; without it the whole
# JavaScript database build fails on any project that contains .ts files. The official nodejs.org
# build is used (checksum-verified) because Ubuntu's nodejs package does not start under WSL1
# ("Exec format error").
if ! /usr/local/bin/node --version >/dev/null 2>&1; then
  tmp=$(mktemp -d)
  base=https://nodejs.org/dist/latest-v22.x
  curl -fsSL --retry 3 -o "$tmp/SHASUMS256.txt" "$base/SHASUMS256.txt"
  name=$(grep -o 'node-v[0-9.]*-linux-x64.tar.xz' "$tmp/SHASUMS256.txt" | head -1)
  curl -fsSL --retry 3 -o "$tmp/$name" "$base/$name"
  (cd "$tmp" && grep " $name\$" SHASUMS256.txt | sha256sum -c -)
  python3 -c 'import sys, tarfile; tarfile.open(sys.argv[1]).extractall(sys.argv[2], filter="tar")' "$tmp/$name" "$tmp/x"
  rm -rf /opt/sential/node && mkdir -p /opt/sential && mv "$tmp/x/${name%.tar.xz}" /opt/sential/node
  ln -sf /opt/sential/node/bin/node /usr/local/bin/node
  rm -rf "$tmp"
fi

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

# CodeQL's Python extractor uses multiprocessing. Python 3.14 starts workers with "forkserver",
# whose socket hand-over fails under WSL1 (OSError: [Errno 22]). The adapter puts this python3
# first on PATH for CodeQL only: the same interpreter, with the "fork" start method forced.
mkdir -p /opt/sential/codeql-python/bin
cat > /opt/sential/codeql-python/forkfix.py <<'PY'
import multiprocessing, os, runpy, sys
try:
    multiprocessing.set_start_method('fork')
except RuntimeError:
    pass
args = sys.argv[1:]
if not args:
    sys.exit('forkfix: no program given')
if args[0] == '-c':
    sys.argv = ['-c'] + args[2:]
    exec(compile(args[1], '<string>', 'exec'), {'__name__': '__main__'})
elif args[0] == '-m':
    sys.argv = [args[1]] + args[2:]
    runpy.run_module(args[1], run_name='__main__', alter_sys=True)
else:
    sys.argv = args
    sys.path[0] = os.path.dirname(os.path.abspath(args[0]))
    runpy.run_path(args[0], run_name='__main__')
PY
cat > /opt/sential/codeql-python/bin/python3 <<'SH'
#!/bin/sh
flags=""
while [ $# -gt 0 ]; do
  case "$1" in
    -c|-m|-) break ;;
    -X|-W) flags="$flags $1 $2"; shift 2 ;;
    -*) flags="$flags $1"; shift ;;
    *) break ;;
  esac
done
exec /usr/bin/python3 $flags /opt/sential/codeql-python/forkfix.py "$@"
SH
chmod +x /opt/sential/codeql-python/bin/python3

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

# sqlmap: SQL-injection tester used by the live scan on parameters the crawler found.
# Pure Python, from PyPI, in its own virtual environment; exposed as /usr/local/bin/sqlmap.
if [ "$(/usr/local/bin/sqlmap --version 2>/dev/null | head -n 1 || true)" != "${SQLMAP_VERSION}#pip" ]; then
  python3 -m venv /opt/sential/sqlmap
  /opt/sential/sqlmap/bin/pip install --upgrade pip
  /opt/sential/sqlmap/bin/pip install "sqlmap==${SQLMAP_VERSION}"
  ln -sf /opt/sential/sqlmap/bin/sqlmap /usr/local/bin/sqlmap
fi

# Dalfox: reflected/stored/DOM XSS scanner. Official static (musl) Linux build, checksum-verified.
if [ "$(/usr/local/bin/dalfox --version 2>/dev/null || true)" != "dalfox ${DALFOX_VERSION}" ]; then
  tmp=$(mktemp -d)
  name="dalfox-v${DALFOX_VERSION}-linux-x86_64-musl.tar.gz"
  base="https://github.com/hahwul/dalfox/releases/download/v${DALFOX_VERSION}"
  curl -fsSL --retry 3 -o "$tmp/$name" "$base/$name"
  curl -fsSL --retry 3 -o "$tmp/$name.sha256" "$base/$name.sha256"
  (cd "$tmp" && echo "$(grep -o '^[0-9a-f]\{64\}' "$name.sha256")  $name" | sha256sum -c -)
  python3 -c 'import sys, tarfile; tarfile.open(sys.argv[1]).extractall(sys.argv[2], filter="tar")' "$tmp/$name" "$tmp/x"
  install -m 0755 "$(find "$tmp/x" -type f -name dalfox | head -n 1)" /usr/local/bin/dalfox
  rm -rf "$tmp"
fi

# ffuf: content discovery (finds unlinked folders such as /backup or /logs) with one small, pinned
# SecLists wordlist. Both checksum-verified.
if [ "$(/usr/local/bin/ffuf -V 2>/dev/null | grep -o '[0-9][0-9.]*' | head -n 1 || true)" != "${FFUF_VERSION}" ]; then
  tmp=$(mktemp -d)
  name="ffuf_${FFUF_VERSION}_linux_amd64.tar.gz"
  base="https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}"
  curl -fsSL --retry 3 -o "$tmp/$name" "$base/$name"
  curl -fsSL --retry 3 -o "$tmp/sums.txt" "$base/ffuf_${FFUF_VERSION}_checksums.txt"
  (cd "$tmp" && grep " $name\$" sums.txt | sha256sum -c -)
  python3 -c 'import sys, tarfile; tarfile.open(sys.argv[1]).extractall(sys.argv[2], filter="tar")' "$tmp/$name" "$tmp/x"
  install -m 0755 "$tmp/x/ffuf" /usr/local/bin/ffuf
  rm -rf "$tmp"
fi
mkdir -p /opt/sential/wordlists
wl=/opt/sential/wordlists/raft-small-directories.txt
if ! echo "${WORDLIST_SHA256}  $wl" | sha256sum -c - >/dev/null 2>&1; then
  curl -fsSL --retry 3 -o "$wl.part" \
    "https://raw.githubusercontent.com/danielmiessler/SecLists/${SECLISTS_COMMIT}/Discovery/Web-Content/raft-small-directories.txt"
  echo "${WORDLIST_SHA256}  $wl.part" | sha256sum -c -
  mv "$wl.part" "$wl"
fi

semgrep --version
codeql --version | head -n 1
/usr/local/bin/ffuf -V
/usr/local/bin/sqlmap --version | head -n 1
/usr/local/bin/dalfox --version
/usr/local/bin/node --version
/usr/local/bin/osv-scanner --version | head -n 1
/usr/local/bin/wpscan --version | grep -i 'current version'
echo "Sential AI WSL tools ready."
