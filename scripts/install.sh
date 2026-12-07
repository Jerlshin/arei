#!/bin/sh
# Install or update AREI as an isolated uv tool (macOS, Linux, WSL).
#   scripts/install.sh            install from this checkout
#   scripts/install.sh SOURCE     install from a path, wheel or git URL
# AREI_PYTHON selects the interpreter uv uses (default 3.12).
set -eu
if ! command -v uv >/dev/null 2>&1; then
  echo "install: uv is required (https://docs.astral.sh/uv/getting-started/installation/)" >&2
  exit 5
fi
src="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
# --reinstall rebuilds even when the version number is unchanged (uv caches built wheels).
uv tool install --python "${AREI_PYTHON:-3.12}" --force --reinstall "$src"
arei version
for tool in sops age; do
  command -v "$tool" >/dev/null 2>&1 || echo "note: '$tool' not found; it is needed only for the SOPS+age vault" >&2
done
echo "Next: 'arei init' (new setup) or 'arei migrate --dry-run' (existing v2 setup), then 'arei doctor'."
