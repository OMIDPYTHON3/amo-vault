#!/usr/bin/env bash
# Compatibility wrapper.
#
# The installer lives at the repository root (install.sh) and is also what the
# one-line install downloads. It understands every variable this script used to
# accept (INSTALL_ROOT, DATA_ROOT, CONFIG_DIR, SERVICE_USER, BINARY_SRC,
# WEB_SRC) and adds library setup, vault provisioning and a summary.
#
# Prefer:  sudo ./install.sh
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "$HERE/../install.sh" "$@"
