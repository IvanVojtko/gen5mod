#!/bin/sh
# Usage: ./build.sh OLD_FIRMWARE NEW_FIRMWARE --ssh-key ~/.ssh/id_ed25519.pub [--out DIR]
# First run creates .venv next to this script and installs the two Python packages it needs.
set -e
here=$(cd "$(dirname "$0")" && pwd)
if [ ! -f "$here/.venv/ready" ]; then
    echo "Setting up Python packages (first run only)"
    python3 -m venv "$here/.venv"
    "$here/.venv/bin/pip" install --quiet --disable-pip-version-check -r "$here/requirements.txt"
    touch "$here/.venv/ready"
fi
exec "$here/.venv/bin/python" "$here/build_recovery.py" "$@"
