#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 1 ]; then
    echo "Usage: $0 <capture.elf|raw> [vol_binary]" >&2
    exit 1
fi

IMAGE="$1"
VOL="${2:-vol}"
PLUGINS_DIR="$(cd "$(dirname "$0")/../plugins" && pwd)"

echo "[*] Running windows.piddb.PiDDB on: $IMAGE"
"$VOL" -p "$PLUGINS_DIR" -f "$IMAGE" windows.piddb.PiDDB
