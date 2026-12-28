#!/usr/bin/env bash
set -euo pipefail

cd /opt/eaudit

if [[ $# -eq 0 ]]; then
  exec ./ecapd
fi

if [[ "$1" == "bash" || "$1" == "sh" ]]; then
  exec "$@"
fi

exec ./ecapd "$@"