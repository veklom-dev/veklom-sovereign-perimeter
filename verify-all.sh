#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_ROOT"

has_mode_flag=0
for arg in "$@"; do
  if [ "$arg" = "--cleanroom" ] || [ "$arg" = "--skip-cleanroom" ]; then
    has_mode_flag=1
    break
  fi
done

if [ "$has_mode_flag" -eq 1 ]; then
  exec node scripts/verify-cleanroom.mjs "$@"
else
  exec node scripts/verify-cleanroom.mjs --cleanroom "$@"
fi
