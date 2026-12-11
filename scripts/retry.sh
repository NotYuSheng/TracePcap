#!/usr/bin/env bash
# Runs a command, retrying with backoff when it fails (#956). For pulls from registries that fail
# intermittently (Chainguard's R2 storage, Docker Hub), which a re-run used to fix by hand.
#
#   scripts/retry.sh 5 docker pull cgr.dev/chainguard/minio:latest
#
# Waits 10s, 20s, 40s, ... between attempts. Exits with the command's last status.
set -uo pipefail

attempts="${1:-}"
if ! [[ "$attempts" =~ ^[1-9][0-9]*$ ]] || (($# < 2)); then
  echo "usage: retry.sh <attempts, 1 or more> <command...>" >&2
  exit 2
fi
shift
delay=10
status=1
for ((i = 1; i <= attempts; i++)); do
  "$@" && exit 0
  status=$?
  if ((i < attempts)); then
    echo "retry.sh: attempt $i/$attempts failed (exit $status): $*; retrying in ${delay}s" >&2
    sleep "$delay"
    delay=$((delay * 2))
  fi
done
echo "retry.sh: giving up after $attempts attempts: $*" >&2
exit "$status"
