#!/bin/sh
# kboxd-boot.sh — idempotently start the resident kboxd daemon and wait ready.
set -u
K=/var/lib/kbox
KCTL=$K/kboxd/kboxctl
LOG=$K/logs/kboxd-boot.log
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ulimit -c 0
mkdir -p "$K/logs"

if [ -x "$KCTL" ] && "$KCTL" ping >/dev/null 2>&1; then
  exit 0
fi
if [ ! -x "$KCTL" ] || [ ! -x "$K/kboxd/kboxd" ]; then
  exit 1
fi

{
  echo "=== kboxd-boot $(date -u +%FT%TZ) ==="
} >> "$LOG"
if [ -x "$K/kboxd-watch.sh" ]; then
  setsid "$K/kboxd-watch.sh" < /dev/null > /dev/null 2>&1 &
else
  setsid "$K/kboxd/kboxd" < /dev/null >> "$K/logs/kboxd.log" 2>&1 &
fi

i=0
while [ "$i" -lt 150 ]; do
  if "$KCTL" ping >/dev/null 2>&1; then
    "$KCTL" status >> "$LOG" 2>&1 || true
    exit 0
  fi
  sleep 0.2
  i=$((i + 1))
done
echo "kboxd-boot: TIMEOUT waiting for socket" >> "$LOG"
exit 1
