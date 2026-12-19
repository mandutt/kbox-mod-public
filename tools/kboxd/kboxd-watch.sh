#!/bin/sh
# Thin wrapper: C watchdog (glibc) if present, Python fallback otherwise.
K=/var/lib/kbox
if [ -x "$K/kboxd/kboxd-watch" ]; then
  exec "$K/kboxd/kboxd-watch" "$@"
fi
exec python3 "$K/kboxd/kboxd-watch.py" "$@" >> "$K/logs/kboxd-watch.log" 2>&1
