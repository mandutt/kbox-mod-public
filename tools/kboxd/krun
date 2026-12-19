#!/bin/sh
# krun: run a command in kbox.
# Fast path: when kboxd is ready and the command has no kbox options and
# stdin is non-interactive, route through the resident daemon (kboxctl exec).
# Fallback: one-shot kbox via untraced-exec (original behavior).
ulimit -c 0
HOST=/var/lib/kbox
K=/var/lib/kbox/root
S=$HOST/orphan-sweep.sh
KCTL=$HOST/kboxd/kboxctl
SOCK=$HOST/kboxd.sock

fast=1
if [ "$#" -gt 0 ]; then
  case "$1" in
    --) shift ;;
    -*) fast=0 ;;
  esac
else
  fast=0
fi
[ "$#" -gt 0 ] || fast=0

if [ "$fast" = 1 ] && [ ! -t 0 ] && [ -x "$KCTL" ] && [ -S "$SOCK" ]; then
  if "$KCTL" ping >/dev/null 2>&1; then
    exec "$KCTL" exec --inherit-env --stdin -- "$@"
  fi
fi

if [ -x "$S" ]; then
    "$HOST/untraced-exec" /bin/sh "$K/orphan-sweep.sh" >/dev/null 2>&1 || true
fi
export KBOX_EXEC_MAIN_LOAD_BIAS=0x620000000000
export KBOX_EXEC_INTERP_LOAD_BIAS=0x630000000000
export KBOX_EXEC_REEXEC_STACK_TOP=0x6E0000010000
exec "$HOST/untraced-exec" "$K/kbox" --net -S "$K/alpine.ext4" -- "$@"
