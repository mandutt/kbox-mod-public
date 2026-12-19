#!/bin/sh
# Stop the resident kboxd daemon and all guest kbox processes safely.
# Do NOT trust kboxd-watch.lock: its PID can be stale or differ from the
# caller's PID view; discover processes by exact comm name instead.
set -u

TERM_WAIT=${KBOX_STOP_TERM_WAIT:-5}
KILL_WAIT=${KBOX_STOP_KILL_WAIT:-3}

list_comm() {
    ps -eo pid,comm 2>/dev/null | awk -v c="$1" '$2 == c {print $1}'
}

all_pids() {
    for c in kboxd-watch kboxd untraced-exec kbox; do
        list_comm "$c"
    done
}

send_signal() {
    sig=$1
    shift
    for p in "$@"; do
        [ -n "$p" ] && kill -"$sig" "$p" 2>/dev/null
    done
}

# Watchdog first so it cannot respawn kboxd while we stop the rest.
wd=$(list_comm kboxd-watch)
[ -n "$wd" ] && send_signal TERM $wd
for c in kboxd untraced-exec kbox; do
    p=$(list_comm "$c")
    [ -n "$p" ] && send_signal TERM $p
done

i=0
while [ "$(all_pids)" != "" ] && [ "$i" -lt $((TERM_WAIT * 4)) ]; do
    sleep 0.25
    i=$((i + 1))
done

left=$(all_pids)
if [ -n "$left" ]; then
    send_signal KILL $left
    i=0
    while [ "$(all_pids)" != "" ] && [ "$i" -lt $((KILL_WAIT * 4)) ]; do
        sleep 0.25
        i=$((i + 1))
    done
fi

left=$(all_pids)
if [ -n "$left" ]; then
    echo "kboxd-stop: processes still alive: $left" >&2
    exit 1
fi
echo "kboxd-stop: stopped"
exit 0
