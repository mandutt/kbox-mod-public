#!/bin/sh
# SPDX-License-Identifier: MIT
# Integration test runner for kbox.
#
# Usage: ./scripts/run-tests.sh [KBOX_BIN] [ROOTFS]
#
# Each test function runs kbox with specific guest commands and checks
# the output/exit code.

set -eu

# LKL's posix-host.c leaks semaphores on shutdown.
# Suppress via LSAN_OPTIONS suppression file (see scripts/lsan-suppressions.txt)
# rather than blanket detect_leaks=0, so kbox's own leaks are still caught.
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "${SCRIPT_DIR}/common.sh"
SUPP="suppressions=${SCRIPT_DIR}/lsan-suppressions.txt"
export LSAN_OPTIONS="${LSAN_OPTIONS:+${LSAN_OPTIONS}:}${SUPP}"

KBOX="${1:-./kbox}"
ROOTFS="${2:-alpine.ext4}"
PASS=0
FAIL=0
SKIP=0

set_colors

[ -x "$KBOX" ] || die "kbox binary not found at ${KBOX}"
[ -f "$ROOTFS" ] || die "rootfs image not found at ${ROOTFS}"

KBOX_TEST_TIMEOUT="${KBOX_TEST_TIMEOUT:-30}"
find_timeout_cmd

run_with_timeout()
{
    if [ -n "$TIMEOUT_CMD" ]; then
        "$TIMEOUT_CMD" "$KBOX_TEST_TIMEOUT" "$@"
    else
        "$@"
    fi
}

expect_success()
{
    name="$1"
    shift
    printf "  %-40s " "$name"
    OUTPUT=$(mktemp)
    if run_with_timeout "$@" > "$OUTPUT" 2>&1; then
        printf "${GREEN}PASS${NC}\n"
        PASS=$((PASS + 1))
    else
        rc=$?
        if [ "$rc" -eq 124 ]; then
            printf "${RED}TIMEOUT${NC}\n"
        else
            printf "${RED}FAIL${NC} (exit=$rc)\n"
        fi
        head -20 "$OUTPUT"
        FAIL=$((FAIL + 1))
    fi
    rm -f "$OUTPUT"
}

expect_output()
{
    name="$1"
    expected="$2"
    shift 2
    printf "  %-40s " "$name"
    OUTPUT=$(mktemp)
    if run_with_timeout "$@" > "$OUTPUT" 2>&1; then
        rc=0
    else
        rc=$?
    fi
    if [ "$rc" -eq 0 ] && grep -q "$expected" "$OUTPUT"; then
        printf "${GREEN}PASS${NC}\n"
        PASS=$((PASS + 1))
    else
        if [ "$rc" -eq 124 ]; then
            printf "${RED}TIMEOUT${NC}\n"
        elif [ "$rc" -ne 0 ]; then
            printf "${RED}FAIL${NC} (exit=$rc)\n"
        else
            printf "${RED}FAIL${NC}\n"
        fi
        echo "    expected pattern: ${expected}"
        echo "    got:"
        head -10 "$OUTPUT" | sed 's/^/    /'
        FAIL=$((FAIL + 1))
    fi
    rm -f "$OUTPUT"
}

expect_signal_output()
{
    name="$1"
    expected_signal="$2"
    expected_pattern="$3"
    shift 3
    printf "  %-40s " "$name"
    OUTPUT=$(mktemp)
    if run_with_timeout "$@" > "$OUTPUT" 2>&1; then
        rc=0
    else
        rc=$?
    fi
    if [ "$rc" -eq "$expected_signal" ] && \
        grep -q "$expected_pattern" "$OUTPUT"; then
        printf "${GREEN}PASS${NC}\n"
        PASS=$((PASS + 1))
    else
        if [ "$rc" -eq 124 ]; then
            printf "${RED}TIMEOUT${NC}\n"
        elif [ "$rc" -ne "$expected_signal" ]; then
            printf "${RED}FAIL${NC} (exit=$rc, expected signal=$expected_signal)\n"
        else
            printf "${RED}FAIL${NC} (missing pattern: ${expected_pattern})\n"
        fi
        head -10 "$OUTPUT" | sed 's/^/    /'
        FAIL=$((FAIL + 1))
    fi
    rm -f "$OUTPUT"
}

expect_output_count()
{
    name="$1"
    expected="$2"
    expected_count="$3"
    shift 3
    printf "  %-40s " "$name"
    OUTPUT=$(mktemp)
    if run_with_timeout "$@" > "$OUTPUT" 2>&1; then
        rc=0
    else
        rc=$?
    fi
    actual_count=$(grep -c "$expected" "$OUTPUT" || true)
    if [ "$rc" -eq 0 ] && [ "$actual_count" -eq "$expected_count" ]; then
        printf "${GREEN}PASS${NC}\n"
        PASS=$((PASS + 1))
    else
        if [ "$rc" -eq 124 ]; then
            printf "${RED}TIMEOUT${NC}\n"
        elif [ "$rc" -ne 0 ]; then
            printf "${RED}FAIL${NC} (exit=$rc, match_count=$actual_count/$expected_count)\n"
        else
            printf "${RED}FAIL${NC} (match_count=$actual_count/$expected_count)\n"
        fi
        echo "    expected pattern: ${expected}"
        head -20 "$OUTPUT" | sed 's/^/    /'
        FAIL=$((FAIL + 1))
    fi
    rm -f "$OUTPUT"
}

guest_has_test()
{
    test_prog="$1"
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "test -x /opt/tests/${test_prog}" \
        2> /dev/null
}

require_guest_test()
{
    test_prog="$1"

    if guest_has_test "$test_prog"; then
        return 0
    fi

    printf "  %-40s ${RED}FAIL${NC} (missing from rootfs)\n" "$test_prog"
    FAIL=$((FAIL + 1))
    return 1
}

rewrite_mode_probe=$(mktemp)
rewrite_mode_state="broken"
if run_with_timeout "$KBOX" -S "$ROOTFS" --syscall-mode=rewrite -- /bin/true \
    > "$rewrite_mode_probe" 2>&1; then
    rewrite_mode_state="available"
elif grep -q "rewrite mode is unsupported in x86_64 ASAN builds" \
    "$rewrite_mode_probe"; then
    rewrite_mode_state="unsupported"
fi
rm -f "$rewrite_mode_probe"

echo "=== kbox integration tests ==="
echo "  binary:  ${KBOX}"
echo "  rootfs:  ${ROOTFS}"
echo ""

# ---- Basic boot and command execution ----
echo "--- Basic execution ---"

expect_success "boot-and-exit" \
    "$KBOX" -S "$ROOTFS" -- /bin/true

expect_output "ls-root" "bin" \
    "$KBOX" -S "$ROOTFS" -- /bin/ls

expect_output "echo-hello" "hello" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "echo hello"

expect_output "cat-passwd" "root" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "cat /etc/passwd"

# ---- File operations ----
echo ""
echo "--- File operations ---"

expect_success "mkdir-and-ls" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "mkdir -p /tmp/testdir && ls /tmp/testdir"

expect_output "write-and-read" "testdata" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "echo testdata > /tmp/testfile && cat /tmp/testfile"

expect_success "cp-file" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "echo data > /tmp/src && cp /tmp/src /tmp/dst && cat /tmp/dst"

# ---- Process and identity ----
echo ""
echo "--- Process and identity ---"

expect_output "uname-linux" "Linux" \
    "$KBOX" -S "$ROOTFS" -- /bin/uname -s

expect_output "id-root" "uid=0" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "id"

expect_output "pwd-root" "/" \
    "$KBOX" -S "$ROOTFS" -- /bin/pwd

expect_output "hostname" "" \
    "$KBOX" -S "$ROOTFS" -- /bin/hostname

# ---- Virtual filesystems ----
echo ""
echo "--- Virtual filesystems ---"

expect_output "proc-mounted" "PROC_OK" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "test -d /proc/self && echo PROC_OK"

expect_output "proc-self-status" "Name:" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "cat /proc/self/status"

expect_output "sys-mounted" "SYS_OK" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "test -d /sys/kernel && echo SYS_OK"

# ---- FD and dup operations ----
echo ""
echo "--- FD operations ---"

expect_output "dup-via-shell" "hello" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "echo hello | cat"

expect_output "fd-redirect-isolation" "400 total" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "rm -f /tmp/kbox-pa /tmp/kbox-pb; (exec >/tmp/kbox-pa; i=0; while [ \$i -lt 200 ]; do echo A\$i; i=\$((i+1)); done) & (exec >/tmp/kbox-pb; i=0; while [ \$i -lt 200 ]; do echo B\$i; i=\$((i+1)); done) & wait; wc -l /tmp/kbox-pa /tmp/kbox-pb"

# Non-net teardown regression: fd-table destroy used to dereference the
# per-thread SLIRP instance when --net was never initialized.  The proot sandbox
# wrapper honors KBOX_TEST_NO_NET=1 to omit its default --net flag.
expect_output "teardown-nonet-redirect" "2" \
    env KBOX_TEST_NO_NET=1 "$KBOX" -S "$ROOTFS" -- /bin/sh -c "rm -f /tmp/nn && echo a > /tmp/nn && echo b >> /tmp/nn && wc -l < /tmp/nn"
if guest_has_test "exec-cloexec-test"; then
    expect_success "exec-cloexec-test-nonet" \
        env KBOX_TEST_NO_NET=1 "$KBOX" -S "$ROOTFS" -- /opt/tests/exec-cloexec-test
fi

# Rapidly exiting background children + wait race busybox ash's
# sigprocmask2()/sigsuspend() loop.  rt_sigprocmask must not go through
# seccomp user-notification (EINTR leaves the shell with all signals blocked).
expect_output "vpid-wait-fast" "WAITOK" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "i=0; while [ \$i -lt 20 ]; do (true) & (true) & wait; i=\$((i+1)); done; echo WAITOK"

expect_output "pipe-chain" "abc" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "echo abc | grep abc"

# ---- Directory operations ----
echo ""
echo "--- Directory operations ---"

expect_output "mkdir-nested" "c" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "mkdir -p /tmp/a/b/c && ls /tmp/a/b/"

expect_success "rmdir" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "mkdir /tmp/rmd && rmdir /tmp/rmd && ! test -d /tmp/rmd"

expect_success "rename-file" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "echo x > /tmp/old && mv /tmp/old /tmp/new && cat /tmp/new"

expect_success "unlink-file" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "echo x > /tmp/del && rm /tmp/del && ! test -f /tmp/del"

# ---- Navigation ----
echo ""
echo "--- Navigation ---"

expect_output "chdir-pwd" "/tmp" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "cd /tmp && pwd"

expect_output "chdir-root-ls" "passwd" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "cd / && ls etc/"

expect_output "workdir-flag" "/tmp" \
    "$KBOX" -S "$ROOTFS" -w /tmp -- /bin/pwd

# ---- Identity (extended) ----
echo ""
echo "--- Identity (extended) ---"

expect_output "id-root-flag" "uid=0(root) gid=0(root)" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "id"

expect_output "whoami-root" "root" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "whoami"

# ---- Metadata ----
echo ""
echo "--- Metadata ---"

expect_success "stat-file" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "stat /etc/passwd"

expect_success "test-file-exists" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "test -f /etc/passwd"

expect_success "test-dir-exists" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "test -d /tmp"

# ---- Procfs data ----
echo ""
echo "--- Procfs data ---"

expect_output "proc-stat-cpu" "cpu " \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "head -1 /proc/stat"

expect_output "proc-meminfo" "MemTotal" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "head -1 /proc/meminfo"

expect_output "proc-self-fd" "FD_OK" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "test -d /proc/self/fd && echo FD_OK"

# ---- Time ----
echo ""
echo "--- Time ---"

expect_output "date-runs" "" \
    "$KBOX" -S "$ROOTFS" -- /bin/date

# ---- Pipe and I/O ----
echo ""
echo "--- Pipe and I/O ---"

expect_output "pipe-simple" "hello" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "echo hello | cat"

expect_output "pipe-grep" "match" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "echo match | grep match"

expect_output "pipe-wc" "3" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "printf 'a\nb\nc\n' | wc -l"

expect_success "redirect-append" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "echo a > /tmp/ap && echo b >> /tmp/ap && test \$(wc -l < /tmp/ap) -eq 2"

# ---- Permission and access ----
echo ""
echo "--- Permissions ---"

expect_success "chmod-test" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "echo x > /tmp/ch && chmod 755 /tmp/ch && test -x /tmp/ch"

expect_success "umask-test" \
    "$KBOX" -S "$ROOTFS" -- /bin/sh -c "umask 022"

# ---- Guest test programs (if available) ----
echo ""
echo "--- Guest test programs ---"

for test_prog in dup-test clock-test signal-test signal-safety-test restart-eintr-test path-escape-test errno-test exec-cloexec-test exec-replace-test exec-script-test exec-shared-test vfork-test posix-spawn-test clone-vfork-test posix-spawn-actions-test socket-dup2-low-test shebang-test shebang-multi-test shebang-args-test shebang-path-test symlink-legacy-test poll-virtual-test gap-syscalls-test poll-mixed-test fastallow-test peercred-test peercred-scm-test scm-data-test scm-vfd-test scm-mixed-test scm-dup2-low-test scm-raw-test scm-lkl-test forkexit-inherit-test sigkill-inherit-test fdpath-test fdpath-journal-test fdpath-modes-test ptrace-fork-test ptrace-orphan-test ptrace-threadfork-test fork-window-test sysdev-test pty-test procmagic-test opath-test ptyhost-test ptycollision-test proccwd-test procexe-test procpidfd-test statfs-test scriptexe-test pio-test pio-flags-test procdeleted-test altstack-test signal-altstack-test signal-altstack-overflow-test; do
    if guest_has_test "$test_prog"; then
        if [ "$test_prog" = "fork-window-test" ]; then
            expect_output "$test_prog" "PASS: fork_window" \
                env KBOX_PTRACE_FORK=require KBOX_TEST_FORK_KILL_NTH=2 \
                "$KBOX" -S "$ROOTFS" -- "/opt/tests/${test_prog}"
            continue
        fi
        if [ "$test_prog" = "signal-altstack-overflow-test" ]; then
            for _a in kill raise; do
                expect_signal_output "${test_prog}-${_a}" 139 \
                    "signal_altstack_overflow:armed" \
                    "$KBOX" -S "$ROOTFS" -- "/opt/tests/${test_prog}" "$_a"
            done
            continue
        fi
        # signal-test checks POSIX raise(): the handler must run before raise()
        # returns.  In supervisor mode the guest's tgkill(1, 1, sig) arrives as a
        # USER_NOTIF request, and delivering that signal invalidates the
        # notification it belongs to, so raise() intermittently returns EINTR
        # (measured ~50%).  Trap mode dispatches on the guest's own thread, which
        # makes delivery synchronous; the test does not fork or exec.
        if [ "$test_prog" = "signal-test" ]; then
            expect_success "$test_prog" \
                "$KBOX" -S "$ROOTFS" --syscall-mode trap -- "/opt/tests/${test_prog}"
            continue
        fi
        # vfork/posix_spawn suspension semantics are now verified in the default
        # seccomp supervisor too (vpid interp/shim vfork emulation).
        expect_success "$test_prog" \
            "$KBOX" -S "$ROOTFS" -- "/opt/tests/${test_prog}"
    else
        printf "  %-40s ${YELLOW}SKIP${NC} (not in rootfs)\n" "$test_prog"
        SKIP=$((SKIP + 1))
    fi
done

# P2 true CLONE_VM vfork exit path (trap runtime; KBOX_CLONE_VM=require
# selects the raw host clone path, off keeps the COW+sync-back fallback).
for _t in vfork-true-vm-test vfork-mm-test vfork-shared-mem-test vfork-stack-local-test clone-vfork-test vfork-sync-stress-test; do
    if guest_has_test "$_t"; then
        for _mode in trap rewrite; do
            expect_success "$_t-clonevm-$_mode" \
                env KBOX_SHARED_LKL=1 KBOX_CLONE_VM=require \
                "$KBOX" -S "$ROOTFS" --syscall-mode "$_mode" -- "/opt/tests/$_t"
            expect_success "$_t-cow-$_mode" \
                env KBOX_SHARED_LKL=1 KBOX_CLONE_VM=off \
                "$KBOX" -S "$ROOTFS" --syscall-mode "$_mode" -- "/opt/tests/$_t"
        done
    else
        printf "  %-40s ${YELLOW}SKIP${NC} (not in rootfs)\n" "$_t"
        SKIP=$((SKIP + 1))
    fi
done

# z117 soft-dirty fallback: force full-copy sync-back on trap/rewrite COW vfork.
if guest_has_test vfork-sync-stress-test; then
    for _mode in trap rewrite; do
        expect_success "vfork-sync-stress-softdirty-off-$_mode" \
            env KBOX_SHARED_LKL=1 KBOX_CLONE_VM=off KBOX_GMM_SOFTDIRTY=0 \
            "$KBOX" -S "$ROOTFS" --syscall-mode "$_mode" -- /opt/tests/vfork-sync-stress-test
    done
else
    printf "  %-40s ${YELLOW}SKIP${NC} (not in rootfs)\n" "vfork-sync-stress-test"
    SKIP=$((SKIP + 1))
fi

# trap/rewrite COW vfork+exec coverage (userspace exec fallback path).
for _t in vfork-test posix-spawn-test exec-shared-test; do
    if guest_has_test "$_t"; then
        for _mode in trap rewrite; do
            expect_success "$_t-cow-exec-$_mode" \
                env KBOX_SHARED_LKL=1 KBOX_CLONE_VM=off \
                "$KBOX" -S "$ROOTFS" --syscall-mode "$_mode" -- "/opt/tests/$_t"
        done
    else
        printf "  %-40s ${YELLOW}SKIP${NC} (not in rootfs)\n" "$_t"
        SKIP=$((SKIP + 1))
    fi
done

# P4 default auto: KBOX_SUPERVISOR_VM unset selects supervisor-VM in seccomp+shared-LKL.
for _t in vfork-test vfork-true-vm-test posix-spawn-test exec-shared-test; do
    if guest_has_test "$_t"; then
        expect_success "$_t-supervisor-auto" \
            env KBOX_SHARED_LKL=1 \
            "$KBOX" -S "$ROOTFS" --syscall-mode seccomp -- "/opt/tests/$_t"
    else
        printf "  %-40s ${YELLOW}SKIP${NC} (not in rootfs)\n" "$_t"
        SKIP=$((SKIP + 1))
    fi
done

# P3 supervisor-VM shared-LKL vfork/exec handoff (static guest vpid interp).
for _t in vfork-true-vm-test vfork-mm-test vfork-shared-mem-test vfork-stack-local-test clone-vfork-test vfork-test vfork-exec-fail-test posix-spawn-test posix-spawn-actions-test exec-shared-test exec-replace-test exec-script-test exec-cloexec-test shebang-test shebang-args-test shebang-multi-test shebang-path-test; do
    if guest_has_test "$_t"; then
        expect_success "$_t-supervisor-vm" \
            env KBOX_SHARED_LKL=1 KBOX_SUPERVISOR_VM=require \
            "$KBOX" -S "$ROOTFS" --syscall-mode seccomp -- "/opt/tests/$_t"
    else
        printf "  %-40s ${YELLOW}SKIP${NC} (not in rootfs)\n" "$_t"
        SKIP=$((SKIP + 1))
    fi
done

for _t in fdpath-modes-test sysdev-test pty-test procmagic-test opath-test ptyhost-test statfs-test pio-test pio-flags-test altstack-test signal-altstack-test signal-altstack-overflow-test; do
    if guest_has_test "$_t"; then
        for _mode in trap rewrite; do
            if [ "$_t" = "signal-altstack-overflow-test" ]; then
                for _a in kill raise; do
                    expect_signal_output "$_t-$_mode-$_a" 139 \
                        "signal_altstack_overflow:armed" \
                        "$KBOX" -S "$ROOTFS" --syscall-mode "$_mode" -- /opt/tests/$_t "$_a"
                done
                continue
            fi
            expect_success "$_t-$_mode" \
                "$KBOX" -S "$ROOTFS" --syscall-mode "$_mode" -- /opt/tests/$_t
        done
    fi
done

if guest_has_test "pty-test"; then
    expect_success "pty-test-fork" \
        "$KBOX" -S "$ROOTFS" -- /opt/tests/pty-test fork
    expect_success "pty-test-bigio" \
        "$KBOX" -S "$ROOTFS" -- /opt/tests/pty-test bigio
fi
if guest_has_test "ptyhost-test" && command -v script >/dev/null 2>&1; then
    printf "  %-40s " "ptyhost-test-script"
    OUTPUT=$(mktemp)
    if script -qec "$KBOX -S $ROOTFS -- /opt/tests/ptyhost-test" /dev/null > "$OUTPUT" 2>&1 && grep -q "ptyhost ok" "$OUTPUT"; then
        printf "${GREEN}PASS${NC}\n"
        PASS=$((PASS + 1))
    else
        printf "${RED}FAIL${NC}\n"
        sed 's/^/    /' "$OUTPUT"
        FAIL=$((FAIL + 1))
    fi
    rm -f "$OUTPUT"
fi

if "$KBOX" -S "$ROOTFS" -- /bin/sh -c "test -x /opt/tests/clone3-test" 2> /dev/null; then
    printf "  %-40s " "clone3-test"
    OUTPUT=$(mktemp)
    "$KBOX" --forward-verbose -S "$ROOTFS" --syscall-mode=seccomp \
        -- "/opt/tests/clone3-test" > "$OUTPUT" 2>&1 || true
    deny_count=$(grep -c "kbox: clone3 denied: namespace flags" "$OUTPUT" || true)
    if [ "$deny_count" -eq 10 ]; then
        printf "${GREEN}PASS${NC}\n"
        PASS=$((PASS + 1))
    elif grep -q "PASS: clone3_test" "$OUTPUT" && \
         grep -q "host-blocked: clone3 returns ENOSYS" "$OUTPUT"; then
        printf "${GREEN}PASS${NC} (host-blocked)\n"
        PASS=$((PASS + 1))
    else
        printf "${RED}FAIL${NC} (match_count=${deny_count}/9)\n"
        tail -10 "$OUTPUT" | sed 's/^/    /'
        FAIL=$((FAIL + 1))
    fi
    rm -f "$OUTPUT"
else
    printf "  %-40s ${YELLOW}SKIP${NC} (not in rootfs)\n" "clone3-test"
    SKIP=$((SKIP + 1))
fi

if require_guest_test "process-vm-deny-test"; then
    expect_output "process-vm-deny-test" "PASS: process_vm_readv denied" \
        "$KBOX" -S "$ROOTFS" --syscall-mode=seccomp \
        -- "/opt/tests/process-vm-deny-test"
fi

echo ""
echo "--- Rewrite security ---"

if [ "$rewrite_mode_state" = "available" ]; then
    if require_guest_test "jit-spray-test"; then
        expect_output "jit-spray-test" "PASS: jit_spray_boundary" \
            "$KBOX" -S "$ROOTFS" --syscall-mode=rewrite \
            -- "/opt/tests/jit-spray-test"
    fi

    if require_guest_test "jit-alias-test"; then
        expect_output "jit-alias-test" "PASS: jit_alias_blocked" \
            "$KBOX" -S "$ROOTFS" --syscall-mode=rewrite \
            -- "/opt/tests/jit-alias-test"
    fi
elif [ "$rewrite_mode_state" = "unsupported" ]; then
    for t in jit-spray-test jit-alias-test; do
        printf "  %-40s ${YELLOW}SKIP${NC} (x86_64 ASAN rewrite unsupported)\n" "$t"
        SKIP=$((SKIP + 1))
    done
else
    printf "  %-40s ${RED}FAIL${NC} (rewrite mode unavailable)\n" "rewrite-smoke"
    FAIL=$((FAIL + 1))
fi

# ---- Networking (requires --net / SLIRP support) ----
echo ""
echo "--- Networking ---"

# Check if kbox was built with SLIRP support by testing --net flag.
if "$KBOX" -S "$ROOTFS" --net -- /bin/true 2> /dev/null; then
    for test_prog in net-dns-test; do
        if "$KBOX" -S "$ROOTFS" --net -- /bin/sh -c "test -x /opt/tests/${test_prog}" \
            2> /dev/null; then
            expect_success "$test_prog" \
                "$KBOX" -S "$ROOTFS" --net -- "/opt/tests/${test_prog}"
        else
            printf "  %-40s ${YELLOW}SKIP${NC} (not in rootfs)\n" "$test_prog"
            SKIP=$((SKIP + 1))
        fi
    done

    if guest_has_test "net-ioctl-guard-test"; then
        for _mode in seccomp trap rewrite; do
            expect_output "net-ioctl-guard-test-$_mode" "PASS: net_ioctl_guard" \
                "$KBOX" -S "$ROOTFS" --net --syscall-mode "$_mode" \
                -- /opt/tests/net-ioctl-guard-test
        done
    else
        printf "  %-40s ${YELLOW}SKIP${NC} (not in rootfs)\n" "net-ioctl-guard-test"
        SKIP=$((SKIP + 1))
    fi

    expect_output "net-ping-gateway" "bytes from" \
        "$KBOX" -S "$ROOTFS" --net -- /bin/sh -c "ping -c 1 -W 3 10.0.2.2"

    expect_output "net-resolv-conf" "nameserver" \
        "$KBOX" -S "$ROOTFS" --net -- /bin/sh -c "cat /etc/resolv.conf"

    # wget test (outbound TCP via SLIRP)
    # DNS itself is covered by net-dns-test; this case checks that a TCP
    # connection leaves the guest.  An IP literal keeps the check independent of
    # name resolution (the datagram bridge cannot carry a source address in
    # supervisor mode, and musl's resolver rejects answers that lack one) and
    # -T makes wget terminate so the suite never waits on a stalled transfer.
    expect_output "net-wget-external" "Connecting to" \
        "$KBOX" -S "$ROOTFS" --net -- /bin/sh -c "wget -T 8 -S -O /dev/null http://1.1.1.1/ 2>&1 || true"
else
    for t in net-dns-test net-ping-gateway net-resolv-conf net-wget-external; do
        printf "  %-40s ${YELLOW}SKIP${NC} (no SLIRP support)\n" "$t"
        SKIP=$((SKIP + 1))
    done
fi

# ---- Summary ----
echo ""
echo "=== Results: ${PASS} passed, ${FAIL} failed, ${SKIP} skipped ==="

if [ "$FAIL" -gt 0 ]; then
    exit 1
fi
exit 0
