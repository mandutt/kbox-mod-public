# kbox-mod

**kbox-mod**는 [kbox](https://github.com/sysprog21/kbox) 원본을 기반으로, proot만 제공하는 제약된 환경에서 rootless Linux 컨테이너 런타임으로 운용하기 위해 확장한 포크입니다.

원본의 핵심 아이디어인 "LKL(Linux Kernel Library)을 프로세스 안에 링크해 syscall을 실제 리눅스 커널로 라우팅"은 유지하면서, 단일 guest 중심 구조를 **단일 shared-LKL keeper + 다중 client(guest) 구조**로 확장했습니다.

> 원본 kbox 문서와 사용법은 [`README.upstream.md`](README.upstream.md)에 보존되어 있습니다.
> 원본 프로젝트: <https://github.com/sysprog21/kbox> (MIT-style license, `LICENSE` 참조)

## kbox-mod의 목적

1. **proot 제약 환경에서의 실전 운용**
   - 호스트 root/namespace/ptrace를 쓸 수 없는 환경에서도 LKL 기반 ext4/VFS/procfs/network 제공
   - 반복 부팅·테스트·배포 자동화(kboxd/kboxctl 포함)

2. **단일 LKL 커널을 공유하는 다중 client**
   - keeper가 한 번 LKL을 부팅하고 keeper-fork로 여러 client 요청 처리
   - page cache/커널 상태 공유로 client별 LKL 부팅 비용 제거

3. **client별 격리 뷰**
   - client별 bind mount: `unshare(CLONE_NEWNS)` 기반 mount namespace
   - client별 network 격리: boot-time SLIRP netdev pool + LKL keeper-private custom ioctl(`0x89ff`/`0x89fe`/`0x89fd`)로 client netns에 netdev를 attach/recover (guest ioctl 직접 호출은 EPERM)
   - 동시 네트워크 client와 isolated netns client 병렬 실행

4. **신뢰성/복구**
   - guest exit 시 LKL host task retire
   - keeper kernel-thread stack/timer service/idle wakeup/SLIRP poll 경합 수정
   - SIGKILL/crash client의 netdev/slot 회수, host task retire, helper socket 정리
   - isolated slot bitmap 재사용

## 원본 kbox와의 주요 차이

| 항목 | 원본 kbox | kbox-mod |
|---|---|---|
| 실행 모델 | 단일 guest 프로세스 중심 | 단일 shared-LKL keeper + keeper-fork 다중 client |
| LKL 인스턴스 | guest/kbox 프로세스마다 하나 | keeper 하나 공유 |
| bind mount | 고정/단일 경로 중심 | client별 mount namespace + bind spec 전달 |
| 네트워크 | 고정 SLIRP/netdev 중심 | boot-time netdev pool + per-client isolated netns + shared netns |
| 동시 네트워크 | — | 동시 client 병렬 처리 |
| LKL namespace | 기본 제한 | NAMESPACES/USER_NS/NET_NS/UTS_NS/PID_NS 활성화 및 userns id_map/netns move 패치 |
| LKL custom ioctl | 없음 | keeper-private ABI: `0x89ff` init_net→client netns, `0x89fe` client→init_net, `0x89fd` any-netns→init_net 회수; guest ioctl은 EPERM |
| crash/SIGKILL 복구 | 없음 | slot/netdev 회수, dead host task retire, helper socket close |
| 운영 도구 | 기본 kbox | kboxd(데몬/감시), kboxctl, krun fast path |

## 현재 상태 (z123 기준)

- 커밋: `000084c304b5` (`refactor: add per-process state slots for shared-LKL trap/rewrite`), README status `00001872bfe8`
- 검증: WSL unit **305/305** + WSL bench suite **63 passed, 0 failed, 43 skipped** + WSL full 이미지 suite 총 182케이스(WSL host kernel 차이 `peercred-scm-test` 및 외부 네트워크 flake `net-wget-external` 제외 PASS, proot 샌드박스 6.8은 182/0/0 (supervisor-VM 17케이스 + supervisor-auto 4케이스 포함)) + WSL 격리 net-dns-test 1500회 PASS + WSL seq 1000회 PASS + RSS 압박 테스트(256M guest에서 480MB file cache write/sync, OOM 없음) + proot 샌드박스 acceptance suite **182 passed, 0 failed, 0 skipped** + proot 샌드박스 soak NRUN=200/NKILL=100 PASS + `--net` wget 30/30
- 완료: shared-LKL stack slot 회수·keeper TLS reset (z97), killed isolated guest LKL host task/netns leak 수정 + liblkl export guard (z98), keeper-private netns ioctl guest 차단(EPERM) + LKL capability 가드 + 3-mode 회귀 테스트 (z99), 격리 요청당 동일 `/etc/resolv.conf` 재작성 회피(read-compare skip) (z100), `--net` 미초기화 시 teardown NULL deref 수정 + check-unit ASLR 비활성화 (z101), 비-`--net` 회귀 테스트 2개 + unit ASLR self-reexec + guest `ppoll` 빌드 수정 (z102), vPID 테이블 상한 1024→4096 + 용량 unit test (z103), guest `sigaltstack` 가상화(trap/rewrite thread별 guest 상태, host alt stack 보호, 3모드 테스트) (z104), guest 테스트 musl-first 빌드 + vPID shim/interp/scriptwrap 빌드·rootfs 설치 (z105), guest `SA_ONSTACK` signal handler trampoline/restorer 가상화(guest altstack 실행, `SS_ONSTACK`/EPERM 상태·old sigaction 보존, 3모드 테스트) (z106), 동기 self-signal deferral(trap block+`rt_sigreturn`, rewrite `fs_leave` 지연 전달 + shadow sigmask 적용, `kill`/`raise` 테스트) (z107), 다단 중첩 검증(depth-8 동일/교대 signal `SA_NODEFER` 체인) (z108), guarded altstack overflow 검증(8KB altstack+guard page, kill/raise 재귀 → SIGSEGV 139, 3모드) (z109), default auto ptrace fork 추적(`PTRACE_SEIZE` + `TRACEFORK|TRACEVFORK|TRACECLONE`, `KBOX_PTRACE_FORK=off/auto/require`) + pending-parent early child stop FD table clone fallback + deterministic `fork-window-test` (z110), trap self-signal `kill` current guest thread `tgkill` 전달 및 SLIRP helper thread 생성 전 SIGCHLD block (z110), z118 soft-dirty stress/회귀 테스트: `tests/guest/vfork-sync-stress-test.c`(16MiB map, 3 rounds, cross-page/kernel write, MADV_DONTNEED re-fault, child-created 2MiB mmap) + fallback `KBOX_GMM_SOFTDIRTY=0` + trap/rewrite COW vfork+exec coverage; proot 샌드박스 suite 194/0/0; z117 COW sync-back 최적화: fork child baseline에서 `/proc/self/clear_refs`로 soft-dirty 초기화 후 `/proc/self/pagemap` bit 55 기반 dirty page만 `/proc/self/mem`에 복사; proot 샌드박스 trap COW 5563µs/8.9MB → 173µs/8KB, `KBOX_GMM_SOFTDIRTY=0`/미지원 시 full-copy fallback; WSL unit 305/305, proot 샌드박스 182/0/0·soak PASS (z117); z116 진단/프로파일링: trap/rewrite CLONE_VM child exec ENOTSUP 시 `--syscall-mode seccomp` 안내; `KBOX_GMM_PROFILE=1` COW sync-back 통계(read/loop/copy/copy_bytes/segments); proot 샌드박스 실측 trap COW 5.5ms 중 copy 5.5ms(8MiB writable segment 전체 pwrite). WSL unit 305/305, proot 샌드박스 182/0/0; true CLONE_VM P3/P4 supervisor-VM(static vpid interp): supervisor-owned shared-LKL + seccomp user-notif에서 `KBOX_SUPERVISOR_VM=off|auto|require`(P4 default auto; 조건 미충족 시 off fallback) 활성 시 fixed trampoline page native vfork/clone(vfork), stack-safe exec handoff(`-(KBOX_EXEC_HANDOFF_BASE+fd)` → interp `execveat(fd,"",argv,envp,AT_EMPTY_PATH)`), clone3→raw clone 번역(6.8/6.18), ELF/shebang/interpreter/argv/env/CLOEXEC/POSIX spawn PASS (z114); true CLONE_VM P2(trap+rewrite) raw host clone(CLONE_VM|CLONE_VFORK|SIGCHLD) vfork exit 경로: trap SIGSYS ucontext / rewrite entry-kind frame 캡처(normal/wrapper/pair/replay)+rewrite runtime copy+guest frame snapshot, child slot/runtime/thread state/altstack 격리, `KBOX_CLONE_VM=off|auto|require`(default off), P3 exec는 COW fallback 또는 require ENOTSUP (z112-z113), true CLONE_VM P0/P1 mutable-state 인벤토리 + `kbox_state_slot` pool/alloc/clone/release + trap/rewrite per-process mutable 상태 slot 이동 및 COW fork/vfork child slot clone (z111)
- 참고: 잔여 keeper RSS 증가는 초기 LKL 페이지/버퍼 캐시 워밍업 후 plateau로 확인 (누수 아님)

## 빌드/사용

원본과 동일하게 `Makefile`을 사용하며, shared-LKL/keeper-fork 운용에는 `liblkl.so`가 필요합니다.

- 일반 빌드 옵션과 syscall mode 설명은 [`README.upstream.md`](README.upstream.md) 참고
- 주요 환경 변수:
  - `KBOX_SHARED_LKL=1`
  - `KBOX_SHARED_KEEPER_SERVER=1`
  - `KBOX_SHARED_KEEPER_SOCK=<path>`
  - `KBOX_NET_POOL=<N>` (boot-time SLIRP netdev pool)
  - `KBOX_NET_ISOLATED=1` (client별 isolated netns)
  - `KBOX_NET_SLOT=<slot>` (keeper가 할당한 isolated slot)

## 남은 한계

- LKL SMP 미지원(단일 CPU/BKL 모델, dispatch 직렬화)
- z123 supervisor self-signal/SIGSYS 보호: `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV`(EINVAL 시 NEW_LISTENER fallback)로 응답 전 non-fatal signal 보류 → raise/tkill/tgkill self-signal 무결성; seccomp 모드 guest `sigaction(SIGSYS, SIG_IGN|SIG_DFL)` EPERM으로 vpid TRAP handler 보호; signal-test supervisor 30/30, suite 195/0/0, soak PASS, kboxd pipeline/동시 redirect 정상. z120 kboxd pipeline crash 수정: LKL ERESTART*(512~516) → seccomp USER_NOTIF 응답이 kernel restart_syscall(219)를 유발해 unknown ENOSYS가 agent poll을 죽이던 문제; `build_response()` ERESTART*→EINTR + `__NR_restart_syscall` fallback EINTR; `restart-eintr-test` 추가; kboxd pipeline/동시 redirect 정상(kbox_restarts=0), suite 195/0/0, soak PASS. z119 thread-filter audit: shared-LKL에서 guest는 filtered 단일 thread, keeper/guard는 별도 프로세스로 unfiltered; non-shared trap/rewrite는 같은 mm에 runtime-less LKL helper threads 포함. trap/rewrite는 in-process 모델상 적대적 guest의 host mm 변조까지 격리하지 않으며 강한 격리는 seccomp supervisor가 담당. `KBOX_TSYNC=1`은 helper thread에도 filter를 씌우지만 runtime-less SIGSYS handler가 host_syscall로 처리하므로 근본 해결책은 아니다.
- true `CLONE_VM` P2(trap/rewrite)는 vfork exit까지 구현했으나 in-process runtime의 vfork child exec는 ENOTSUP(COW+sync-back fallback 유지). P3/P4에서 exec-capable shared-LKL은 supervisor-VM(memfd execveat handoff, default auto)로 지원한다. trap/rewrite `KBOX_CLONE_VM` default는 off이며 exit-only `auto|require` opt-in이다.
- guest `SA_ONSTACK` 신호 핸들러는 z106/z107 trampoline/restorer 가상화로 guest altstack에서 실행됨. 비동기 신호와 dispatch 중 동기 self-signal(trap: block+`rt_sigreturn` defer, rewrite: `fs_leave` deferred 전달 + shadow sigmask) 모두 guest stack/FS에서 guest handler가 실행됨(z108 depth-8 동일/교대 signal 중첩 검증, x86_64 trampoline)
- 외부 SIGKILL fork-window FD 상속은 default auto ptrace + pending-parent early child stop fallback으로 보강됨(z110). 단, 상위 tracer/권한 문제로 `PTRACE_SEIZE`가 불가능해 legacy fork-watch로 fallback된 환경에서는 종전 타이밍 한계가 남음
- proot 샌드박스/플랫폼 경계(호스트 user/pid namespace, proc connector, eBPF, cgroup2 쓰기, PTRACE_SEIZE 불가)
- WSL full 테스트 이미지는 musl 게스트 테스트 + `libkbox_vpid.so`/`libkbox_vpid_interp`/`libkbox_scriptwrap` 주입 후 총 182케이스이며, WSL 실행에서는 `peercred-scm-test`(WSL2 6.18 host kernel 차이, proot 샌드박스 6.8 PASS)와 외부 네트워크 의존 `net-wget-external` flake가 남음(proot 샌드박스는 182/0/0). WSL `check-unit`은 `setarch -R`/self-reexec로 ASan ASLR 충돌을 피함

## 라이선스

원본 kbox와 동일한 MIT-style license를 따릅니다. 원본 저작권 및 라이선스는 `LICENSE`와 [`README.upstream.md`](README.upstream.md)를 참조하세요.
