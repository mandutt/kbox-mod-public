# kbox-mod

**kbox-mod**는 [kbox](https://github.com/sysprog21/kbox) 원본을 기반으로, proot만 제공하는 제약된 VPS(proot sandbox)에서 **실제 서비스용 rootless Linux 컨테이너 런타임**으로 운용하기 위해 확장한 포크입니다.

원본의 핵심 아이디어인 "LKL(Linux Kernel Library)을 프로세스 안에 링크해 syscall을 실제 리눅스 커널로 라우팅"은 그대로 유지하면서, 단일 guest 중심의 구조를 **단일 shared-LKL keeper + 다중 client(guest) 구조**로 확장했습니다.

> 원본 kbox 문서와 사용법은 [`README.upstream.md`](README.upstream.md)에 보존되어 있습니다.
> 원본 프로젝트: <https://github.com/sysprog21/kbox> (MIT-style license, `LICENSE` 참조)

## kbox-mod의 목적

1. **proot sandbox/proot 환경에서의 실전 운용**
   - 호스트에서 root/namespace/ptrace를 쓸 수 없는 proot 컨테이너 안에서도 kbox가 LKL 기반 ext4/VFS/procfs/network를 제공하도록 함
   - proot sandbox에서의 반복 부팅·테스트·배포를 자동화(kboxd/kboxctl 포함)

2. **단일 LKL 커널을 공유하는 다중 client**
   - keeper가 한 번 LKL을 부팅하고, 여러 client 요청을 keeper-fork로 처리
   - page cache/커널 상태를 공유해 client마다 별도 LKL을 부팅하는 비용을 제거

3. **client별 격리 뷰**
   - client별 bind mount: `unshare(CLONE_NEWNS)` 기반 per-client mount namespace
   - client별 network 격리: boot-time SLIRP netdev pool + LKL keeper-private custom ioctl(`0x89ff`/`0x89fe`/`0x89fd`)로 client netns에 netdev를 attach/recover (guest ioctl 직접 호출은 EPERM)
   - 동시 네트워크 client와 isolated netns client를 병렬 실행

4. **신뢰성/복구**
   - guest exit 시 LKL host task retire
   - keeper kernel-thread stack 공유 문제, timer service, idle wakeup, SLIRP/poll 경합 수정
   - SIGKILL/crash client의 netdev/slot 회수, host task retire, helper socket 정리
   - isolated slot bitmap 재사용으로 장기 keeper에서 pool 고갈 방지

## 원본 kbox와의 주요 차이

| 항목 | 원본 kbox | kbox-mod |
|---|---|---|
| 실행 모델 | 단일 guest 프로세스 중심 | **단일 shared-LKL keeper + keeper-fork 다중 client** |
| LKL 인스턴스 | guest/kbox 프로세스마다 하나 | keeper 하나를 공유 (page cache/커널 상태 공유) |
| 다중 client | 제한적 | keeper-fork 요청 처리, client별 guest 실행 |
| bind mount | 고정/단일 경로 중심 | client별 mount namespace + bind spec 전달 |
| 네트워크 | 고정 SLIRP/netdev 중심 | **boot-time netdev pool + per-client isolated netns + shared netns** |
| 동시 네트워크 | — | 동시 client 병렬 처리 (z93~z96) |
| LKL namespace | 기본 제한 | `NAMESPACES`/`USER_NS`/`NET_NS`/`UTS_NS`/`PID_NS` 활성화 및 userns id_map/netns move 패치 |
| LKL custom ioctl | 없음 | keeper-private ABI: `0x89ff` init_net→client netns, `0x89fe` client→init_net, `0x89fd` any-netns→init_net 회수; guest ioctl은 EPERM |
| crash/SIGKILL 복구 | 없음 | slot/netdev 회수, dead host task retire, helper socket close |
| 운영 도구 | 기본 kbox | `kboxd`(데몬/감시), `kboxctl`, `krun` fast path, proot sandbox 테스트 스크립트 포함 |
| 검증 | WSL/단위 테스트 중심 | WSL unit/integration + **proot sandbox suite 195/0/0** 검증 |

## 현재 상태 (z125 기준)

- 로컬 커밋: `00004c91d441` (`fix: report single LKL CPU in affinity syscalls`)
- proot sandbox 배포:
  - kbox sha256 `7b4271836f846a7d7f3cbfcbec27a0b6f3287b90d485f472bd768fb247eb029f`
  - liblkl sha256 `4d21436dd23ecb1ea6b993ed370144e2593ed0cb56668443cd60ce56aaa6e051`
  - proot sandbox suite **198 passed, 0 failed, 0 skipped** (z120 restart/EINTR + z121/z123 signal supervisor + z125 affinity 포함)
- 검증 완료:
  - shared-LKL stack slot 회수 + keeper TLS reset (z97)
  - killed isolated guest LKL host task/netns leak 수정 + liblkl export guard (z98)
  - keeper-private netns ioctl guest 차단(EPERM) + LKL capability 가드 + 회귀 테스트 (z99)
  - 격리 요청당 동일 `/etc/resolv.conf` 재작성 회피(read-compare skip) (z100)
  - `--net` 미초기화 시 fd table teardown NULL deref 수정(WSL suite 3개 exit=139 해소) + check-unit ASLR 비활성화 (z101)
  - proot sandbox 비-`--net` 회귀 테스트 2개(`teardown-nonet-redirect`, `exec-cloexec-test-nonet`), unit ASLR self-reexec, guest `ppoll` 빌드 수정 (z102)
  - vPID 테이블 상한 1024→4096 + 용량 unit test (z103)
  - guest `sigaltstack` 가상화(trap/rewrite thread별 guest 상태, host alt stack 보호, 검증 테스트 3모드) (z104)
  - guest 테스트 musl-first 빌드 + `libkbox_vpid.so`/`libkbox_vpid_interp`/`libkbox_scriptwrap` 빌드·rootfs 설치(z105)
  - guest `SA_ONSTACK` signal handler trampoline/restorer 가상화: trap/rewrite에서 guest altstack 실행, `SS_ONSTACK`/EPERM 상태·old sigaction 보존(z106)
  - 동기 self-signal 중첩 개선: trap은 signal block+`rt_sigreturn` defer, rewrite는 `fs_leave` 지연 전달 + shadow sigmask 적용으로 `kill`/`raise`(tgkill) SA_ONSTACK handler도 guest stack/FS에서 실행(z107)
  - 다단 중첩 검증: depth-8 `SA_NODEFER` 동일 signal(`kill`/`raise`) 체인 + SIGUSR1/SIGUSR2 교대 체인에서 모든 depth의 guest altstack 범위/`SS_ONSTACK`/EPERM/siginfo/old sigaction 확인(z108)
  - altstack overflow 검증: 8KB guarded guest altstack + 2KB handler local로 `kill`/`raise` 자기신호를 재귀시켜 프로세스가 결정적으로 SIGSEGV(139) 종료하는지 확인(z109, 기본/trap/rewrite 6케이스)
  - 외부 SIGKILL fork-window 강화: default auto ptrace(`PTRACE_SEIZE` + `TRACEFORK|TRACEVFORK|TRACECLONE`, `KBOX_PTRACE_FORK=off/auto/require`) + 위임 fork notification pending-parent 테이블 + early child stop FD table clone fallback. 외부 SIGKILL이 fork parent를 event 처리 전에 죽여도(child initial stop은 도착) FD 상속 보장. deterministic `fork-window-test`(proot sandbox PASS). `KBOX_TEST_FORK_KILL_NTH`는 테스트 전용 hook(z110)
  - trap self-signal `kill`을 process-directed host `kill(pid)` 대신 current guest thread `tgkill`로 전달해 kbox SLIRP/LKL helper thread가 신호를 흡수하던 중첩 신호 flake 수정. SIGCHLD를 helper thread 생성 전에 전역 block해 signalfd가 모든 ptrace stop을 받도록 수정(z110)
  - true CLONE_VM P3 supervisor-VM(static vpid interp): supervisor 소유 shared-LKL + seccomp user-notif 구조에서 `KBOX_SUPERVISOR_VM=off|auto|require`(P4 default auto in seccomp+shared-LKL) 활성 시 고정 trampoline page로 native vfork/clone(vfork) 실행. vfork child exec는 shared parent stack을 건드리지 않는 stack-safe handoff(`-(KBOX_EXEC_HANDOFF_BASE+fd)` 토큰 → interp가 `execveat(fd,"",argv,envp,AT_EMPTY_PATH)` 재시도, supervisor CONTINUE)로 처리. static/dynamic ELF/shebang/interpreter/argv/env/CLOEXEC/FD/exec-failure PASS, clone3 vfork는 raw clone으로 번역해 6.8/6.18 모두 PASS, host env `off|auto|require` 검증/fallback 추가. WSL/proot sandbox supervisor-VM 17케이스 PASS, proot sandbox 178/0/0 · soak PASS(z114); P4: `KBOX_SUPERVISOR_VM` default auto(seccomp+shared-LKL), `KBOX_CLONE_VM` default off 유지(측정 trap true 12x/rewrite 41x 빠르나 in-process exec ENOTSUP), proot sandbox suite 182/0/0(z115)
  - z125 sched_getaffinity/sched_setaffinity를 LKL 1-CPU topology에 맞춰 CPU0만 보고/허용(`nproc` 1); WSL 3모드+shared PASS, proot sandbox suite 198/0/0, guest user-space CPU 병렬과 LKL kernel syscall 직렬화 성능 실측(`kbox_phase1_z125_affinity_bench_20261220.md`)
  - z123 supervisor self-signal/SIGSYS 보호: `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV`(fallback NEW_LISTENER, pre-5.19 EINVAL)로 supervisor 응답 전 non-fatal signal 보류 → `raise`/tkill/tgkill self-signal이 USER_NOTIF를 깨지 않음; z121에서 seccomp 모드 guest의 `sigaction(SIGSYS, SIG_IGN|SIG_DFL)`을 EPERM으로 막아 vpid TRAP handler 보호. proot sandbox signal-test supervisor 30/30 PASS, suite 195/0/0, soak PASS, kboxd pipeline/동시 redirect 정상(kbox_restarts=0)
  - z120 kboxd pipeline crash 수정: LKL ERESTART*(512~516) → seccomp USER_NOTIF 응답이 kernel restart_syscall(219)를 유발해 unknown ENOSYS가 agent poll을 죽이던 문제; `build_response()` ERESTART*→EINTR + `__NR_restart_syscall` fallback EINTR; `restart-eintr-test` 추가; proot sandbox kboxd pipeline 20/20·동시 redirect 5job 정상(kbox_restarts=0), suite 195/0/0, soak PASS
  - z118 soft-dirty stress/회귀 테스트: `tests/guest/vfork-sync-stress-test.c`(16MiB map, 3 rounds, cross-page write, pipe kernel write, MADV_DONTNEED re-fault, child-created 2MiB mmap, heap/untouched 보존) + fallback `KBOX_GMM_SOFTDIRTY=0` + trap/rewrite COW vfork+exec(vfork-test/posix-spawn-test/exec-shared-test) suite 추가; proot sandbox suite 194/0/0, WSL targeted PASS
  - z117 COW sync-back 최적화: fork child baseline에서 `/proc/self/clear_refs`로 soft-dirty 초기화 후 `/proc/self/pagemap` bit 55 기반으로 dirty page만 `/proc/self/mem`에 복사. proot sandbox trap COW 5563µs/8.9MB → 173µs/8KB(약 20~50x), `KBOX_GMM_SOFTDIRTY=0`/미지원 시 full-copy fallback. WSL unit 305/305, proot sandbox suite 182/0/0(z117)
  - z116 진단/프로파일링: trap/rewrite CLONE_VM child exec ENOTSUP 시 `--syscall-mode seccomp` 안내 메시지; `KBOX_GMM_PROFILE=1` COW sync-back 단계별 통계(read/loop/copy/copy_bytes/segments). proot sandbox 실측 trap COW 5.5ms 중 copy_us≈5.5ms, 8MiB writable segment 전체를 pwrite하는 것이 주 원인(soft-dirty dirty-page 최적화 후보). WSL unit 305/305, proot sandbox suite 182/0/0
  - true CLONE_VM P2(trap+rewrite): raw host clone(CLONE_VM|CLONE_VFORK|SIGCHLD) bootstrap으로 vfork child exit 경로 구현. trap은 SIGSYS ucontext, rewrite는 entry kind별 frame 캡처(normal/wrapper/pair/replay)와 rewrite runtime copy/guest frame snapshot 사용. child slot/runtime/thread state/altstack 격리, `KBOX_CLONE_VM=off|auto|require`(default off) 제어. trap/rewrite vfork true/COW 20케이스 + extra vfork 24케이스 PASS, proot sandbox 30/30 반복 PASS(z113); P3 exec는 COW fallback 또는 require ENOTSUP
  - true CLONE_VM P0/P1: mutable state 인벤토리(`DESIGN_true-clone-vm_p0_inventory_20261220.md`) + `kbox_state_slot` pool/alloc/clone/release API + unit tests. trap/rewrite per-process mutable 상태(gate, runtime 포인터, guest sigaction wrapper, fallback altstack, vfork sync/frame state, path seq)를 slot으로 이동하고 COW fork/vfork child reset에서 parent slot clone(z111)
  - WSL unit **305/305**, WSL bench suite **63 passed, 0 failed, 43 skipped**; WSL full 이미지 suite는 host kernel/net 환경 flake(`peercred-scm-test`, WSL 외부 네트워크 `net-wget-external`) 제외하고 PASS(최근 실측 160/1, 남은 1건 peercred-scm), proot sandbox 6.8은 161/0/0. 격리 net-dns-test 1500회 PASS, WSL seq 1000회 PASS
  - RSS 압박 테스트: 256M guest에서 480MB 파일 쓰기/동기화 전부 성공, `Cached` ~236MB plateau, OOM 없음(자동 vmscan 회수 확인)
  - proot sandbox suite **182/0/0**, proot sandbox soak NRUN=200/NKILL=100 RESULT PASS(z115 포함), 이전 proot sandbox mixed soak NRUN=500/NKILL=300, 장기 soak NRUN=200/NKILL=1000 RESULT PASS
  - 잔여 RSS 증가는 750~1000요청 부근 plateau로 확인(누수 아님, `kbox_phase1_rss_drift_plateau_20261220.md`)
- LKL 패치 아카이브: `kbox-review/kbox-lkl-shared-concurrency-z99.patch`
- 상세 설계/검증 문서: `kbox-review/`의 z97~z115 보고서, `DESIGN_auto-ptrace-fork-events_20261220.md`, `DESIGN_true-clone-vm_20261220.md`, `DESIGN_true-clone-vm_p0_inventory_20261220.md`, `DESIGN_true-clone-vm_p3_supervisor_handoff_20261220.md`, `DESIGN_guest-netns-ioctl-guard_20261220.md`, `kbox_phase1_rss_drift_plateau_20261220.md` 및 `HANDOFF_20261219_shared_lkl_concurrency.md` (z96 이하 historical)

## 빌드/사용

원본과 동일하게 `Makefile`을 사용하되, shared-LKL/keeper-fork 및 proot sandbox 배포는 LKL shared library(`liblkl.so`)가 필요합니다.

- 일반 빌드 옵션과 syscall mode 설명은 [`README.upstream.md`](README.upstream.md) 참고
- proot sandbox 배포/실행 예: `tools/kboxd/` 및 `kbox-review/`의 proot sandbox 운용 보고서 참고
- 주요 환경 변수:
  - `KBOX_SHARED_LKL=1`
  - `KBOX_SHARED_KEEPER_SERVER=1`
  - `KBOX_SHARED_KEEPER_SOCK=<path>`
  - `KBOX_NET_POOL=<N>` (boot-time SLIRP netdev pool)
  - `KBOX_NET_ISOLATED=1` (client별 isolated netns)
  - `KBOX_NET_SLOT=<slot>` (keeper가 할당한 isolated slot)

## 남은 한계

- LKL SMP 미지원(단일 CPU/BKL 모델, dispatch 직렬화)
- z119 thread-filter audit: shared-LKL에서 guest는 filtered 단일 thread, keeper/guard는 별도 프로세스로 unfiltered; non-shared trap/rewrite는 같은 mm에 runtime-less LKL helper threads 포함. trap/rewrite는 in-process 모델상 적대적 guest의 host mm 변조까지 격리하지 않으며 강한 격리는 seccomp supervisor가 담당. `KBOX_TSYNC=1`은 helper thread에도 filter를 씌우지만 runtime-less SIGSYS handler가 host_syscall로 처리하므로 근본 해결책은 아니다.
- true `CLONE_VM` P2(trap/rewrite)는 vfork exit까지 구현했으나 in-process runtime의 vfork child exec는 ENOTSUP(COW+sync-back fallback 유지). P3/P4에서 exec-capable shared-LKL은 supervisor-VM(memfd execveat handoff, default auto)로 지원한다. trap/rewrite `KBOX_CLONE_VM` default는 off이며 exit-only `auto|require` opt-in이다.
- guest `SA_ONSTACK` 신호 핸들러는 z106/z107 trampoline/restorer 가상화로 guest altstack에서 실행됨. 비동기 신호와 dispatch 중 동기 self-signal(trap: block+`rt_sigreturn` defer, rewrite: `fs_leave` deferred 전달 + shadow sigmask) 모두 guest stack/FS에서 guest handler가 실행됨(z108 depth-8 동일/교대 signal 중첩 검증, x86_64 trampoline)
- 외부 SIGKILL fork-window FD 상속은 default auto ptrace + pending-parent early child stop fallback으로 보강됨(z110). 단, 상위 tracer/권한 문제로 `PTRACE_SEIZE`가 불가능해 legacy fork-watch로 fallback된 환경에서는 종전 타이밍 한계가 남음
- proot sandbox/proot 플랫폼 경계(호스트 user/pid namespace, proc connector, eBPF, cgroup2 쓰기, PTRACE_SEIZE 불가)
- WSL full 이미지/suite는 proot sandbox acceptance와 별도이며 최신 195케이스와 동기화되지 않을 수 있음. WSL `check-unit`은 305/305, WSL full 실행에서는 `peercred-scm-test`(WSL2 6.18 host kernel 차이, proot sandbox 6.8 PASS)와 외부 네트워크 의존 `net-wget-external` flake가 남음. proot sandbox suite **195/0/0**이 acceptance 기준
- 커널 5.19 미만은 `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV`가 없어 `NEW_LISTENER`로 fallback되며, 그 환경에서는 supervisor self-signal/`raise` EINTR 한계가 남음 (proot sandbox 6.12/WSL 6.18은 flag 지원)
- LKL SMP는 upstream 6.18 `arch/lkl`에서 미지원(`config LKL depends on !SMP`; SMP spinlock/percpu/IPI/RCU 훅 없음). 2017년 4.x 프로토타입은 미병합이며 IPI/`lkl_cpu_get()` 데드락 등 미해결. 강제 `CONFIG_SMP=y` 빌드는 `asm/spinlock_types.h` 부재로 prepare0에서 실패함(재검토 보고서 `kbox-review/kbox_phase1_lkl_smp_reassessment_20261220.md`). SMP 포팅은 arch/lkl 전면 작업으로 별도 프로젝트급이며, 현재는 단일 CPU LKL + blocking 시 CPU 토큰 양보로 운용
- vPID table 상한은 4096이며 proot sandbox cgroup `pids.max=4096`과 동일한 범위 (초과 시 vpid 할당 실패)

## 라이선스

원본 kbox와 동일한 MIT-style license를 따릅니다. 원본 저작권 및 라이선스는 `LICENSE`와 [`README.upstream.md`](README.upstream.md)를 참조하세요.
