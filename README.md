# kbox-mod

**kbox-mod**는 [kbox](https://github.com/sysprog21/kbox) 원본을 기반으로, root/namespace/ptrace를 쓸 수 없는 제약된 proot VPS(proot sandbox)에서 **rootless Linux 컨테이너 런타임**으로 운용하기 위해 확장한 포크입니다.

원본의 핵심인 "LKL(Linux Kernel Library)을 프로세스 안에 링크해 syscall을 실제 리눅스 커널로 라우팅"하는 구조는 유지하면서, 단일 guest 중심 구조를 **단일 shared-LKL keeper + 다중 client(guest)** 구조로 확장했습니다.

> 원본 문서와 일반 사용법은 [`README.upstream.md`](README.upstream.md)에 보존되어 있습니다.
> 원본 프로젝트: <https://github.com/sysprog21/kbox> (MIT-style license, `LICENSE` 참조)

## 핵심 구조

- **Shared-LKL keeper** — keeper가 LKL을 한 번 부팅하고 keeper-fork로 여러 client 요청을 처리합니다. page cache와 커널 상태를 공유해 client마다 LKL을 새로 부팅하는 비용을 없앱니다.
- **Client별 격리 뷰** — client별 `unshare(CLONE_NEWNS)` 기반 mount namespace와 bind spec을 사용합니다. 네트워크는 boot-time SLIRP netdev pool과 keeper-private custom ioctl(`0x89ff` init_net→client, `0x89fe` client→init_net, `0x89fd` 회수)로 격리합니다.
- **수명주기/복구** — guest exit 시 LKL host task를 retire하고, SIGKILL/crash client의 netdev·slot·helper socket을 회수합니다. isolated slot bitmap을 재사용해 장기 keeper에서 pool 고갈을 막습니다.
- **운영 도구** — `kboxd`(daemon/supervisor), `kboxctl`, `krun` fast path를 제공합니다. worker pool, 프로세스 heartbeat, graceful lifecycle을 명시적 state machine으로 관리합니다.
- **명시적 상태 관리** — 주요 lifecycle 상태를 named enum과 transition helper로 표현하고, atomic 필드에서 파생 가능한 중복 mirror flag는 제거했습니다.

## 원본 kbox와의 주요 차이

| 항목 | 원본 kbox | kbox-mod |
|---|---|---|
| 실행 모델 | 단일 guest 프로세스 중심 | 단일 shared-LKL keeper + keeper-fork 다중 client |
| LKL 인스턴스 | guest/kbox 프로세스마다 하나 | keeper 하나를 공유 |
| bind mount | 고정/단일 경로 중심 | client별 mount namespace + bind spec |
| 네트워크 | 고정 SLIRP/netdev | boot-time netdev pool + per-client/shared netns |
| LKL namespace | 기본 제한 | `NAMESPACES`/`USER_NS`/`NET_NS`/`UTS_NS`/`PID_NS` + userns id_map/netns move 패치 |
| LKL custom ioctl | 없음 | keeper-private netns ABI, guest 직접 호출은 EPERM |
| crash/SIGKILL 복구 | 없음 | slot/netdev 회수, host task retire, helper socket 정리 |
| 운영 도구 | 기본 kbox | `kboxd`, `kboxctl`, `krun`, 테스트 스크립트 |

## 현재 검증 상태 (2026-12-23)

- WSL `make check-unit`: **325/325 passed**
- 제약된 proot VPS 통합 suite: **198 passed, 0 failed, 0 skipped** (auto-default / `KBOX_VPID_DIRECT=0` 양쪽)
- vPID stress: `soak_6000` / `stress_threads8` PASS, `KBOX_VPID_LIMIT=8192` PASS
- release 빌드: kbox 소스 warning 0건 (vendor `minislirp`는 별도 경고 정리)
- production `kboxd`: `ready:true`, worker 1, heartbeat 정상

## 빌드

일반 빌드 옵션과 syscall mode는 [`README.upstream.md`](README.upstream.md)를 참고하세요. shared-LKL/keeper-fork 운용에는 LKL shared library(`liblkl.so`)가 필요합니다.

```sh
make BUILD=release LKL_DIR=/path/to/lkl-shared \
  LDLIBS="-Wl,-rpath,\$ORIGIN -Wl,-rpath,/path/to/lkl-shared \
  -L/path/to/lkl-shared -llkl -lpthread -ldl -lm -lrt" -j4
patchelf --set-rpath '$ORIGIN' kbox
```

단위 테스트:

```sh
make check-unit
```

## 주요 환경 변수

- `KBOX_SHARED_LKL=1`
- `KBOX_SHARED_KEEPER_SERVER=1`
- `KBOX_SHARED_KEEPER_SOCK=<path>`
- `KBOX_NET_POOL=<N>` — boot-time SLIRP netdev pool
- `KBOX_NET_ISOLATED=1` — client별 isolated netns
- `KBOX_NET_SLOT=<slot>` — keeper가 할당한 isolated slot
- `KBOX_SUPERVISOR_WORKERS=<N|auto>` — seccomp supervisor worker 수 (기본 1)
- `KBOX_VPID_DIRECT=0|off` — static musl guest의 rewrite-direct vpid wrapper 비활성화 (기본 활성; `KBOX_VPID=0`은 interp 자체 비활성)
- `KBOX_VPID_LIMIT=<N>` — vPID table 최대 capacity (기본 4096, 최대 65536; `pids.max`가 큰 호스트에서 확장)

## 저장소 구조

- `src/` — kbox runtime, dispatch, LKL wrap, state machine helper
- `tools/kboxd/` — `kboxd`, `kboxctl`, `kbox-agent`, `krun`
- `tests/unit/` — LKL 없이 실행하는 단위 테스트
- `tests/guest/`, `tests/stress/` — guest/stress 테스트 프로그램
- `scripts/`, `mk/` — 빌드·테스트 스크립트와 make 규칙
- `docs/` — 설계·아키텍처 문서

## 남은 한계

- **LKL SMP — 자체 M1 SMP 패치로 제한 지원** — upstream `arch/lkl`은 여전히 `!SMP`이지만 kbox-mod는 Linux 6.18 기반 M1 SMP prototype(약 30개 파일, per-CPU `lkl_cpu`, host-task/resched/IPI/RCU/deadlock 수정 포함)으로 2+ vCPU 부팅을 지원합니다. `KBOX_LKL_SMP=off|auto|require` 및 `KBOX_LKL_NR_CPUS=<N>`으로 제어합니다. 단, full upstream `CONFIG_SMP` 포트는 아니며 1-client 2-thread 실측은 2-vCPU 제약 환경에서 **~1.17–1.26x**로 host placement/shared-LKL contention 영향이 큽니다. production supervisor worker는 1로 유지합니다.
- **true `CLONE_VM` trap/rewrite child exec 제약** — in-process trap/rewrite의 vfork child exec는 ENOTSUP이며 COW+sync-back fallback을 사용합니다. exec-capable 경로는 supervisor-VM(memfd `execveat` handoff)이 담당합니다. raw `clone(CLONE_VM|CLONE_VFORK)`는 지원하지 않습니다.
- **검증 범위** — x86_64에서 실검증했으며 aarch64/riscv는 런타임 검증하지 않았습니다.
- **제약된 proot VPS 경계** — 호스트 user/pid namespace, proc connector, eBPF, cgroup2 쓰기, 일부 ptrace 기능을 쓸 수 없습니다. `PTRACE_SEIZE`가 fallback되면 외부 SIGKILL fork-window 타이밍 한계가 남습니다.
- **커널 5.19 미만** — `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV`가 없어 `NEW_LISTENER`로 fallback하며, supervisor self-signal/`raise` EINTR 한계가 남습니다.
- **vPID 상한** — vPID table 기본 capacity는 4096이며 제약된 proot VPS cgroup `pids.max=4096`과 동일합니다. `KBOX_VPID_LIMIT=<N>`(최대 65536)로 heap-backed table을 확장할 수 있습니다.
- **rewrite-direct vpid 지원 범위** — static x86_64 musl guest의 `fork`/`wait4`/`waitid`/`__restore_sigs` direct wrapper를 지원합니다. static PIE musl 실행은 interp가 guest `AT_BASE`를 0으로 보정해 self-relocation을 허용하며, planner가 fork site를 찾으면 direct로 동작합니다. glibc static(clone/clone3), PIE clone-only, `exec` direct 경로는 기존 SIGSYS trap fallback으로 동작합니다. `KBOX_VPID_DIRECT=0|off`로 전체 direct 경로를 끌 수 있습니다.
- **장기 soak** — 1800초 soak는 통과했지만 1시간 이상 ultra-long soak는 별도 검증 항목입니다.
- **격리 경계** — trap/rewrite는 같은 mm에서 동작하는 in-process 모델이라 적대적 guest의 host mm 변조까지 격리하지 않습니다. 강한 격리는 seccomp supervisor가 담당합니다.
- **통합 전용 검증** — LKL-dependent 경로(MT worker thread loop, shared journal/proc-FD가 활성인 dispatch, net slot recovery ioctl)는 integration suite로 검증하며, unit 테스트는 추출된 pure helper까지만 직접 커버합니다.
- **테스트 환경 flake** — 공유 호스트 부하가 높으면 제약된 proot VPS suite timeout이 간헐 발생할 수 있고(단독 재실행 정상), WSL full suite는 host kernel/network 의존 flake가 있어 제약된 proot VPS suite를 acceptance 기준으로 둡니다.
- **PID 재사용 이론 경로** — SIGKILL로 preexit 없이 종료된 뒤 host PID가 재사용되는 경로는 이론적으로 남아 있습니다. 일반 fork/exit/prune는 pidfd 검증과 cache drop으로 커버합니다.
- **vendor 소스** — `externals/minislirp`는 외부 gitlink이고 로컬 warning 패치는 저장소 커밋에 포함되지 않으므로 재-fetch 시 재적용이 필요합니다.

## 라이선스

원본 kbox와 동일한 MIT-style license를 따릅니다. 원본 저작권 및 라이선스는 `LICENSE`와 [`README.upstream.md`](README.upstream.md)를 참조하세요.
