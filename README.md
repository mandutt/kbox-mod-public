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

## 현재 상태 (z104 기준)

- 커밋: `00004675b644` (`fix: virtualize guest sigaltstack in trap/rewrite runtimes`), README status `00009ce9b147`
- 검증: WSL unit 301/301 + WSL suite **63 passed, 0 failed, 43 skipped** + WSL 격리 net-dns-test 1500회 PASS + WSL seq 1000회 PASS + WSL shared trap/rewrite altstack vfork stack_local=77 + RSS 압박 테스트(256M guest에서 480MB file cache write/sync, OOM 없음) + proot 샌드박스 acceptance suite **131 passed, 0 failed, 0 skipped** + proot 샌드박스 soak NRUN=200/NKILL=100 PASS
- 완료: shared-LKL stack slot 회수·keeper TLS reset (z97), killed isolated guest LKL host task/netns leak 수정 + liblkl export guard (z98), keeper-private netns ioctl guest 차단(EPERM) + LKL capability 가드 + 3-mode 회귀 테스트 (z99), 격리 요청당 동일 `/etc/resolv.conf` 재작성 회피(read-compare skip) (z100), `--net` 미초기화 시 teardown NULL deref 수정 + check-unit ASLR 비활성화 (z101), 비-`--net` 회귀 테스트 2개 + unit ASLR self-reexec + guest `ppoll` 빌드 수정 (z102), vPID 테이블 상한 1024→4096 + 용량 unit test (z103), guest `sigaltstack` 가상화(trap/rewrite thread별 guest 상태, host alt stack 보호, 3모드 테스트) (z104)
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
- true `CLONE_VM` vfork 미구현(COW fork + ELF writable 영역 동기화)
- 외부 SIGKILL fork-window FD 상속 등 일부 엣지 케이스
- proot 기반 제약 환경의 플랫폼 경계(호스트 user/pid namespace, proc connector, eBPF, cgroup2 쓰기, PTRACE_SEIZE 불가)
- WSL `check-unit`은 ASan shadow와 고정 주소 로더 테스트의 충돌을 피하도록 `setarch -R`로 실행하며, WSL suite 기존 `exit=139` 3건은 z101에서 수정됨 (proot 샌드박스 suite 126/0/0 기준 검증)

## 라이선스

원본 kbox와 동일한 MIT-style license를 따릅니다. 원본 저작권 및 라이선스는 `LICENSE`와 [`README.upstream.md`](README.upstream.md)를 참조하세요.
