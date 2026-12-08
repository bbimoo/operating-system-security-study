# 운영체제 보안 — Kernel and Exceptions (커널과 예외)

## 범위

- OS_Se_2026_Kernel_Exceptions.pdf (p.1~33)
- OS와 커널의 개념, User/Kernel 모드(이중 모드 운영), 특권 수준(x86 protection ring), 예외(Exception) 3종 — **Trap(시스템 콜) · Fault · Interrupt**, 모드 전환과 예외 처리, read() 시스템 콜 호출 11단계


## 학습 내용

### 1. OS와 커널 (p.4~9) ★

#### 1-1. 운영체제란?

> **OS** : 컴퓨터 **하드웨어 자원을 관리**하고, 프로그램에 **공통 서비스를 제공**하는 시스템 소프트웨어

- 핵심 역할 : **허용해도 되는 요청과 안 되는 요청을 구분**하는 것 → 보안의 출발점.
- OS는 HW와 (사용자·앱) 사이의 **인터페이스**를 제공.

| 구성 | 내용 |
|---|---|
| **Kernel** | HW를 직접 제어, 핵심 특권 기능 구현 |
| **Utilities** | Shell(명령 해석기), 명령어·도구 |

#### 1-2. 핵심 개념

| 용어 | 정의 |
|---|---|
| **Process** | 프로그램의 **실행** — 가상 주소 공간 + 하나 이상의 스레드 + OS 커널 상태 |
| **Virtual address space** | 명령·데이터·코드를 주소 지정하는 이름 공간(실행 문맥) |
| **Kernel** | HW를 **직접 제어**하고 핵심 특권 OS 기능을 구현하는 소프트웨어 |

- 현대 HW는 커널이 **신뢰할 수 없는 사용자 코드로부터 자신을 보호**하는 기능을 제공함.
- 커널 코드·데이터는 untrusted 프로세스로부터 **보호**됨.

### 2. 커널이란? (p.11) ★

> **Kernel** : 시스템의 **모든 것을 완전히 제어**하는 OS의 중심 요소

| 특징 | 내용 |
|---|---|
| **Memory-resident** | 커널 코드는 **별도의 보호된 메모리 영역**에 상주(응용 프로그램이 접근 불가). 메인 메모리에 로드되어 계속 남음 |
| 담당하는 핵심 기능 | **CPU 스케줄링, 문맥 교환, IPC**, **메모리 관리**, **예외 처리기(인터럽트 처리기)** |
| 전제 | CPU·OS가 **이중 모드(dual-mode)** 를 지원 — user mode & kernel mode |

### 3. User mode vs Kernel mode (이중 모드 운영) (p.12~18) ★★

> **CPU mode** : CPU 코어가 **사용자 프로그램**을 실행 중인지, **보호된 커널**을 실행 중인지를 나타내는 상태 레지스터의 필드

| 모드 | 별칭 | 할 수 있는 것 |
|---|---|---|
| **User mode** | — | 제한된 작업만. HW가 할 수 있는 일을 **제약** |
| **Kernel mode** | system/supervisor/privileged mode | HW에 **완전한 접근**, 특권 명령어 실행 |

- 일부 명령어·레지스터 접근은 **kernel mode에서만** 합법.
- 이중 모드의 목적 : **버그 있거나 악의적인 프로그램이 나쁜 짓을 하는 것을 막음**.

#### 3-1. 특권 수준 — x86 Protection Ring (p.13)

| 레벨(CPL) | 의미 |
|---|---|
| **Ring 0** | 가장 높은 특권 = **kernel mode** |
| Ring 1, 2 | 중간 (리눅스는 **사용 안 함**) |
| **Ring 3** | 가장 낮은 특권 = **user mode** |

- x86은 **CS 세그먼트 레지스터의 하위 2비트**(CPL, Current Privilege Level)로 모드를 구분.
- 2개 비트 → 4가지 레벨(00=커널 … 11=사용자).

#### 3-2. 커널 모드의 특권 (p.16)

| 특권 | 예 |
|---|---|
| **특권 명령어** | 인터럽트 비활성화/활성화, 메모리 매핑 변경 (사용자 앱은 금지) |
| **특권 메모리·I/O 접근** | 커널 모드에서만 접근 가능한 특별 영역 |
| **핵심 자료구조** | **IVT(인터럽트 벡터 테이블), 페이지 테이블** 등 |
| **별도 스택·레지스터** | user stack ↔ kernel stack 분리 (MIPS는 shadow register로 오버헤드 감소) |

- **중요** : 모드 전환은 오직 **머신 예외 이벤트(trap, fault, interrupt)** 로만 kernel mode로 들어감 → 부팅 시 등록된 **신뢰된 처리기(handler)** 로 제어가 넘어감.
- 그래서 **커널 프로그램만이** 커널 모드에서 어떤 코드가 돌지 결정함.
- 커널 handler는 이벤트 당시의 **사용자 레지스터 값을 읽고 수정**한 뒤, (선택적으로) user mode로 복귀할 수 있음.

### 4. 커널 진입 = 예외 (Exceptions) (p.19~21) ★★★

> **커널로의 모든 진입은 trap, fault, interrupt의 결과임.** 코어가 kernel mode로 전환되고, 제어가 handler로 넘어감.

```text
             syscall   trap / return
user ───────────────────────────────▶ kernel
             fault     / return        (handler가 코어 레지스터 문맥을 읽어
             interrupt / return          예외 상세를 파악, 다른 커널 루틴 호출 가능)
```

| 진입 경로 | 다루는 일 |
|---|---|
| **syscall (trap)** | 파일, 프로세스 fork/exit/wait, 파이프, binder IPC, 스레드 지원 등 |
| **fault** | 가상 메모리 관리 (page fault 등) |
| **interrupt** | I/O 완료, 타이머 틱 |

### 5. 예외 3종 분류: Trap / Fault / Interrupt (p.20) ★★★

두 축으로 분류함 : **동기/비동기** × **의도/비의도**.

| | **의도적 (매번 발생)** | **비의도적 (상황에 따라)** |
|---|---|---|
| **동기 (synchronous)**<br>명령어가 유발 | **trap: 시스템 콜**<br>`open, close, read, write, fork, exec, exit, wait, kill` | **fault**<br>잘못되거나 보호된 주소/opcode, **page fault**, overflow |
| **비동기 (asynchronous)**<br>다른 이벤트가 유발 | "software interrupt"<br>(나중에 전달되도록 SW가 요청) | **interrupt**<br>외부 이벤트: I/O 완료, **clock tick**, power fail |

| 예 | 분류 |
|---|---|
| `fork()` | trap (시스템 콜) |
| Divide by zero | fault |
| Page fault | fault |
| Timer interrupt | interrupt (H/W) |

- **동기(synchronous)** : 특정 **명령어 실행**이 원인이라 실행 지점과 동기화됨.
- **비동기(asynchronous)** : 명령어와 무관한 **외부 이벤트**가 원인.

### 6. 시스템 콜 (System Calls) (p.22~25) ★★

> **System call** : 실행 중인 프로그램과 OS 사이의 **인터페이스**. 호출 시 OS로 **점프**하면서 동시에 **HW 특권 수준을 올림**.

| 특징 | 내용 |
|---|---|
| 역할 | user mode 앱이 **커널 모드 코드를 호출하는 통제된 방법** |
| 구조 | OS로의 **구조화된 진입점** (주로 I/O·서비스 요청) |
| 모드 | 호출되면 **kernel mode로 전환** |
| 예 | `ioctl(), mknod(), mount(), fork(), execve(), wait(), exit(), kill(), chmod()` |

#### 6-1. 파라미터 전달 3가지 방법 (p.24)

> 예: `ssize_t read(int fd, void *buf, size_t count);`

1. **레지스터**에 파라미터 전달
2. 파라미터를 메모리 **테이블**에 저장하고, 그 **주소를 레지스터**로 전달
3. 프로그램이 **스택에 push**, OS가 **pop**

| 아키텍처 | 문법 |
|---|---|
| **x86** | `INT 0x80` (0~255), 인자는 **EAX** 또는 스택 |
| **MIPS** | `syscall`, 정해진 레지스터에 인자 배치 |

#### 6-2. Windows ↔ Unix 시스템 콜 대응 (p.25)

| 분류 | Windows | Unix |
|---|---|---|
| 프로세스 제어 | CreateProcess / ExitProcess / WaitForSingleObject | `fork` / `exit` / `wait` |
| 파일 관리 | CreateFile / ReadFile / WriteFile / CloseHandle | `open` / `read` / `write` / `close` |
| 통신 | CreatePipe / CreateFileMapping / MapViewOfFile | `pipe` / `shm_open` / `mmap` |
| **보호(Protection)** | SetFileSecurity / … | **`chmod` / `umask` / `chown`** |

- I/O 시스템 콜 : 프로세스마다 **I/O 채널 테이블**, 각 항목이 파일·소켓·장치·파이프를 기술 → 인덱스가 **file descriptor** → I/O 인터페이스 통일.

### 7. 예외 처리 과정 (p.26~27) ★

HW가 예외 발생 시 하는 일 :

| 단계 | 동작 |
|---|---|
| 1 | 프로세스를 복원할 수 있도록 **상태 저장** (현재/문제 명령어의 **PC(IP)** 저장) |
| 2 | 적절한 **handler 루틴 호출** → 원인 파악·처리 (상태 추가 저장 가능) |
| 3 | 상태 복원 후 **복귀** (복구 불가능하면 프로그램 **종료**) |

**오류 탐지·처리(Fault Handling)** (p.27)
- 사용자 프로그램이 **불법 명령어(특권·존재하지 않는 명령어)** 실행이나 **금지된 메모리 접근**을 시도 → **software interrupt** 발생 → interrupt handler가 trap.
- 제어가 OS로 넘어가 **에러 메시지** 출력, 필요시 **core 파일로 덤프** 후 해당 프로그램 **종료**.

### 8. Limited Direct Execution (p.30) ★★

> 어떤 머신 예외든 **등록된(신뢰된) 커널 handler**(보호된 CPU 모드)로 제어를 넘김.

```text
user   [⚡boot]  [▼syscall trap]        [💥fault]       [💥fault]
mode  ──┬───────────┬────────┬────────────┬──────┬─────────┬──
        │u-start    │        │u-return    │      │u-return │
        ▼           ▼        ▲            ▼      ▲         ▼
kernel ┌──────────────────────────────────────────────────────┐
mode   │  kernel "top half"                                    │
       │  kernel "bottom half" (interrupt handlers) ← clock interrupt
       └──────────────────────────────────────────────────────┘
```

| 용어 | 의미 |
|---|---|
| **top half** | 시스템 콜·fault 처리 (프로세스 문맥에서) |
| **bottom half** | 인터럽트 처리기 (clock interrupt 등) |
| 복귀 | 커널 handler가 **CPU 레지스터 문맥을 조작**해 원하는 사용자 문맥으로 복귀 |

- "Limited direct execution" = 사용자 코드는 CPU에서 **직접 실행**하되, 중요한 순간(예외)에만 커널이 **개입**해 제어 — 성능과 보호의 균형.

### 9. read() 시스템 콜 호출 11단계 (p.33) ★★

> 예: `count = read(fd, buffer, nbytes);`

| 단계 | 동작 | 공간 |
|---|---|---|
| 1~3 | 파라미터 **push** (역순: nbytes → &buffer → fd) | user |
| 4~5 | **라이브러리 호출** — syscall 번호를 CPU 레지스터에 넣음 (`Put code for read in register`) | user |
| 6 | **kernel mode로 전환** (복귀 주소는 스택에 저장) | user→kernel |
| 7 | **시스템 콜 handler 찾기** (dispatch) | kernel |
| 8 | **handler 실행** (syscall 핸들 포인터 테이블로 인덱싱) | kernel |
| 9 | **user mode로 복귀** | kernel→user |
| 10 | **user program으로 복귀** (trap을 통해) | user |
| 11 | **정리(Clean up)** — SP 증가(스택 정리) | user |

- 핵심 : 라이브러리 함수 `read()`가 내부에서 **trap**을 일으켜 커널의 실제 `read` 핸들러를 부르고 돌아옴.

### 10. 시스템 콜 vs 함수 호출 (p.32 질문)

| 구분 | System Call | Function(Procedure) Call |
|---|---|---|
| 대상 | **OS 커널** 서비스 | 같은 프로그램 내 함수 |
| **모드 전환** | **있음** (user → kernel) | **없음** |
| 비용 | 상대적으로 **비쌈** (모드 전환·문맥 저장) | 쌈 |
| 진입 | trap으로 구조화된 진입점 | 단순 jump/call |

- 관련 보안 개념(장 끝 질문) : **권한 상승(privilege escalation)** 공격, 안드로이드 **Rooting** / iOS **Jailbreaking**, 커널 모드 루트킷이 사용자 모드 루트킷보다 **왜 더 심각한가** (커널 모드는 모든 것을 제어하므로).

## 핵심 정리

| 질문 | 답 |
|---|---|
| 커널이 메모리에 상주하는 이유 | 보호된 영역에서 핵심 특권 기능을 항상 수행해야 하므로 |
| 이중 모드의 목적 | 버그·악성 프로그램이 HW를 함부로 못 건드리게 |
| x86에서 모드 구분 방법 | **CS 레지스터 하위 2비트(CPL)**, Ring 0=커널 / Ring 3=사용자 |
| 커널 모드 진입 경로 | **trap, fault, interrupt** 뿐 |
| trap / fault / interrupt | 시스템 콜(동기·의도) / 오류(동기·비의도) / 외부 이벤트(비동기·비의도) |
| `fork()`는? | trap(시스템 콜) |
| page fault, divide by zero는? | fault |
| timer interrupt는? | interrupt |
| 시스템 콜이 하는 핵심 | user→kernel 모드 전환하며 OS 서비스 요청 |
| x86 시스템 콜 명령 | `INT 0x80`, 인자는 EAX/스택 |
| 예외 처리 1단계 | **PC(IP) 등 상태 저장** |
| top half / bottom half | 시스템 콜·fault 처리 / 인터럽트 처리기 |
| 시스템 콜 vs 함수 호출 | **모드 전환 유무** (시스템 콜은 있음) |
| 스택은 몇 개? | **2개** (user stack + kernel stack) |
