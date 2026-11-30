# 운영체제 보안 — Race Condition 방어 기법 & Dirty COW

## 범위

- OS_Se_10_2026_Race_Condition-fin.pdf (p.38~48) + OS_Se_11_2026_Dirty COW-fin.pdf (p.1~8)
  - TOCTTOU 방어 4가지(원자적 연산, 반복 검사, Sticky Symlink Protection, 최소 권한의 원칙), Copy-On-Write와 페이지 테이블
- OS_Se_11_2026_Dirty COW-fin.pdf (p.9~23)
  - `mmap()`과 `memcpy()`, MAP_SHARED vs MAP_PRIVATE, `madvise(MADV_DONTNEED)`, `/proc/self/mem`, 읽기 전용 파일 매핑 실험


## Race Condition 방어 기법 & Copy-On-Write (11/24)

### 0. 복습: Race Condition이란? (p.48)

> **Race Condition(경쟁 조건)** : 두 개 이상의 능동적인 개체가 번갈아 가면서 실행될 때 **실행 순서가 달라져서 공유 자원의 결과가 달라지는 것**. 매번 동일한 결과를 내면 경쟁 조건이 아님.

- 취약 프로그램은 **검사(check)와 사용(use)이 두 문장으로 떨어져 있음.**
- 떨어져 있으면 **검사할 때의 공유 자원**과 **사용할 때의 공유 자원**을 바꿔치기할 수 있음 → **TOCTTOU** (Time-Of-Check To Time-Of-Use)

```c
if (!access("/tmp/XYZ", W_OK)) {      // TOC : 실제 사용자(RUID)가 쓸 수 있나?
    /* ← 이 틈(window)에 /tmp/XYZ → /etc/passwd 로 심볼릭 링크 바꿔치기 */
    f = open("/tmp/XYZ", O_WRONLY);   // TOU : 실제 열기는 EUID(root) 권한
    ...
}
```

| 구분 | 확인하는 ID |
|---|---|
| `access()` | **RUID** (실제 사용자) |
| `open()` | **EUID** (Set-UID 프로그램이면 root) |

⇒ 검사와 사용이 **서로 다른 시점 + 서로 다른 ID 기준**이라 공격이 가능함.

### 1. 방어 기법 4가지 개요 (p.38) ★

| 방어 기법 | 목표 |
|---|---|
| **Atomic Operations** (원자적 연산) | 검사와 사용 사이의 **틈(window)을 없앰** |
| **Repeating Check and Use** (반복 검사) | 경쟁에서 **이기기 어렵게** 만듦 |
| **Sticky Symlink Protection** | (sticky 디렉터리에서) **심볼릭 링크를 따라가지 못하게** 함 |
| **Principle of Least Privilege** (최소 권한) | 공격자가 경쟁에서 **이겨도 피해가 없게** 함 |

- 앞의 두 개는 **경쟁 자체**를 겨냥, 뒤의 두 개는 **심볼릭 링크 / 권한**을 겨냥.

### 2. Atomic Operations (p.39~40)

#### 2-1. `O_CREAT | O_EXCL`

```c
f = open(file, O_CREAT | O_EXCL, 0644);
```

| 옵션 | 의미 |
|---|---|
| `O_CREAT` | 파일이 없으면 생성 |
| `O_EXCL` | exclusive. `O_CREAT`와 함께 쓰면 **파일이 이미 존재하면 open 실패** |

- 두 옵션을 합치면 "존재 여부 검사"와 "생성(사용)"이 **open() 하나 안에서 원자적으로** 일어남.
- **경로가 심볼릭 링크이면 링크 내용과 상관없이 실패**하고 `errno = EEXIST` (p.40).
  → 공격자가 `/tmp/XYZ`를 `/etc/passwd`로 가는 링크로 만들어 놔도 따라가지 않음.

```c
fd = open("./test.txt", O_WRONLY | O_CREAT | O_EXCL, 0644);
```

#### 2-2. `O_REAL_USER_ID` (제안된 아이디어)

```c
f = open(file, O_WRONLY | O_REAL_USER_ID);
```

- **실제 시스템에 구현된 것이 아니라 "이런 거 하나 추가하자"는 제안.**
- 이 옵션이 있으면 `open()`이 **실제 사용자 ID(RUID)로만 권한 검사**를 함.
- `access()`로 따로 검사할 필요가 없어짐 → open() 혼자서 check와 use를 수행 → **원자적**.

### 3. Repeating Check and Use (p.41)

- check-and-use를 **세 번** 반복하고, 열린 세 파일의 **inode가 같은지** 확인함.

```c
if (access("/tmp/XYZ", O_RDWR)) { ... return -1; }   // ① check
                                                      // ← Window 1
else fd1 = open("/tmp/XYZ", O_RDWR);                  //   use
                                                      // ← Window 2
if (access("/tmp/XYZ", O_RDWR)) { ... return -1; }   // ② check
                                                      // ← Window 3
else fd2 = open("/tmp/XYZ", O_RDWR);                  //   use
                                                      // ← Window 4
if (access("/tmp/XYZ", O_RDWR)) { ... return -1; }   // ③ check
                                                      // ← Window 5
else fd3 = open("/tmp/XYZ", O_RDWR);                  //   use

fstat(fd1, &stat1); fstat(fd2, &stat2); fstat(fd3, &stat3);
if (stat1.st_ino == stat2.st_ino && stat2.st_ino == stat3.st_ino)
    write_to_file(fd1);    // 세 inode가 모두 같을 때만 쓰기
```

| 항목 | 내용 |
|---|---|
| race window 수 | **5개** (access↔open 사이 3개 + open↔다음 access 사이 2개) |
| 공격 성공 조건 | `/tmp/XYZ`를 **5번** 정확한 타이밍에 바꿔야 함 (check 때는 내 파일, use 때는 `/etc/passwd`를 번갈아 가리켜야 inode 검사까지 통과) |
| 효과 | race를 5번 연속 이길 확률은 한 번 이길 확률보다 **훨씬 낮음** |

- `/etc/passwd`가 아닌 다른 파일이 세 번 열리는 건 괜찮음 → 세 번 모두 같은 inode면 정상 파일.
- **확률을 낮출 뿐 완전히 막는 것은 아님.**

### 4. Sticky Symlink Protection (p.42~44) ★

#### 4-1. 설정

```bash
sudo sysctl -w fs.protected_symlinks=1
```

- `/tmp`처럼 **누구나 쓸 수 있고(world-writable) sticky bit가 설정된 디렉터리**에서 심볼릭 링크가 쓰일 때 문제가 됨.
- 값이 `1`이면 심볼릭 링크는 다음 중 하나일 때만 따라갈(follow) 수 있음.

| 허용 조건 |
|---|
| sticky world-writable 디렉터리 **밖**에 있는 링크 |
| **링크 소유자 == follower(프로세스의 EUID)** |
| **링크 소유자 == 디렉터리 소유자** |

#### 4-2. 실험 코드 (p.43)

```c
int main() {
    char *fn = "/tmp/XYZ";   // 심볼릭 링크 (미리 만들어 놓아야 함)
    FILE *fp;

    fp = fopen(fn, "r");     // 링크를 오픈하는 쪽 = follower
    if (fp == NULL) {
        printf("fopen() call failed \n");
        printf("Reason: %s\n", strerror(errno));
    }
    else
        printf("fopen() call succeeded \n");
    fclose(fp);
    return 0;
}
```

#### 4-3. 결과 표 (p.44)

| Follower (EUID) | Directory Owner | Symlink Owner | `fopen()` |
|---|---|---|---|
| seed | seed | seed | Allowed |
| seed | seed | root | **Denied** |
| seed | root | seed | Allowed |
| seed | root | root | Allowed |
| root | seed | seed | Allowed |
| root | seed | root | Allowed |
| root | root | seed | **Denied** ← 우리 공격 상황 |
| root | root | root | Allowed |

- Denied인 두 줄 = **링크 소유자가 follower와도, 디렉터리 소유자와도 다를 때**.
- 우리 취약 프로그램: **EUID = root**, `/tmp` 소유자 = root, 링크 만든 사람 = **seed(공격자)**
  → 링크 소유자(seed) ≠ follower(root), 링크 소유자(seed) ≠ 디렉터리 소유자(root) → **Denied**.
- 즉, **root가 만든 링크가 아니면 따라가지 않으므로** 공격자가 만든 `/tmp/XYZ → /etc/passwd` 링크가 무력화됨.
- 강의 노트 : TOCTTOU 공격에 대한 **가장 직접적인 방어책**은 sticky symlink protection.

### 5. Principle of Least Privilege (p.45~47) ★

> **최소 권한의 원칙** : 프로그램은 작업에 필요한 것보다 **더 많은 권한을 사용하면 안 됨.**

- 취약 프로그램은 파일을 열 때 필요 이상의 권한(root)을 가지고 있음.
- `seteuid()`, `setuid()`로 권한을 **버리거나 일시적으로 비활성화**할 수 있음.
- 비슷한 맥락 : W^X도 필요 이상의 권한(쓰기+실행)을 주지 않는다는 점에서 같은 사상.

```c
uid_t real_uid = getuid();   // 실제 사용자 ID
uid_t eff_uid  = geteuid();  // 유효 사용자 ID (root)

seteuid(real_uid);           // ← TOU(open) 직전에 root 권한 비활성화 (EUID = RUID)

f = open("/tmp/X", O_WRITE);
if (f != -1)
    write_to_file(f);
else
    fprintf(stderr, "Permission denied\n");

seteuid(eff_uid);            // 필요하면 root 권한 복구 (본래 상태로 되돌아가야 함)
```

| 시점 | EUID | 효과 |
|---|---|---|
| open 직전 | RUID(seed)로 낮춤 | 링크가 `/etc/passwd`로 바뀌어도 **seed 권한으로는 열 수 없음** |
| 쓰기 후 | root로 복구 | 이후 필요한 작업 수행 |

- `access()`(TOC)는 이미 어딘가에 있음. 핵심은 **TOU 직전에 RUID로 바꾸는 것** → check가 사실상 open 안에서 RUID 기준으로 다시 이루어짐.

#### Q. 같은 원칙으로 버퍼 오버플로우도 막을 수 있을까? (p.47)

- 취약 함수 실행 전에 root 권한을 끄고, 반환 후 다시 켜면?
- **막기 어려움.** 버퍼 오버플로우는 공격자가 **임의 코드를 실행**할 수 있으므로, 주입된 코드가 `seteuid(0)`을 직접 호출해 **권한을 다시 켤 수 있음** (seteuid로 끈 권한은 EUID만 바뀐 것이고 saved UID에 root가 남아 있기 때문).
- race condition은 프로그램의 제어 흐름을 바꾸지 않으므로 권한을 꺼 두는 것이 유효하지만, 버퍼 오버플로우는 제어 흐름 자체를 빼앗음.
- 보충 : **system call filtering(seccomp)**도 최소 권한의 원칙의 일종. 컨테이너에서 사용함.

### 6. Dirty COW로 넘어가며 (p.48, Dirty COW p.2)

| | 이전 Race Condition | Dirty COW |
|---|---|---|
| 취약점 위치 | root 소유 **Set-UID 프로그램 내** | **커널 내** |
| 공격 코드 | 취약 프로그램을 이용 | 공격자가 **자기 프로그램을 마음대로 작성** |
| 영향 | 해당 프로그램 | Android 포함 **모든 Linux 기반 OS** |
| 관련 개념 | 파일, 심볼릭 링크 | **메모리 매핑, Copy-On-Write** |

- Dirty COW = **특수한 형태의 race condition 취약점**.
- COW 한 줄 요약 : **write 할 때 copy 하겠다. write 하지 않으면(read만 하면) 그대로 공유하겠다.**

#### 배경 지식 (p.2)

| 용어 | 내용 |
|---|---|
| 가상 메모리 단위 | **페이지** (보통 4KB) |
| 물리 메모리 단위 | **프레임** |
| 메모리의 핵심 자료구조 | **페이지 테이블** (가상 주소 → 물리 주소 매핑) |
| 프로세스의 핵심 자료구조 | **PCB** (어떤 레지스터를 쓰는지 등 문맥 정보) |
| 64bit 주소 공간 | 48bit만 사용 → 2^48 = **256TB** |

### 7. Copy-On-Write (COW) (Dirty COW p.3~8) ★

#### 7-1. 정의 (p.4)

> **COW** : 부모와 자식 프로세스가 처음에는 **같은 물리 페이지를 공유**하다가, **어느 한쪽이 수정할 때만 그 페이지를 복사**하는 기법.

- **수정된 페이지만 복사**하므로 프로세스 생성이 효율적임.
- `fork()`, `mmap()` 할 때 많이 씀.
- `fork()`는 부모를 복제한 자식을 생성 → 자식의 **PCB, CPU 문맥(레지스터), 페이지 테이블**이 만들어짐.
- 부모·자식은 **별도의 주소 공간**을 가지지만, private 페이지들이 COW로 물리 메모리를 공유할 수 있음.

**왜 COW가 유용한가? — fork 후 바로 exec**

- fork의 목적은 대부분 `exec()` : 디스크의 새 프로그램 이미지를 가져와 실행 → 물리 메모리 내용이 완전히 달라짐.
- 자식이 생성되자마자 exec 하면 부모 페이지를 **복사할 필요가 전혀 없었던 것**.
- 그래서 가능한 한 공유하고, 쓰기가 일어날 때만 복사함.
- 비슷한 사상 : **demand paging** — 필요한 페이지만 메모리로 가져옴.

#### 7-2. 동작 과정 (p.5~8)

```text
1. 부모가 fork()
2. 자식은 부모의 페이지 테이블 복사본을 받음
   → 두 페이지 테이블이 "같은 물리 프레임"을 가리킴

  부모 PT ──┐
            ├──→ [ 물리 프레임 (Read Only로 표시) ]
  자식 PT ──┘
```

| 단계 | 커널/하드웨어 동작 |
|---|---|
| 공유 시작 | 쓰기 가능한 private 매핑이라도 관련 **PTE의 writable 비트를 끔** (Read Only) |
| 자식이 **read** | 그냥 부모와 같은 메모리에 접근. 아무 일 없음 |
| 자식이 **write** | 페이지가 read-only이므로 **protection(write-protection) page fault** 발생 |
| fault 처리 | 커널(OS)이 **페이지를 복사**하고, 쓰는 쪽 PTE를 새 복사본에 **R/W로 매핑** |
| 이후 | 쓴 쪽은 자기 복사본을 사용, **다른 쪽은 원래 페이지를 계속 사용** |

```text
[ Process 1이 Page C 수정 전 ]       [ Process 1이 Page C 수정 후 ]
P1 ─┐                                P1 ──→ [ Copy of Page C ] (R/W)
    ├─→ [ Page C ]                   P2 ──→ [ Page C ]
P2 ─┘
```

- 정리 (p.10) : COW는 **private 수정이 필요할 때까지 복사를 미룸.** read는 복사 불필요. 이미 한 프로세스만 소유한 페이지면 물리 복사가 필요 없을 수도 있음.

#### 7-3. 페이지 테이블 엔트리(PTE)에 들어가는 정보 (p.8)

| 정보 | 용도 |
|---|---|
| 프레임 번호 | 가상 페이지 → 물리 프레임 매핑 (offset은 하위 **12비트** = 4KB) |
| **permission** (R/W 등) | COW에서 writable 비트를 꺼서 쓰기 시 fault 유도 |
| **dirty bit** | 페이지가 수정되었는지 (교체 시 디스크에 다시 써야 하는지) |
| reference bit | 최근 참조 여부 → **LRU** 근사 |
| (frequency) | 참조 빈도 → **LFU** |

- 페이지 교체 알고리즘 : Optimal, LRU(reference bit), LFU(frequency).
- 지난주 NX bit도 PTE에 비트 하나를 추가한 것 → **PTE 비트로 보호를 구현**한다는 공통점.

### 핵심 정리

| 질문 | 답 |
|---|---|
| TOCTTOU가 생기는 이유 | check(`access`, RUID)와 use(`open`, EUID)가 **분리**되어 있어서 |
| `O_CREAT \| O_EXCL`의 효과 | 파일이 있거나 **심볼릭 링크이면 실패** → 검사+생성이 원자적 |
| `O_REAL_USER_ID`는? | 구현된 기능이 아닌 **제안** |
| 3번 반복 검사 시 공격자가 바꿔야 하는 횟수 | **5번** |
| sticky symlink protection 허용 조건 | 링크 소유자 == follower(EUID) **또는** == 디렉터리 소유자 |
| 우리 공격이 막히는 이유 | follower=root, dir owner=root, link owner=**seed** → Denied |
| 최소 권한 적용 위치 | **TOU(open) 직전** `seteuid(getuid())`, 끝나면 복구 |
| 버퍼 오버플로우에도 유효? | 어려움 — 임의 코드가 권한을 다시 켤 수 있음 |
| COW에서 쓰기 시 일어나는 일 | read-only PTE → **page fault** → 커널이 복사 후 R/W 매핑 |
| Dirty COW가 더 심각한 이유 | **커널** 취약점, 공격자가 자기 프로그램으로 공격, 모든 Linux/Android |


## Dirty COW: mmap, MAP_PRIVATE, /proc/self/mem (11/26)

### 0. 복습: COW 한 장 요약 (p.9~10)

| 상황 | 결과 |
|---|---|
| fork 직후 | 부모·자식이 **같은 물리 페이지 공유**, PTE는 Read Only |
| read | 그대로 공유 |
| write | page fault → 커널이 **쓰는 쪽에만 private copy** 생성 후 R/W 매핑 |
| 다른 프로세스 | **원래 페이지를 계속 사용** |

> 이번 파트의 핵심 질문 : **COW가 fork뿐 아니라 "파일 매핑(mmap)"에서도 쓰일 때, private copy에만 가야 할 쓰기가 원본 파일에 가면?** → Dirty COW

### 1. Dirty COW가 더 심각한 이유 (p.11)

| | 이전 공격들 | Dirty COW |
|---|---|---|
| 취약점 위치 | root 소유 Set-UID 프로그램 | **커널** |
| 공격 프로그램 | 이미 있는 취약 프로그램 | **공격자가 마음대로 작성** |
| 사용하는 함수 | `access`, `open`, `strcpy` 등 | **`mmap()`, `memcpy()`, `madvise()`, `/proc/[pid]/mem`** |

- 메모리 매핑은 **파일을 읽고 쓰는 것과 비슷한 연산**을 메모리로 하는 것.
- 참고 : 백업할 때 통째로 copy하는 명령(dump), 메모리 덤프처럼 "통째로 다룬다"는 감각.

### 2. Memory Mapping using `mmap()` (p.12~14) ★

> **`mmap()`** : 호출한 프로세스의 **가상 주소 공간에 매핑**을 만듦. 파일 기반(file-backed) 매핑이면 **파일 내용을 메모리처럼** 접근할 수 있음.

- 접근 시 이미 **page cache**에 있는 페이지를 쓸 수 있으므로 매번 디스크 I/O가 필요한 것은 아님.

| 일반 파일 I/O | mmap |
|---|---|
| `open` → `read`/`write` (시스템 콜마다 커널 경유) | `open` → `mmap` → **포인터로 메모리처럼 접근** |
| 파일 offset으로 위치 지정 | 매핑 시작 주소 + offset |

- 참고 : HDD는 CPU에 비해 매우 느림 → 디스크 스케줄링(SCAN = 엘리베이터 알고리즘). SSD는 빠르고 충격에 강하고 전력 소모가 적지만 비쌈.

#### 2-1. 코드 (p.12, p.14)

```c
int main()
{
    struct stat st;
    char content[20];
    char *new_content = "New Content";
    void *map;

    int f = open("./zzz", O_RDWR);                          // ① 읽기-쓰기 모드로 open
    fstat(f, &st);

    // Map the entire file to memory
    map = mmap(NULL, st.st_size, PROT_READ|PROT_WRITE,
               MAP_SHARED, f, 0);                           // ②

    // Read 10 bytes from the file via the mapped memory
    memcpy((void*)content, map, 10);                        // ③ 일종의 read
    printf("read: %s\n", content);

    // Write to the file via the mapped memory
    memcpy(map+5, new_content, strlen(new_content));        // ④ 일종의 write

    // Clean up
    munmap(map, st.st_size);
    close(f);
    return 0;
}
```

- `f`가 **3번**인 이유 : 0, 1, 2는 표준 입력·표준 출력·표준 에러가 이미 사용 중.

#### 2-2. `mmap()` 인자 (p.13)

```c
void *mmap(void *addr, size_t length, int prot, int flags, int fd, off_t offset);
```

| 인자 | 의미 | 예제 값 |
|---|---|---|
| `addr` | 매핑 시작 주소 희망값 | `NULL` → **커널이 알아서 정함** |
| `length` | 매핑할 바이트 수 | `st.st_size` (파일 전체) |
| `prot` | 메모리 보호 권한 | `PROT_READ \| PROT_WRITE` — **①의 open 모드와 맞아야 함** |
| `flags` | 매핑 방식 | **`MAP_SHARED` / `MAP_PRIVATE`** |
| `fd` | 매핑할 파일 | `f` |
| `offset` | 파일 내 시작 위치 | `0` (페이지 크기 정렬 필요, 하위 12bit) |

☞ **중요** : 요청한 권한은 파일의 open 모드·매핑 방식과 호환되어야 함. 단, **`O_RDONLY`로 연 파일도 쓰기 가능한 `MAP_PRIVATE` 매핑은 가능** (쓰기가 원본이 아닌 private copy로 가니까).

#### 2-3. `memcpy()`

```c
void *memcpy(void *dest, const void *src, size_t n);   // src → dest로 n바이트 복사
```

| 줄 | 방향 | 의미 |
|---|---|---|
| ③ `memcpy(content, map, 10)` | 매핑 → 버퍼 | 매핑된 파일의 **시작 주소부터 10바이트 읽기** |
| ④ `memcpy(map+5, new_content, ...)` | 버퍼 → 매핑 | 앞 5바이트를 건너뛰고 **6번째 바이트부터 쓰기** |

- 주의 : `memcpy`는 널 문자를 붙이지 않음. 문자열로 출력하려면 끝에 `'\0'`이 있어야 함.

### 3. MAP_SHARED vs MAP_PRIVATE (p.15~16) ★★

```text
MAP_SHARED                              MAP_PRIVATE (쓰기 발생 후)

P1 가상주소 ─┐                          P1 가상주소 ──→ [ private copy ] ← 여기만 수정
             ├─→ [ 물리 페이지 ] ↔ 파일                    (COW)
P2 가상주소 ─┘                          P2 가상주소 ──→ [ 원본 페이지 ] ↔ 파일 (변화 없음)
```

| | **MAP_SHARED** | **MAP_PRIVATE** |
|---|---|---|
| 의미 | 두 프로세스 사이의 **공유 메모리**처럼 동작 | 호출한 프로세스 **전용(private)** |
| 다른 프로세스에게 | 수정 내용이 **보임** | 보이지 않음 |
| 원본 파일 | 수정이 **파일까지 반영** | **원본 파일은 변하지 않음** |
| COW | 사용 안 함 | 처음엔 page cache 공유, **쓰기 시 COW로 private copy 생성** |

- MAP_SHARED : 여러 프로세스가 같은 파일을 서로 **다른 가상 주소**에 매핑해도 **물리 주소는 같음**. (메모리에서 보이는 것과 디스크에 저장되는 것은 별개 — `ipcs`로 공유 메모리 확인)
- MAP_PRIVATE는 그 자체로 **쓰기 권한을 주는 것이 아님**.

#### MAP_PRIVATE에서 쓰기의 3단계

| 단계 | 동작 |
|---|---|
| 1 | 매핑된 페이지를 **새 페이지로 복사** (private copy) |
| 2 | 페이지 테이블이 **복사본을 가리키도록** 갱신 |
| 3 | 복사본에 **실제 쓰기** |

- **이 세 단계가 원자적이지 않음** → 2와 3 사이에 끼어들 틈이 생김 → **Dirty COW**
- 그 틈에 끼어드는 도구가 **`madvise()`** (복사본만 해제시킴)

> **Dirty COW** : private copy에만 적용되어야 할 변경이 **원본 파일 쪽 page-cache 페이지에 적용**되는 취약점. MAP_PRIVATE의 격리를 깨뜨림.

### 4. Discard Copied Memory — `madvise()` (p.17) ★

```c
int madvise(void *addr, size_t length, int advice);

madvise(map, file_size, MADV_DONTNEED);
```

- 커널에게 `addr` ~ `addr+length` 메모리에 대한 **조언(advice)**을 줌.
- `MADV_DONTNEED` : "이 메모리 더 이상 필요 없음" → **private 내용을 버리고 해당 페이지 테이블 매핑을 제거**.

| file-backed private 매핑에서 MADV_DONTNEED 후 | |
|---|---|
| 가상 주소 범위 | **여전히 매핑된 상태로 남음** |
| 다음 접근 | page fault → **파일 쪽 페이지로 다시 채워짐** |
| private copy의 변경 | **사라짐** |
| 주소 조건 | 시작 주소는 페이지 정렬, 페이지 단위로 적용 |

⇒ 정상이라면 : 쓰기 → private copy 수정 → `madvise` → 복사본 버림 → **다시 원본 내용이 보임**.

### 5. 읽기 전용 파일을 매핑하면? (p.18)

```bash
$ ls -ld zzz
-rw-r--r-- 1 root root 6447 Nov  8 16:25 zzz
$ cat /zzz
111111111111111111111111111111
```

- `/zzz` : 소유자·그룹 root, 다른 사용자는 **읽기만** 가능.
- seed 계정이라면 :

| 동작 | 결과 |
|---|---|
| `open` | **`O_RDONLY`로만** 열 수 있음 |
| `PROT_READ` + `MAP_PRIVATE` 매핑 | 읽기 가능, **직접 쓰기 불가** (`memcpy`로 쓰면 **SIGSEGV**) |

☞ private copy를 수정하는 데는 **원본 파일의 쓰기 권한이 필요 없음** — 이게 Dirty COW의 출발점.

### 6. `/proc/self/mem` — 커널을 통한 쓰기 경로 (p.19~20) ★

**문제** : PROT_READ 매핑은 사용자 공간의 일반 store(`memcpy`)를 막음. 그런데 MAP_PRIVATE면 "허용된 수정은 private에 머물러야" 하므로 **다른 경로**로는 쓸 수 있음.

| 경로 | 결과 |
|---|---|
| `fd = open("/zzz", O_RDONLY)` 후 `write(fd, ...)` | 불가 (읽기 전용 fd) |
| `memcpy(map, ...)` | **SIGSEGV** (PROT_READ) |
| **`fm = open("/proc/self/mem", O_RDWR)` 후 `write(fm, ...)`** | **가능** — 커널이 대신 써 줌, **private copy만 수정** |

#### procfs (/proc 파일 시스템)

- `/proc`에 마운트되는 **가상(pseudo) 파일 시스템**. 디스크에 없고 **커널이 메모리에서 즉석으로 생성**.
- 실시간 시스템 상태, 실행 중 프로세스, 하드웨어 설정을 확인할 수 있음.

| 경로 | 의미 |
|---|---|
| `/proc/[PID]/` | 프로세스 디렉터리 (`maps`, `mem`, `status` 등) |
| `/proc/self/mem` | **호출한 프로세스 자신의 메모리** (자기 자신은 PID 안 넣어도 됨) |
| `/proc/<pid>/mem` | 지정한 프로세스의 메모리 |

- 접근은 **커널의 권한 검사**를 받음 → 다른 프로세스의 메모리를 마음대로 볼 수 있는 것은 아님.
- 이 인터페이스로 하는 read/write는 **커널이 처리**함 (kernel-mediated).
- 원래 `fd`는 그대로 읽기 전용, 쓰기는 **별도의 `fm`** 으로 함.

☞ Dirty COW 변형에서는 **`/proc/self/mem`을 통한 write**와 **`madvise(MADV_DONTNEED)`가 경쟁(race)** → write가 private copy가 아니라 **파일 쪽 페이지를 수정**하게 됨.

### 7. 실험: 읽기 전용 파일 매핑 코드 (p.21~23) ★★

```c
int main(int argc, char *argv[])
{
    char *content = "**New content**";
    char buffer[30];
    struct stat st;
    void *map;

    int f = open("/zzz", O_RDONLY);                                // fd 3번
    fstat(f, &st);
    map = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, f, 0);    // ①

    // Open the process's memory pseudo-file
    int fm = open("/proc/self/mem", O_RDWR);                       // ② fd 4번

    // Start at the 5th byte from the beginning.
    lseek(fm, (off_t) map + 5, SEEK_SET);                          // ③

    // Write to the memory
    write(fm, content, strlen(content));                           // ④ 이때 COW 발생

    // Check whether the write is successful
    memcpy(buffer, map, 29);
    printf("Content after write: %s\n", buffer);

    // Check content after madvise
    madvise(map, st.st_size, MADV_DONTNEED);                       // ⑤
    memcpy(buffer, map, 29);
    printf("Content after madvise: %s\n", buffer);
}
```

※ `printf` 전에 `buffer[29] = '\0';` 필요 (memcpy는 널 문자를 붙이지 않음).

| 줄 | 동작 | 포인트 |
|---|---|---|
| ① | `/zzz`를 **읽기 전용 + MAP_PRIVATE**로 매핑 | 직접 쓸 수는 없지만 /proc 으로는 가능 |
| ② | `/proc/self/mem`을 **O_RDWR**로 open | 자기 메모리를 파일처럼 `read/write/lseek` |
| ③ | `lseek`으로 파일 포인터를 **가상 주소 `map + 5`** 로 이동 | offset 5 = 매핑 영역의 **6번째 바이트** |
| ④ | `write()`로 문자열 쓰기 | 커널 경유 쓰기 → **COW로 private copy 생성 후 거기에만 씀** |
| ⑤ | `madvise(MADV_DONTNEED)` | private copy 버림 → 다음 접근 시 **파일에서 다시 채움** |

- 핵심 트릭 : `/proc/self/mem`에서는 **파일 offset = 가상 주소**. 그래서 `lseek(fm, map+5)`가 "매핑의 6번째 바이트"를 가리킴.

#### 실행 결과 (p.23)

```bash
$ gcc cow_map_readonly_file.c
$ a.out
Content after write: 11111**New content**111111111
Content after madvise: 11111111111111111111111111111
$ cat /zzz
111111111111111111111111111111
```

| 시점 | 보이는 내용 | 이유 |
|---|---|---|
| write 후 | `11111**New content**...` | **private copy**가 수정됨 (6번째 바이트부터) |
| madvise 후 | `1111...` | private copy 버림 → 원본 다시 매핑 |
| `cat /zzz` | `1111...` | **원본 파일은 변하지 않음** ✔ 정상 동작 |

⇒ 이건 **정상(올바른) 동작**의 확인. 다음 단계 = ④의 write와 ⑤의 madvise를 **두 스레드로 동시에 반복** → 3단계(복사 → PT 갱신 → 쓰기) 사이에 madvise가 끼어들면 PT가 다시 **원본 페이지**를 가리킨 상태에서 쓰기가 일어남 → **root 소유 읽기 전용 파일이 수정됨** (= Dirty COW 공격).

### 핵심 정리

| 질문 | 답 |
|---|---|
| mmap의 `addr`에 NULL을 주면? | 커널이 매핑 위치를 정함 |
| MAP_SHARED에서 쓰기 | 다른 프로세스에 보이고 **파일에도 반영** |
| MAP_PRIVATE에서 쓰기 | **COW**로 private copy에만 반영, 파일 불변 |
| O_RDONLY 파일에 쓰기 가능한 매핑? | **MAP_PRIVATE면 가능** |
| PROT_READ 매핑에 `memcpy`로 쓰면? | **SIGSEGV** |
| 그래도 쓸 수 있는 경로 | **`/proc/self/mem`** + `lseek` + `write` (커널 경유) |
| `lseek(fm, map+5, SEEK_SET)`의 의미 | 매핑 영역의 **6번째 바이트**로 이동 (offset = 가상 주소) |
| `MADV_DONTNEED`의 효과 | private copy를 버리고, 다음 접근 시 **파일에서 다시** 채움 |
| MAP_PRIVATE 쓰기 3단계 | 복사 → 페이지 테이블 갱신 → 실제 쓰기 (**원자적이지 않음**) |
| Dirty COW의 본질 | write(/proc/self/mem)와 madvise의 **race** → 쓰기가 **원본 page-cache 페이지**에 도달 |
