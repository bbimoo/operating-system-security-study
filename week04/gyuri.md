# 운영체제 보안 — Race Condition 취약점과 TOCTTOU 공격

## 범위

- OS_Se_10_2026_Race_Condition-fin.pdf (p.1~37)
  - CPU 스케줄링과 문맥 교환, Race Condition 정의, 공유 데이터 경쟁(`counter++`), mutex, 은행 송금·Starbucks 사례, TOCTTOU, 심볼릭 링크와 sticky bit, `vulp.c` 공격 실험

## Race Condition 취약점과 TOCTTOU 공격

### 0. 배경: 왜 실행 순서가 바뀌나? (p.4~5)

#### CPU 스케줄링 — Time slicing / Round Robin

- CPU(코어) 하나를 여러 프로세스가 **시간을 쪼개서(time quantum)** 번갈아 사용함.
- 매크로 관점에서는 동시에 도는 것처럼 보이지만, 마이크로 관점에서는 **한 순간에 하나만** 실행됨.
- time quantum이 아주 길면 결국 **FCFS**(먼저 온 순서대로)와 같아짐.

| CPU를 내놓는 경우 | 설명 |
|---|---|
| **Time out** | 타이머 인터럽트가 clock tick을 누적 → time quantum이 끝났는지 앎 |
| **I/O interrupt** | read/write 같은 입출력 요청을 하면 시간을 다 못 쓰고 내려옴 |

#### 문맥 교환 (Context Switch)

> CPU를 다른 프로세스로 넘길 때 **이전 프로세스의 상태를 저장하고, 새 프로세스의 저장된 상태를 불러오는 것**

| 문맥(context)에 포함되는 것 | 저장 위치 |
|---|---|
| CPU 안의 **레지스터 전부** (PC 포함) | **PCB** (Process Control Block) |
| 열린 file descriptor, 페이지 테이블 | |
| 스케줄링 정보 (알고리즘, 우선순위) | |

⇒ **언제 문맥 교환이 일어날지 프로그램은 알 수 없음** → 실행 순서를 예측할 수 없음 → race condition의 출발점.

### 1. Race Condition이란? (p.7~8) ★

> **Race Condition** : 여러 개체(프로세스·스레드)가 **공유 자원**을 동시에 읽고 쓸 때, **실행 순서에 따라 최종 결과가 달라지는** 바람직하지 않은 상황

| 조건 | 설명 |
|---|---|
| 여러 개체가 **같은 데이터**에 동시에 접근·조작 | 공유 자원 예: **파일, DB 레코드/필드, 전역 변수** |
| 결과가 **특정 실행 순서**에 의존 | 예: KTX/SRT·항공권·공연 예매 시스템 |

- ※ **모든 실행 순서에서 결과가 같으면 race condition이 아님.**
- **보안 문제가 되는 경우** : **특권 프로그램(root 소유 Set-UID)**에 race condition이 있으면, 공격자가 통제 불가능한 사건(실행 순서)에 영향을 줘서 **특권 프로그램의 결과를 바꿀 수 있음.**

### 2. 실행 순서는 예측할 수 없다 (p.9~10)

#### 2-1. `fork()` 예제 (p.9)

```c
printf("PID = %d, in BEGIN printf \n", getpid());
pid = fork();
if (pid == 0) {            // 자식
    for (k = 0; k < 25; k++) { usleep(50000); printf("Child printf *****\n"); fflush(stdout); }
} else if (pid > 0) {      // 부모
    for (n = 0; n < 25; n++) { printf("Parent printf\n"); fflush(stdout); usleep(50000); }
} else
    printf("fork() error \n");
printf("PID = %d, in END printf \n", getpid());
```

| 포인트 | 설명 |
|---|---|
| `fork()` | **호출은 한 번, return은 두 번** (부모·자식 각각) |
| 반환값 0 | **자식** |
| 반환값 > 0 | **부모** (반환값 = 자식 PID, 무조건 양수) |
| 반환값 < 0 | 실패 |
| `END printf` | 부모·자식 모두 실행 → **2번** 출력 |
| `usleep` | u = 마이크로(µs) 단위 |

- 부모·자식 출력 순서가 실행할 때마다 다름 → **실행 순서를 예측하기 어려움**.
- 부모·자식이 공유하는 것 : **file descriptor**, **code segment(read only)**.
- 참고 : PID 1은 **init** — 모든 애플리케이션의 조상.

#### 2-2. `pthread` 예제 (p.10)

```c
void *PrintHello(void *arg) { printf("%s\n", (char *) arg); return NULL; }

int main() {
    pthread_t p1, p2;
    printf("main: begin\n");
    pthread_create(&p1, NULL, PrintHello, "P1");
    pthread_create(&p2, NULL, PrintHello, "P2");
    pthread_join(p1, NULL);
    pthread_join(p2, NULL);
    printf("main: end\n");
}
```

```bash
$ gcc -o mypthread mypthread.c -lpthread     # 표준 라이브러리가 아니라 별도로 링킹
$ ./mypthread        # P2 → P1 순서
$ ./mypthread        # P1 → P2 순서 (실행마다 다름)
```

| | 프로세스 (fork) | 스레드 (pthread) |
|---|---|---|
| 공유하는 것 | file descriptor, code(read only) | **code, data, heap** (스택만 각자) |
| 관리 자료구조 | **PCB** | **TCB** (PCB보다 작음) |

### 3. 더 나쁜 경우: 공유 데이터 경쟁 `counter++` (p.11~13) ★★

#### 3-1. 실험 (p.11)

```c
static volatile int counter = 0;    // 전역 변수 → 두 스레드가 공유

void *mythread(void *arg) {
    for (int i = 0; i < 1e7; i++)   // 천만 번
        counter = counter + 1;
    return NULL;
}
// main : 스레드 A, B를 만들고 join → 기대값 20,000,000
```

| 실행 | 결과 |
|---|---|
| 1회 | 20000000 (운 좋게 정상) |
| 2회 | **19345221** |
| 3회 | **19221041** |

❓ **Why?** → `counter++`는 한 문장이지만 **어셈블리로는 최소 3개 명령어**이기 때문.

#### 3-2. `counter++`의 실체 (p.12~13)

```asm
movl counter, %eax    ; ① 메모리 → 레지스터로 읽기 (read)
incl %eax             ; ② 레지스터에서 1 증가 (increase)
movl %eax, counter    ; ③ 레지스터 → 메모리에 쓰기 (write back)
```

- `counter`는 **메인 메모리**에 있고, 연산은 **레지스터로 가져와서** 함 (메모리 – 캐시(SRAM) – 레지스터).
- 3개 명령어 **사이 어디서든 문맥 교환이 일어날 수 있음**.

**이상적인 순서 (CPU 1개, 스레드 2개)**

| Thread 1 | Thread 2 | 값 |
|---|---|---|
| read (0) | | 0 |
| increase | | 0 |
| write back | | **1** |
| | read (1) | 1 |
| | increase | 1 |
| | write back | **2** ✔ |

**나쁜 순서**

| Thread 1 | Thread 2 | 값 |
|---|---|---|
| read (0) | | 0 |
| | read (0) | 0 ← 아직 T1이 안 썼음 |
| increase (레지스터 1) | | 0 |
| | increase (레지스터 1) | 0 |
| write back | | 1 |
| | write back | **1** ✘ (2여야 함) |

⇒ 두 번 더했는데 1만 증가 → **업데이트 하나가 사라짐(lost update)**. 이게 천만 번 중 여러 번 일어나서 결과가 2천만보다 작음.

### 4. 해결책: mutex (p.14)

```c
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static int counter = 0;

for (i = 0; i < 1000000; i++) {
    pthread_mutex_lock(&lock);     // 락
    counter++;                     // 임계 영역 (critical section)
    pthread_mutex_unlock(&lock);   // 언락
}
```

| 용어 | 의미 |
|---|---|
| **mutex** | **mut**ual **ex**clusion, **상호 배제** — 한 번에 한 스레드만 들어가게 |
| **임계 영역** (critical section) | 공유 자원에 접근하는 코드 구간. **작을수록 좋음** (성능) |

- 락을 잡으면 다른 스레드는 3개 명령어 중간에 끼어들 수 없음 → 3개 명령어가 **하나처럼(원자적으로)** 실행되는 효과.

### 5. Race Condition 취약점: 은행 송금 사례 (p.15~18, 20) ★

#### 5-1. 상황 (p.15)

- 송금 절차 : ① A 계좌 **잔액 확인** → ② B 계좌에 **입금** → ③ A 계좌에서 **출금**
- 계좌 A = $500, B = $0. **두 스레드로 동시에 $500씩 두 번** 송금. (마이너스 잔액 불가)
- 이것도 **TOCTOU 취약점**의 일종 (확인과 사용 사이의 틈).

#### 5-2. 이상적 vs 나쁜 상황 (p.16~17)

| 순서 | Thread 1 | Thread 2 | A + B 합계 |
|---|---|---|---|
| 1 | A 잔액 확인 ($500) | | 500 |
| 2 | | A 잔액 확인 (**$500** — 아직 안 빠짐) | 500 |
| 3 | B에 $500 입금 | | 1000 |
| 4 | | B에 $500 입금 | **1500** |
| 5 | A에서 $500 출금 | | 1000 (A=0, B=1000) |
| 6 | | A에서 $500 출금 | **1000 (A=0, B=1000)** |

⇒ 원래 돈은 $500인데 **B에 $1000**이 생김. 두 스레드가 모두 "잔액 충분"을 **확인한 뒤**에 출금했기 때문.

- 이상적이라면 Thread 2의 확인 시점에 A는 이미 $0 → 두 번째 송금 거부.

#### 5-3. 실제 사례: Unlimited Starbucks Coffee (p.18)

```text
POST /step1?amount=5&from=card_A&to=card_B
```

- 기프트 카드 잔액 이체 기능에 같은 구조의 race condition → 요청을 동시에 보내 **$5가 $10이 됨**.

#### 5-4. 웹 코드에서 (p.20)

```php
function withdraw($amount) {
    $balance = getBalance();
    if ($amount <= $balance) {                 // ← 락은 여기(확인 전)부터
        $balance = $balance - $amount;
        echo "You have withdrawn: $amount";
        saveBalance($balance);                 // ← 언락은 저장 후
    } else {
        echo "Insufficient funds.";
    }
}
```

- 출금 요청 두 개가 동시에 오면 **확인과 저장 사이**에서 race 발생 → **확인부터 저장까지를 락으로 묶어야** 함.

### 6. TOCTTOU — 특별한 형태의 Race Condition (p.21~23) ★★

> **TOCTTOU (Time-Of-Check To Time-Of-Use)** : 자원을 **사용하기 전에 조건을 검사**할 때, 검사 시점과 사용 시점 사이의 틈 때문에 생기는 취약점

- race condition이 **보안 통제 메커니즘**에 영향을 주면 **취약점**이 됨.
- 공격자는 **보안 검사가 끝나기 전에(검사 결과가 무의미해진 상태에서)** 민감한 동작이 실행되게 만듦.

#### 6-1. 취약 코드 (p.22)

```c
if (!access("/tmp/X", W_OK)) {
    /* the real user has the write permission */
    f = open("/tmp/X", O_WRONLY);
    write_to_file(f);
} else {
    /* the real user does not have the write permission */
    fprintf(stderr, "Permission denied\n");
}
```

| 항목 | 값 |
|---|---|
| 프로그램 | **root 소유 Set-UID** |
| EUID | **root** |
| RUID | **seed** (실행한 사람) |
| 쓰는 위치 | `/tmp` (**누구나 쓸 수 있는** 디렉터리) |

| 단계 | 함수 | 기준 ID | 의미 |
|---|---|---|---|
| **Check** (TOC) | `access()` | **RUID** (seed) | "실행한 사람이 이 파일에 쓸 수 있나?" |
| **Use** (TOU) | `open()` | **EUID** (root) | root라서 **어떤 파일이든** 열림 |

- 개발자 의도 : root는 아무 파일이나 쓸 수 있으니, `access()`로 **실제 사용자가 권한이 있는지** 미리 확인하려는 것.

#### 6-2. 공격 목표 (p.22~23)

> **목표** : `/etc/passwd` 같은 **보호된 파일에 쓰기** → 최종적으로 **root 권한 획득**

- 프로그램 코드 안의 파일 이름(`/tmp/X`)은 바꿀 수 없음. 대신 **그 이름이 `/etc/passwd`를 가리키게** 만들면 됨.
- 이를 가능하게 하는 것이 **심볼릭 링크(soft link)** — 다른 파일을 가리키는 특별한 파일.
- `/etc/passwd`에 `UID=0`인 줄을 추가하면 **새로운 root 계정**이 생김 (세 번째 필드 UID가 0이면 root).

### 7. 심볼릭 링크와 Sticky Bit (p.24~25)

#### 7-1. 심볼릭 링크 (p.24)

```bash
$ ln -s /etc/passwd myln          # myln이 /etc/passwd를 가리키는 링크
$ ls -l myln
lrwxrwxrwx. 1 csos csos 11 ... myln -> /etc/passwd
```

- `l`로 시작하는 권한 표시(`lrwxrwxrwx`)가 심볼릭 링크라는 뜻.
- `myln`을 읽고 쓰면 실제로는 **가리키는 대상(`/etc/passwd`)**에 접근함.

#### 7-2. Sticky Directory (p.25)

> **Sticky bit가 설정된 디렉터리** : 그 안의 파일은 **파일 주인·디렉터리 주인·root만** 이름 변경·삭제 가능

```bash
$ chmod +t mytmp     # sticky bit 설정
# chmod 7755 /tmp     # 앞자리 7 = setuid+setgid+sticky
```

- `/tmp`에 설정되어 있음 → 일반 사용자가 **남의 파일을 지우거나 옮기지 못하게** 함.
- `/tmp`는 누구나 **쓸 수는 있어야** 하므로(공유 임시 공간), sticky bit로 삭제·이름변경만 제한함.

### 8. 공격 원리: 검사와 사용의 틈을 노린다 (p.26~28) ★★

#### 8-1. 공격자가 기대하는 흐름 (p.26)

| 순서 | 동작 |
|---|---|
| 1 | `/tmp/X`를 **일반 파일**로 만들어 둠 → `access()` 검사 통과 |
| 2 | 검사 직후, `/tmp/X`를 **`/etc/passwd`를 가리키는 심볼릭 링크로 바꿈** |
| 3 | `open()`은 **EUID(root)** 기준이라 링크를 따라 `/etc/passwd`를 엶 |
| 4 | root 권한으로 암호 파일에 쓰기 |

- **문제(틈)** : CPU는 초당 수십억 개 명령을 실행하므로, 검사~사용 사이의 window가 극히 짧음 → **타이밍 맞추기가 어려움**.
  - 너무 **이르게** 바꾸면 → `access()`가 실패 (링크 대상 권한이 없어서).
  - 너무 **늦게** 바꾸면 → 프로그램이 이미 파일 사용을 끝냄.

#### 8-2. 두 프로그램을 경쟁시킨다 (p.27~28)

공유 자원은 **심볼릭 링크(`/tmp/X`)**. 다음 두 프로그램을 **동시에 반복 실행**함.

| 구분 | 단계 | 동작 |
|---|---|---|
| **공격 프로그램 A** | **A1** | `/tmp/X`가 **공격자 소유 파일**을 가리키게 함 (access 통과용) |
| | **A2** | `/tmp/X`가 **`/etc/passwd`**를 가리키게 함 |
| **취약 프로그램 V** | **V1** | `/tmp/X`에 대한 사용자 권한 **검사** (`access`) |
| | **V2** | 파일 **열기** (`open`) |

```text
A가 반복 : A1, A2, A1, A2, ...
V가 반복 : V1, V2, V1, V2, ...

멀티코어에서 두 순서가 뒤섞여(interleaved) 실행됨.
공격 성공 순서 →  A1 → V1 → A2 → V2
                 (내 파일)(검사통과)(passwd로 교체)(root가 passwd 엶)
```

- 즉 **A1이 V1보다 먼저, A2가 V1과 V2 사이에** 들어가야 성공.
- `access(V1)`이 실패한다면 = **A2가 V1보다 먼저** 실행된 것 → 공격 실패.

### 9. 또 다른 패턴: 존재 검사 후 생성 (p.29)

```c
file = "/tmp/X";
fileExist = check_file_existence(file);
if (fileExist == FALSE) {       // 파일이 없으면 만든다
    f = open(file, O_CREAT, 0644);
    // write to file
}
```

| 단계 | 내용 |
|---|---|
| 검사 | `/tmp/X`가 **존재하는지** 확인 |
| 사용 | 없으면 `open(O_CREAT)`로 생성 |
| 틈 | 검사와 생성 사이에 `/tmp/X`를 **`/etc/passwd` 링크로** 바꿔치기 |
| 결과 | 파일이 이미 있으면 `open()`은 실패하지 않고 **그 파일(=passwd)을 열어** 쓰기 |

- "없으면 만든다"는 코드도 **링크로 바꾸면 기존 보호 파일에 쓰게** 되는 같은 유형의 취약점.

### 10. 실험 환경: `vulp.c` (p.30~31)

#### 10-1. 취약 프로그램 (p.30)

```c
int main() {
    char *fn = "/tmp/XYZ";
    char buffer[60];
    FILE *fp;

    scanf("%50s", buffer);                 // 추가할 내용을 입력으로 받음
    if (!access(fn, W_OK)) {                // V1 : 검사 (RUID)
        fp = fopen(fn, "a+");              // V2 : 사용 (EUID) — append 모드
        fwrite("\n", sizeof(char), 1, fp);
        fwrite(buffer, sizeof(char), strlen(buffer), fp);
        fclose(fp);
    } else
        printf("No permission \n");
}
```

```bash
$ gcc vulp.c -o vulp
$ sudo chown root vulp          # 소유자 root
$ sudo chmod 4755 vulp          # 앞자리 4 = Set-UID 비트
```

| 포인트 | 설명 |
|---|---|
| `access`는 RUID, `fopen`은 EUID | 둘 사이가 **V1↔V2 틈** |
| **append 모드(`a+`)** | `/etc/passwd`의 기존 계정을 지우지 않고 **한 줄 추가**만 함 |
| 올바른 수정 방향 | V1~V2를 **락**으로 묶거나, **원자적 연산**(test-and-set/swap) 도입, 또는 open 시 **RUID로 열기** |
| 안전한 셸 | **dash** 셸은 실행 시 `RUID == EUID`인지 확인해서 RUID 권한으로 떠서 Set-UID 악용을 막음 |

#### 10-2. 방어 기법 끄기 (p.31)

```bash
# Ubuntu 16.04 이상
$ sudo sysctl -w fs.protected_symlinks=0     # 심볼릭 링크 보호 무효화
```

- 실험을 위해 `/tmp` 같은 world-writable 디렉터리에서 **링크를 따라가지 못하게 막는 보호를 일부러 끔**.
- (지난주에 본 **sticky symlink protection**을 끈 상태 = 공격이 가능한 환경을 만드는 것.)

### 11. 공격 절차와 결과 확인 (p.32~37)

#### 11-1. 전체 절차 (p.32)

| 단계 | 내용 |
|---|---|
| ① 대상 파일 선택 | `/etc/passwd` |
| ② 공격 실행 | 공격 프로세스(`attack_process`) + 취약 프로세스(`vulp`)를 **경쟁**시킴 |
| ③ 결과 모니터링 | `/etc/passwd`가 바뀌었는지 확인 |
| ④ 성공하면 중단 | |

#### 11-2. 추가할 계정 (p.33)

```text
test:U6aMy0wojraho:0:0:test:/root:/bin/bash
       (빈 암호 해시)    ↑ UID=0 → root
```

- 이 줄을 `passwd_input` 파일에 저장해 두고, `vulp`의 `scanf`에 **입력 리다이렉션**으로 넣음.
- UID 필드가 0이라 **암호 없이 root로 로그인 가능한 계정**이 추가됨.

#### 11-3. 취약 프로세스 반복 실행 (p.34)

```bash
# target_process.sh
# vulp를 무한 루프로 실행, passwd_input의 내용을 입력으로 줌
./vulp < passwd_input
```

#### 11-4. 공격 프로세스 (p.35)

`attack_process.c`가 심볼릭 링크를 계속 바꿈 (`A1 → V1 → A2 → V2` 순서를 노림).

| 단계 | 동작 |
|---|---|
| 1) | 공격자 소유 파일을 가리키는 심링크 생성 (access 통과용) |
| 2) | `usleep(10000)` — 취약 프로세스가 실행될 시간을 줌 |
| 3) | 심링크 삭제(`unlink`) |
| 4) | `/etc/passwd`를 가리키는 심링크 생성 |

#### 11-5. 결과 모니터링 (p.36)

```bash
# target_process.sh
CHECK_FILE="ls -l /etc/passwd"
old=$($CHECK_FILE)
new=$($CHECK_FILE)
while [ "$old" == "$new" ]; do
    ./vulp < passwd_input
    new=$($CHECK_FILE)
done
echo "STOP... The passwd file has been changed"
```

- `/etc/passwd`의 **타임스탬프·파일 크기**가 달라지면 수정된 것 → 루프 중단.

#### 11-6. 실행 (p.37)

- 공격·취약 프로그램을 함께 돌려 "race" 시작 → 성공하면 `/etc/passwd`에 줄이 추가됨 → 그 계정으로 로그인하면 **root 셸** 획득.
- **공격이 먼저 실행되는 편이 유리** (`A1 → V1 → A2 → V2` 순서가 되어야 하므로).
- 자동화 팁 : 한 프로그램을 **백그라운드**로, **파이프**로 연결해 두 프로그램이 동시에 돌게 함 (앞쪽=생산자, 뒤쪽=소비자, 단방향).

## 핵심 정리

| 질문 | 답 |
|---|---|
| race condition이 아닌 경우는? | **모든 실행 순서에서 결과가 같을 때** |
| 왜 결과가 달라지나? | 문맥 교환 시점을 예측할 수 없어서 (타이머·I/O 인터럽트) |
| `counter++`가 위험한 이유 | 어셈블리 **3개 명령어**(read→inc→write)로 쪼개져 중간에 끼어들 수 있음 |
| 공유 범위: 프로세스 vs 스레드 | 프로세스=fd·code / 스레드=code·data·heap (스택은 각자) |
| 해결책 | **mutex**(상호 배제)로 임계 영역 보호 |
| TOCTTOU의 두 시점 | **TOC**=`access`(RUID 검사) / **TOU**=`open`(EUID 사용) |
| 공격 성공 명령 순서 | **A1 → V1 → A2 → V2** |
| `access(V1)` 실패의 의미 | A2가 V1보다 먼저 실행됨 → 공격 실패 |
| 심볼릭 링크의 역할 | 코드의 파일 이름을 바꾸지 않고 **`/etc/passwd`를 가리키게** 함 |
| sticky bit | 디렉터리 안 파일을 **주인·디렉터리 주인·root만** 삭제/이름변경 |
| `/etc/passwd`에 넣는 것 | **UID=0, 빈 암호** 줄 → root 계정 추가 (append) |
| 이 공격을 막는 방어 (→ week03) | 원자적 연산, 반복 검사, **sticky symlink protection**, 최소 권한 |
