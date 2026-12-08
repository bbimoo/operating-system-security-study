# 운영체제 보안 — Return-to-libc 뒷부분 (프롤로그/에필로그 ~ ROP·방어)

## 범위

- OS_Se_08_2026_Ret2Libc-fin.pdf (p.44~55)
- 함수 프롤로그·에필로그 실제 어셈블리, `system()` 인자 주소 찾기(스택 메모리 맵), 악성 입력(badfile) 구성, Return-to-libc 정리, **ROP(가젯)**, 방어 기법(ASLR, PIE, CFI, Seccomp)


## 학습 내용

### 1. 함수 프롤로그 / 에필로그 (실제 어셈블리) (p.44) ★★

```c
void foo(int x) {
    int a;
    a = x;
}
void bar() {
    int b = 5;
    foo(b);
}
```

```bash
$ gcc -S prog.c      # 어셈블리로 번역
$ cat prog.s
```

```asm
foo:
    pushl %ebp          ; ┐
    movl  %esp, %ebp    ; │ ① Function Prologue
    subl  $16, %esp     ; ┘   (지역변수 공간 16바이트 할당)
    movl  8(%ebp), %eax ;     8(%ebp) = 첫 번째 인자 x
    movl  %eax, -4(%ebp);     -4(%ebp) = 지역변수 a
    leave               ; ┐ ② Function Epilogue
    ret                 ; ┘   (leave = movl %ebp,%esp + popl %ebp)
```

| 요소 | 의미 |
|---|---|
| `pushl %ebp` | 호출자의 ebp 저장 |
| `movl %esp, %ebp` | 현재 프레임 기준점 설정 |
| `subl $16, %esp` | 지역변수 공간 확보 (지역변수 `a`는 4바이트지만 **더미 포함 16바이트** 할당 — 지역변수 아래쪽에 12바이트 더 있음) |
| **`8(%ebp)`** | `%ebp + 8` = **첫 번째 인자** |
| `leave` | 에필로그 핵심 — 지역변수 해제(`esp`를 `ebp`로) + `ebp`를 이전 프레임으로 복원. `leave`가 없으면 두 문장으로 나옴 |

- **핵심** : 인자는 `ebp+8`, 지역변수는 `ebp` 아래(음수 오프셋). 더미 패딩 때문에 **소스의 변수 크기 ≠ 실제 스택 공간**.

### 2. `system()`의 인자 주소를 어떻게 찾나? (p.45~47) ★★★

> return address를 바꾼 시점과 `system()`이 인자를 쓰는 시점 사이에 **vul_func()가 return하고 system() 프롤로그가 실행**됨. 이때 **ebp·esp가 어떻게 변하는지**를 알아야 인자 위치를 맞출 수 있음.

#### 2-1. 스택 메모리 맵의 3단계 (p.46)

```text
(a) vul_func() 안         (b) vul_func() 에필로그 직후      (c) system() 프롤로그 실행 후
┌──────────────┐          ┌──────────────────┐            ┌──────────────────────┐
│ str          │          │ return address   │←esp        │ ① system()'s argument│ ← "/bin/sh" 주소
│ Return Addr  │          │ Address of system│            │ ② (system 끝난 뒤) r.a.│ ← exit 주소
│ main()'s ebp │←ebp      └──────────────────┘            │ ③ system 주소        │
│   ...        │                                          │ 지역변수 할당        │←esp
│ buffer       │←esp(여기)                                 └──────────────────────┘
└──────────────┘
```

| 단계 | 상태 |
|---|---|
| (a) vul_func 내부 | `esp`가 buffer를, `ebp`가 main's ebp를 가리킴 |
| (b) 에필로그 직후 | ① 지역변수 해제(esp를 위로) ② `pop ebp` → `esp`가 **return address(= system 주소)** 를 가리킴 |
| (c) system 프롤로그 후 | `pushl %ebp; movl %esp,%ebp; subl $N,%esp` 실행 → **`ebp+8`에 "/bin/sh" 주소**가 인자로 읽힘 |

#### 2-2. 인자 배치 핵심 (p.46~47)

- 공격자가 스택에 넣을 3칸 순서 : **① system 주소 → ② exit 주소 → ③ "/bin/sh" 주소**
  - `ebp+8` 위치에 **binsh 문자열 주소**가 있어야 system()의 인자가 됨.
  - **`ebp+4`는 system()의 return address로 취급** → 여기에 **exit() 주소**를 넣으면 system() 종료 후 exit()가 불려 **프로그램이 깨지지 않음**.

**흐름 요약 (p.47)**
```text
return address를 system() 주소로 변경 (strcpy)
   → vul_func() 에필로그: ebp ← esp
   → system()으로 jump
   → system() 프롤로그 실행 → ebp = 현재 esp
   → "/bin/sh"가 ebp+8에 위치 → system("/bin/sh") 실행
```

### 3. 악성 입력 (badfile) 구성 (p.48~49) ★★

```text
지역변수 buffer[50] + 8바이트 dummy + saved ebp(4) + return address ...
```

| 항목 | 값 |
|---|---|
| 버퍼 선언 | `buffer[50]` |
| 실제 거리 | **컴파일러의 스택 프레임 레이아웃** 때문에 버퍼 시작~saved r.a. 거리가 **더 클 수 있음** |
| 구성 (예) | buffer 50 + **dummy 8** + saved ebp 4 → **62번째부터 return address** |
| 최소 크기 | 더미 없으면 최소 **66바이트**, 여기서는 더미 포함 구성 |
| str 길이 | 200바이트짜리를 `aa`(0x41)로 덮어씀 |

- 교훈 : `buffer[50]`만 보고 오프셋을 단정하면 안 됨. **어셈블리·컴파일 옵션으로 실제 거리 확인** 필요.

### 4. Return-to-libc 공격 정리 (p.50) ★★

> **Return-to-libc** : return address를 **libc 함수 주소**로 덮어써, 코드 주입 없이 **기존 코드를 재사용**하는 공격. = **Code Reuse Attack**.

| 포인트 | 내용 |
|---|---|
| 기본 아이디어 | RET 주소를 libc 함수 주소로 덮음, **주입 코드 없음(no injected code)** |
| 프로세스 이미지 | ① 쓰기 가능 영역(stack, data, heap) ② **실행 가능 영역(code segment, 링크된 시스템 라이브러리)** |
| 표적 | **libc** — 거의 모든 Unix/Linux 프로그램에 링크됨. `fopen(), malloc(), printf(), system(), execlp()` 등 제공 |
| 대표 | `system("/bin/sh")` |

- NX/DEP는 **주입한 코드 실행**을 막지만, libc의 **실행 가능한 기존 코드**를 재사용하므로 NX를 끄지 않고도 공격 가능.

### 5. ROP (Return-Oriented Programming) (p.51) ★★

| 발전 단계 | 내용 |
|---|---|
| 기본 ret2libc | 함수 **2개만 체인** (system + exit) |
| 2001, Nergal | 여러 함수를 체인. system()이 없으면 **fork() → execve()** 로 대체 |
| 2007, Shacham | **완전한 함수가 아닌 임의의 코드 조각**들을 체인 → 일반화 |
| **ROP** | **ret로 끝나는 짧은 명령어 조각(gadget)**들을 체인해 공격자가 원하는 계산 수행 |

- **gadget** = `ret`로 끝나는 코드 조각. 함수가 없어도, 심지어 함수를 다 제거해도 조각만 있으면 공격 가능 → ret2libc보다 **훨씬 일반적**.

### 6. 방어 기법 (p.52~54) ★★★

| 방어 | 계층 | 핵심 |
|---|---|---|
| **ASLR** | OS 런타임 | 실행마다 코드·데이터 **기준 주소를 무작위화** |
| **PIE** | 빌드타임 | 고정 주소 없이 **여러 base 주소에서 실행 가능**한 실행 파일 |
| **CFI** | 직접 방어 | 미리 정의한 **CFG로 제어 흐름 무결성 검증** |
| **Seccomp** | 보완 | 프로세스가 쓸 수 있는 **시스템 콜 제한** |

#### 6-1. ASLR vs PIE (p.52~53)

> **ASLR**(Address Space Layout Randomization) : 실행할 때마다 프로세스의 가상 메모리 배치(스택, 힙, 공유 라이브러리, PIE 실행 파일)를 **무작위화** → 공격자가 쓰려는 코드가 **랜덤 위치**에 있게 됨.

> **PIE**(Position Independent Executable) : 고정 로드 주소 없이 실행되는 실행 파일을 만드는 **컴파일·링크 방식**.

- **둘은 서로 다른 계층** :
  - PIE = **빌드타임** 속성, ASLR = **런타임** 무작위화.
  - PIE 혼자서는 주소를 무작위화하지 않고, ASLR 혼자서는 (PIE로 안 빌드하면) **메인 실행 파일 코드**를 무작위화 못 함.
  - **PIE + ASLR 결합** → 메인 실행 파일의 로드 주소까지 무작위화.

```bash
$ gcc -fPIE -pie test.c -o test_pie
$ readelf -h test_pie | grep Type       # Type: DYN (PIE)
$ gcc -fno-pie -no-pie test.c -o test_nopie
$ readelf -h test_nopie | grep Type      # Type: EXEC
```

#### 6-2. CFI vs Seccomp (p.54)

| | **CFI** (Control-Flow Integrity) | **Seccomp** (Secure Computing mode) |
|---|---|---|
| 역할 | 런타임에 **CFG 기반으로 제어 흐름 검증** | 프로세스의 **시스템 콜을 정책대로 제한** |
| 성격 | **직접(direct) 방어** | **보완(complementary) 방어** |
| ret2libc 직접 차단? | 예 (제어 흐름 변조 탐지) | 아니오 |
| 효과 | 코드 재사용 공격 자체를 막음 | 흐름이 탈취돼도 **악성 시스템 콜을 차단**해 피해 제한 |

- Seccomp는 공격이 성공한 **뒤에도** 특정 시스템 콜을 막아 영향을 줄이는 역할.

### 7. 요약 (p.55)

- **제어 흐름 탈취(Control-flow hijacking)** : return address·함수 포인터 같은 **제어 데이터를 손상**시켜 실행을 리다이렉트.
- **Code Injection** = 공격자 코드 실행 / **Code Reuse** = 기존 코드를 의도치 않게 실행.
- **NX/DEP** : 비실행 영역의 코드 실행을 막음. 하지만 ret2libc는 NX를 끄지 않고 **기존 실행 코드 재사용**으로 우회.
- ret2libc는 **호출 규약, 스택 프레임 레이아웃, 프롤로그·에필로그** 이해가 필요.
- **ROP** = 짧은 명령어 조각(gadget) 체이닝으로 code-reuse 확장.
- **ASLR·PIE** = 주소 예측 어렵게, **Stack Canary·CFI** = 보완적 보호. **Seccomp** = 직접 막진 않지만 시스템 콜 제한.

## 핵심 정리

| 질문 | 답 |
|---|---|
| 첫 번째 인자 위치 | **`ebp+8`** (지역변수는 ebp 음수 오프셋) |
| `leave` 명령 | `movl %ebp,%esp` + `popl %ebp` (에필로그) |
| 공격 시 스택 3칸 순서 | **system 주소 → exit 주소 → "/bin/sh" 주소** |
| exit 주소를 넣는 이유 | system() return 후 호출돼 **프로그램이 안 깨지게** |
| `ebp+4`는? | system()의 **return address**로 취급됨 |
| buffer[50]인데 왜 더 멀 수도? | 컴파일러의 스택 프레임 레이아웃(더미 패딩) |
| ret2libc의 분류 | **Code Reuse Attack** (주입 코드 없음) |
| 표적 라이브러리 | **libc** (거의 모든 Unix/Linux에 링크) |
| NX를 우회하는 원리 | libc의 **실행 가능한 기존 코드** 재사용 |
| ROP의 gadget | **ret로 끝나는 짧은 명령어 조각** |
| ASLR vs PIE | ASLR=런타임 무작위화 / PIE=빌드타임 재배치 가능 속성 (결합해야 메인 실행 파일도 무작위화) |
| CFI vs Seccomp | CFI=직접(흐름 검증) / Seccomp=보완(시스템 콜 제한) |
