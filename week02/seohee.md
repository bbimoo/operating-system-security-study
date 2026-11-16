# 운영체제보안 스터디 핵심 정리
## 08. Return-to-libc p.44~끝 + 09. Return-Oriented Programming

---

# 1. 전체 흐름

```text
Stack Buffer Overflow
        ↓
Return Address 변조
        ↓
Code Injection
        ↓
NX/DEP 등장
        ↓
Stack에서 Shellcode 실행 불가
        ↓
기존 실행 가능한 코드 재사용
        ↓
Return-to-libc
        ↓
Function Chaining
        ↓
ROP
        ↓
Shadow Stack 등으로 방어
        ↓
ret를 사용하지 않는 JOP
```

핵심은 **새로운 코드를 직접 실행하는 대신 기존에 존재하는 실행 가능한 코드를 재사용하는 방향으로 공격이 발전했다는 것**이다.

---

# 2. Function Prologue / Epilogue

함수가 호출되면 자신의 Stack Frame을 만든다.

대표적인 Prologue:

```asm
push %ebp
mov %esp, %ebp
sub $N, %esp
```

- 기존 EBP 저장
- 현재 ESP를 새로운 EBP로 설정
- 지역변수 공간 확보

32-bit cdecl 기준:

```text
EBP + 4 → Return Address
EBP + 8 → 첫 번째 Argument
```

함수가 종료될 때는 Stack Frame을 복구한다.

```asm
leave
ret
```

여기서 `ret`는 Stack에 있는 Return Address를 꺼내 EIP로 이동시킨다.

따라서 공격자가 Return Address를 변조하면 **프로그램의 실행 흐름을 공격자가 원하는 주소로 바꿀 수 있다.**

---

# 3. Return-to-libc

Return-to-libc의 대표 목표:

```c
system("/bin/sh");
```

필요한 값:

```text
system() 주소
exit() 주소
"/bin/sh" 주소
```

Stack은 개념적으로 다음과 같이 구성한다.

```text
system() 주소
exit() 주소
"/bin/sh" 주소
```

- `system()` 주소: 기존 Return Address를 덮음
- `"/bin/sh"` 주소: system의 Argument
- `exit()` 주소: system 종료 후 정상 종료를 위해 사용

실행 흐름:

```text
vul_func()
   ↓ ret
system("/bin/sh")
   ↓ ret
exit()
```

즉 **Return Address를 libc 함수 주소로 변경해 기존 코드를 실행하는 공격**이다.

---

# 4. 왜 NX를 우회할 수 있는가?

기존 Code Injection:

```text
Stack에 Shellcode 저장
→ Stack에서 실행
```

NX/DEP가 적용되면 Stack이 Non-executable이므로 실행할 수 없다.

하지만 Return-to-libc는:

```text
Stack → 함수 주소와 Argument만 저장
실제 실행 → libc의 기존 실행 가능한 코드
```

방식이다.

따라서 NX를 끄거나 Stack을 실행 가능하게 만드는 것이 아니라, **애초에 Stack의 코드를 실행하지 않고 기존 실행 코드를 재사용한다.**

---

# 5. Ret2Libc → ROP

Ret2Libc는 기본적으로 완성된 함수를 재사용한다.

```text
system()
→ exit()
```

하지만 원하는 함수가 Library에 없다면 여러 함수를 조합하거나 더 작은 Code 조각을 사용할 수 있다.

```text
Ret2Libc
→ 함수 전체 재사용

ROP
→ 짧은 Instruction Sequence 재사용
```

즉 ROP는 **Return-to-libc를 더 일반화한 Code-Reuse Attack**이다.

---

# 6. 08 방어 기법

## ASLR

실행할 때마다 다음 영역의 주소를 Randomize한다.

```text
Stack
Heap
Shared Library
PIE Executable
```

공격자가 system이나 Gadget의 정확한 주소를 예측하기 어렵게 한다.

## PIE

Executable이 고정된 주소가 아니라 다른 Base Address에서도 실행될 수 있도록 만드는 Build-time 특성이다.

```text
PIE  → 위치 변경 가능
ASLR → 실행 시 실제 위치 Randomize
```

## CFI

정상적인 CFG(Control Flow Graph)를 기준으로 허용되지 않은 Control Flow 이동을 차단한다.

## Seccomp

Control Flow 공격 자체를 직접 막지는 않지만 Process가 사용할 수 있는 System Call을 제한해 공격 성공 후 피해를 줄인다.

---

## OS_Se_09_2026_ROP-fin
# 7. ROP 기본 원리

ROP는 완성된 함수 대신 짧은 Instruction Sequence를 사용한다.

예:

```asm
pop eax
ret
```

이런 작은 코드 조각을 이용해 특정 기능을 수행하는 것이 Gadget이다.

대표적인 Gadget 기능:

```text
Load
Store
XOR
Branch
```

ROP에서 가장 중요한 명령은 `ret`이다.

32-bit에서 개념적으로:

```text
EIP ← [ESP]
ESP ← ESP + 4
```

따라서 Stack에:

```text
&Gadget1
&Gadget2
&Gadget3
```

를 넣으면:

```text
Gadget1
  ↓ ret
Gadget2
  ↓ ret
Gadget3
```

순서로 실행할 수 있다.

---

# 8. Function Chaining과 ROP Chain

실습에서는 `buff[10]`에 `strcpy()`를 사용해 Buffer Overflow가 발생한다.

실제 Buffer 시작점부터 Return Address까지는 Padding과 Saved Register 등이 있기 때문에 22B 차이가 난다.

따라서 입력 구조는:

```text
22B Padding
+ a_fun 주소
+ b_fun 주소
+ c_fun 주소
+ exit 주소
```

가 된다.

실행 흐름:

```text
vul_func()
→ a_fun()
→ b_fun()
→ c_fun()
→ exit()
```

ROP에서는 함수 주소 대신 Gadget 주소를 넣는다고 보면 된다.

```text
Return Address 1
→ Sequence 1

Return Address 2
→ Sequence 2

Return Address 3
→ Sequence 3
```

즉 **ROP Chain은 Stack에 저장된 Gadget 주소들의 연결**이다. 

---

# 9. Unintended Gadget

ROP Gadget은 프로그래머가 의도적으로 만든 코드일 필요가 없다.

x86은:

- Variable-Length Instruction
- Unaligned Access

특성이 있기 때문에 정상 Instruction의 중간 Byte부터 해석하면 전혀 다른 Instruction Sequence가 나올 수 있다.

그 Sequence가 `ret`로 끝난다면 ROP Gadget으로 사용할 수 있다.

즉 **기존 Machine Code 안에서 우연히 생성되는 Gadget도 공격에 활용 가능하다.**

---

# 10. Memory Load Gadget 예제

목표:

```text
Memory[0x8010ABCD] = 0xDEADBEEF
```

최종적으로:

```text
EAX = 0xDEADBEEF
```

를 만드는 것이다.

사용 Gadget:

```asm
pop eax
ret
```

```asm
mov 0x40(eax), eax
ret
```

먼저:

```text
EAX = 0x8010AB8D
```

를 넣고,

```text
0x8010AB8D + 0x40
= 0x8010ABCD
```

를 계산해 그 주소의 값 `0xDEADBEEF`를 EAX로 가져온다.

핵심은 **완성된 함수를 호출하지 않고 Gadget 몇 개만 조합해 원하는 연산을 수행할 수 있다는 것**이다.

---

# 11. NX가 ROP를 막지 못하는 이유

ROP에서도 Stack에 새로운 Machine Code를 넣지 않는다.

Stack에는:

```text
Gadget 주소
Argument
Gadget 주소
Argument
```

만 저장한다.

실제 Instruction은:

```text
Program Code
libc
Shared Library
```

처럼 이미 실행 권한이 있는 영역에 존재한다.

따라서 **NX는 Code Injection에는 효과적이지만 ROP는 직접 막지 못한다.**

---

# 12. Stack Canary vs Shadow Stack

## Stack Canary

Buffer와 Return Address 사이에 비밀 값을 둔다.

```text
Return Address
Saved EBP
Canary
Buffer
```

Return 전에 Canary 값이 변했는지 검사한다.

즉:

> “Return Address까지 Overflow가 진행되면서 Canary가 깨졌는가?”

를 보는 간접 검사이다.

## Shadow Stack

Return Address의 복사본을 별도 보호 영역에 저장한다.

```text
Normal Stack  → Return Address A
Shadow Stack  → Return Address A
```

Return할 때 두 값을 직접 비교한다.

공격자가 일반 Stack만 B로 바꾸면:

```text
Normal = B
Shadow = A
```

가 되어 공격을 탐지한다.

핵심 차이:

```text
Canary
→ 중간 Guard 값이 변했는가?

Shadow Stack
→ Return Address 자체가 원본과 같은가?
```

Shadow Stack이 Return Address 변조를 더 직접적으로 검사한다.

---

# 13. ICR

In-Place Code Randomization은 프로그램의 의미는 유지하면서 Machine Code의 형태를 변경해 기존 ROP Gadget을 깨뜨린다.

방법:

```text
Instruction Substitution
→ 같은 의미의 다른 Instruction으로 변경

Instruction Reordering
→ Dependency를 깨지 않는 범위에서 순서 변경
```

공격자가 미리 알고 있던 Gadget 주소에서 더 이상 예상한 Gadget이 나오지 않도록 하는 방식이다.

---

# 14. ROP와 JOP

ROP는 `ret`를 이용한다.

```text
Gadget
↓ ret
Gadget
↓ ret
Gadget
```

따라서 Return Address를 직접 검사하는 Shadow Stack으로 방어할 수 있다.

JOP는 이를 피하기 위해 `ret` 대신:

```asm
jmp [reg]
```

같은 Indirect Jump를 사용한다.

차이:

```text
ROP
→ Stack + Return Address
→ Shadow Stack

JOP
→ Dispatcher + Dispatch Table
→ IBT / CFI
```

즉 JOP는 **Return 기반이 아니라 Indirect Branch 기반 Code-Reuse Attack**이다.

---

# 15. CET와 최종 공격·방어 관계

CET(Control-flow Enforcement Technology)의 핵심:

```text
Shadow Stack
→ Return Address 보호

IBT
→ Indirect Jump/Call 검사
```

따라서:

```text
ROP → Shadow Stack
JOP → IBT
```

로 연결해서 기억하면 된다.

| 공격 | 핵심 | 대표 방어 |
|---|---|---|
| Code Injection | 새로운 코드 실행 | NX/DEP |
| Ret2Libc | libc 함수 재사용 | ASLR, CFI, Canary |
| ROP | `ret` 기반 Gadget Chain | ASLR, CFI, Shadow Stack |
| JOP | Indirect Jump 기반 Gadget Chain | CFI, IBT |

---

# 최종 핵심

```text
Code Injection
    ↓ NX
Ret2Libc
    ↓ 함수 재사용
Function Chaining
    ↓ 더 일반화
ROP
    ↓ ret + Gadget Chain
Shadow Stack
    ↓ ret를 사용하지 않음
JOP
    ↓
IBT / CFI
```

**Ret2Libc:** 기존 libc 함수를 재사용한다.

**ROP:** `ret`로 끝나는 짧은 Gadget들을 연결한다.

**Shadow Stack:** Return Address를 직접 비교해 ROP를 방어한다.

**JOP:** `ret` 대신 Indirect Jump를 사용한다.

**IBT/CFI:** JOP와 같은 비정상 Indirect Branch를 제한한다.
