# 운영체제 보안 — Access Control (접근 제어, 5장)

## 범위

- OS_Se_12_2026_Access_Control.pdf (p.1~42)
- 접근 제어 원리(주체·객체·접근권한), 인증 vs 인가, 요구사항(최소 권한·직무 분리·이중 통제), 접근 행렬(ACL vs Capability), **DAC / MAC / RBAC** 세 모델, Bell-LaPadula vs Biba, AppArmor/SELinux


## 학습 내용

### 1. Access Control이란? (p.10~11) ★

> **Access Control(접근 제어)** : 어떤 **(능동적) 주체**가 어떤 **(수동적) 객체**에 대해 특정 **접근 연산**을 하도록 **통제**하는 기능. = 자원의 **허가되지 않은 사용을 막는 것**.

```text
[ Subject ] ── Access Operation ──▶ [ Object ]
  (능동)                              (수동)
```

- 접근 제어는 **사용자가 진짜인지(authentic)를 전제**함 → 앞단에 **인증(authentication)** 메커니즘이 필요.

### 2. 인증 vs 인가, 그리고 주체·객체·접근권한 (p.12~15) ★★

#### 2-1. Authentication vs Authorization

| 구분 | 의미 | 질문 |
|---|---|---|
| **Identification** | 신원 주장 | username(UID), GID |
| **Authentication** (인증) | 신원 확인 | password, 지문, 홍채, 얼굴, 음성 |
| **Authorization** (인가) | 인증된 사용자가 **무엇을 해도 되는가** | 권한·역할·permission |

- **포함 관계** : `access control` ⊃ `authorization`. 인가는 접근 제어 안의 **작은 개념**.
- 공격 용어 연결 : 인증 우회 = **Spoofing**, 권한 넘어서기 = **Elevation of Privilege**.

#### 2-2. 접근 제어의 3요소 (p.14~15)

| 요소 | 정의 | 예시 |
|---|---|---|
| **Subject** (주체) | 객체에 **접근을 요청**하는 능동적 개체 | user, group, **process(program)**, computer / 리눅스는 **UID·GID** |
| **Object** (객체) | 정보를 담은 수동적 개체 | 파일·디렉터리·장치, **메모리**, IPC, **IP·Port** |
| **Access right** (접근권한) | 주체가 객체에 접근하는 **방식** | read, write, append, execute, create, delete, print |

- **Operation = Action = Access right = Permission** (같은 말).
- 리눅스는 파일/디렉터리에 대해 **Read, Write, Execute** 3가지로 지정.
- 주체는 보통 **owner / group / world** 세 부류.
- 방화벽은 **IP 주소 + Port 번호**로 제어하는 접근 제어의 예.

**`ls -l` 첫 글자 (파일 타입)**

| 기호 | 종류 |
|---|---|
| `-` | 일반 파일 (가장 많음) |
| `d` | 디렉터리 |
| `l` | 심볼릭(소프트) 링크 |
| `b` / `c` | 블록 / 캐릭터 디바이스 |
| `p` | named pipe |
| `s` | socket |

- 특수 권한 : **setuid, setgid, sticky bit**.
- owner를 한 명으로 한정할 필요가 없을 때 → **named user + named group** 추가 (`setfacl` / `getfacl`, POSIX ACL).

### 3. 접근 제어가 필요한 이유 (p.16)

| 목표 | 막는 것 | 공격 용어 |
|---|---|---|
| **Confidentiality** (기밀성) | 남이 내 파일을 **읽지 못하게** (No READ) | information disclosure |
| **Integrity** (무결성) | 남이 내 파일을 **수정·삭제 못하게** (No WRITE) | tampering |
| 실수 방지 | 중요 시스템/개인 파일의 **의도치 않은 변경** 방지 | |

- 기밀성은 **암호화**(AES, RSA), 무결성은 **암호학적 해시**(SHA-256/512)와도 연결됨.

### 4. 접근 제어 요구사항 (p.18~24) ★

| 요구사항 | 내용 |
|---|---|
| **reliable input** | 인증이 앞단에서 받쳐줘야 함 (인증 통과해야 접근 제어 대상) |
| **fine/coarse 지정** | 파일 → 레코드 → 필드 단위까지 세밀하게 |
| **least privilege** | 최소 권한 (아래 4-1) |
| **separation of duty** | 직무 분리 (아래 4-2) |
| **open/closed policy** | closed = **허용된 것만 통과(whitelisting)**, 기본 deny |
| **policy 결합·충돌 해결** | 여러 정책이 겹칠 때 (리눅스는 DAC와 AppArmor 충돌 시 **MAC 우선**) |
| **administrative policy** | 규칙을 누가 추가·삭제·수정할지 (프로파일 만드는 건 **관리자**) |
| **dual control** | 두 명 이상이 함께 (아래 4-3) |

- **open(blacklisting) vs closed(whitelisting)** : whitelisting이 훨씬 안전, 기본값은 deny.
  - 비유 : 공항 입국(여권만 있으면 통과) = blacklisting / 비자 필요 국가 = whitelisting.

#### 4-1. 최소 권한 (Least Privilege) (p.19~20)

> 주체는 **작업에 필요한 권한만** 가져야 함. "need-to-know" 규칙과 같음.

- append만 필요하면 **append 권한만** 주고 write는 주지 말 것 → 권한은 **세밀할수록(fine granularity)** 좋음.
- 프로세스를 **가능한 작은 보호 도메인**에 가둠 → 침해되어도 **피해 최소화**.
- (연결: Set-UID 프로그램 최소화, Dirty COW에서 본 권한 축소)

#### 4-2. 직무 분리 (Separation of Duty, SoD) (p.21)

> 민감한 기능의 **단계를 여러 사람에게 쪼갬** → 혼자서는 **완성도 악용도** 못 함.

- 목적 : 부정·오류 방지. **공모(collusion)를 강제**하므로 더 위험·발각되기 쉬움.
- 예 : 수표(작성자 ≠ 서명자), 논문(제출자 ≠ 심사자), 암호(키 관리자 ≠ 데이터 사용자).
- 나중에 RBAC에서 **Static/Dynamic SoD 제약**으로 공식화됨.

#### 4-3. 이중 통제 & 지식 분할 (Dual Control & Split Knowledge) (p.22~24)

| 개념 | 의미 | 예시 |
|---|---|---|
| **Dual Control** | **한 가지** 민감 동작을 두 명 이상이 **협력**해야 수행 | $75,000 수표에 임원 2명 서명 |
| **Split Knowledge** | **한 명이 비밀 전체**를 평문으로 갖지 못함 | 암호키를 두 custodian이 나눠 보관 |

- 보통 SoD와 결합 (거래를 올리는 사람 ≠ 승인하는 두 명).
- **BSD 예시** : 일반 계정 → root로 바꾸려면 **두 조건** 충족 — ① root 비밀번호를 알고 ② **wheel 그룹(GID 0)**에 속해야 함.

### 5. 접근 행렬: ACL vs Capability (p.27~28) ★★

> **Access Matrix** : 행 = 주체, 열 = 객체, 칸 = 접근 권한. 하나의 추상 모델을 **두 방식**으로 구현.

| Subject \ Object | File 1 | File 2 | Program 1 |
|---|---|---|---|
| Alice | own, r, w | r | — |
| Bob | r | own, r, w | execute |
| Carol | — | r | execute |

| 구현 | 자르는 방향 | 답하는 질문 | 예 |
|---|---|---|---|
| **ACL** (Access Control List) | **열(COLUMN)** = 객체 기준 | "**이 객체**에 누가 접근 가능?" | UNIX rwx, POSIX ACL, NTFS ACL |
| **Capability** | **행(ROW)** = 주체 기준, 주체가 보관 | "**이 주체**가 무엇에 접근 가능?" | 토큰/핸들, POSIX capabilities |

**은행 금고 비유 (p.28)**

| 항목 | ACL (은행이 명단 관리) | Capability (Carla가 열쇠 발급) |
|---|---|---|
| 은행 개입 | 명단 저장 + 사용자 인증 **필요** | 거래에 개입 **불필요** |
| 위조 | 은행이 명단 보호해야 | 열쇠는 **위조 불가** |
| 추가 | 주인이 은행 방문 | 주인이 열쇠를 줌 |
| 위임(delegation) | 친구가 자기 권한을 남에게 못 넘김 | **넘길 수 있음** |
| 회수(revoke) | 주인이 명단에서 이름 삭제 | 열쇠 반납 요청 가능하나 **복사 여부 모름** → 회수 어려움 |

### 6. DAC (임의적 접근 제어) (p.29~30) ★★

> **DAC** : 접근을 **소유자의 재량(discretion)**으로 결정. 결정 기준은 **주체의 신원(identity)**. 소유자가 권한을 주고/뺏고/넘길 수 있음.

```text
-rwxr-xr--
 │ └┬┘└┬┘└┬┘
type owner group other   ← UNIX permission = 거친(coarse) ACL
     (u)   (g)   (o)       3부류 × {r, w, x}
```

- 연결 : Set-UID & EUID vs RUID(5장), `access()` vs `open()` 검사(10장).
- 더 세밀하게 → **POSIX ACL** (`getfacl`/`setfacl`, named user·group 추가).

#### DAC의 한계 → MAC가 필요한 이유 (트로이 목마)

- DAC는 **정보 전파(propagation)를 통제 못 함** → **트로이 목마 문제**에 취약.
- 시나리오 (p.30) : Alice의 파일 X를 Bob은 읽게 하되 Eve는 못 읽게 하고 싶음.
  - Eve가 트로이 목마 `Troy`를 만들어 Bob에게 줌 → Bob이 실행.
  - `Troy`는 Bob의 권한을 **상속**받아 X를 읽고, 공개 파일 Y에 **씀**.
  - Eve는 Y를 읽을 수 있음 → **Bob을 거쳐 X가 유출**됨.
- 즉 사용자 권한으로 도는 프로그램이 그 사용자의 데이터를 읽고 **흘릴 수 있음** → 소유자의 재량을 없앤 **MAC**가 필요.

### 7. MAC (강제적 접근 제어) (p.31~32) ★★

> **MAC** : **소유자가 아니라 시스템(중앙 권한)**이 접근을 강제. 소유자가 **무시(override)할 수 없음**.

#### 7-1. 보안 레이블과 인가 등급

- 객체에 **민감도 레이블(label)**, 주체에 **인가 등급(clearance)**.
- 규칙 : 주체의 clearance가 객체 label을 **지배(dominate)**하고, 필요한 **범주(category, need-to-know)**를 모두 가질 때만 접근.
- **강제성** : Top-Secret 사용자라도 Secret 파일을 Unclassified 사용자에게 **강등(declassify)할 수 없음**.
- 레이블 = **계층적 LEVEL + 비계층적 CATEGORY** → **격자(lattice)** 구조. 군·정부 기원, Trusted OS(SELinux, SEAndroid)의 기반.

#### 7-2. Bell-LaPadula vs Biba

| | **Bell-LaPadula (기밀성)** | **Biba (무결성)** |
|---|---|---|
| 목표 | 기밀 유지 | 무결성 유지 |
| 읽기 | **read down** (아래 등급 읽기 O) | **read up** |
| 쓰기 | **write up** (위 등급 쓰기 O) | **write down** |
| 금지 | no read up, no write down | no read down, no write up |
| 암기 | **읽기 아래, 쓰기 위** | **읽기 위, 쓰기 아래** |

- Biba는 BLP의 **쌍대(dual)**.
- **Type Enforcement(TE)** : 주체=도메인, 객체=타입 → 도메인×타입 행렬. MAC을 일반화 → **SELinux의 기반**.

### 8. AppArmor — 경로 기반 MAC (p.33~37) ★

> **AppArmor** : 리눅스의 **LSM(Linux Security Module)**. 각 프로그램을 **애플리케이션별 프로파일**로 가둠 → 프로그램 단위 최소 권한.

| 특징 | 내용 |
|---|---|
| 방식 | **경로(path) 기반** 규칙 (SELinux는 레이블/TE 기반) |
| 강제 | 커널이 매 접근을 프로파일과 대조, **DAC rwx와 독립** → 프로그램이 못 빠져나감 |
| 두 모드 | **enforce**(차단+로그) / **complain**(로그만, 튜닝용) |
| 관리 | `/etc/apparmor.d/` 프로파일, `aa-status`, `aa-enforce`, `aa-complain`, `aa-genprof` |

**프로파일 = 프로그램별 허용 목록(whitelist)**, 기본 **default-deny**.

```text
# /usr/sbin/nginx 프로파일 예시
/usr/sbin/nginx {
  capability net_bind_service,
  network inet stream,
  /var/www/**          r,     # 웹 콘텐츠 읽기
  /etc/nginx/**        r,     # 설정 읽기
  /var/log/nginx/*.log w,     # 자기 로그만 쓰기
  deny /etc/shadow     r,     # root로 돌아도 shadow는 금지
}
```

**프로파일 만드는 순서** : ① complain으로 관찰·로그 → ② 규칙 추가(`aa-genprof`/`aa-logprof`) → ③ enforce로 차단.
- 비유 : complain = CCTV(감시만), enforce = 실제 차단하는 경비원.

**AppArmor vs SELinux**

| | AppArmor | SELinux |
|---|---|---|
| 모델 | 경로 기반 | 레이블 / Type Enforcement |
| 정책 단위 | 앱별 프로파일 | 시스템 전역 TE 규칙 |
| 작성 | 읽고 쓰기 쉬움 | 더 세밀·복잡 |
| 기본 탑재 | Ubuntu, SUSE, Debian | RHEL/Fedora, Android |

- 둘 다 **LSM**이고 **DAC 위에 더하는** MAC(대체가 아님). 침해된 프로세스의 피해를 가둠 → Dirty COW 억제(11장)와 연결.

### 9. RBAC (역할 기반 접근 제어) (p.38~39) ★

> **RBAC** : 사용자가 **역할(role)을 통해** 권한을 얻음. 조직 규모로 **관리가 확장**되고, SoD가 **제약(constraint)**이 됨.

```text
Users ──UA──▶ Roles ──PA──▶ Permissions
Alice         Doctor         Read record
Bob           Nurse          Write prescription
Carol         Admin          Manage users
   세션(Session): 사용자가 역할의 부분집합을 활성화
```

| 모델 | 내용 |
|---|---|
| **RBAC0** | 기본 (User, Role, Permission, Session) |
| **RBAC1** | **역할 계층(hierarchy)** — 상속 허용 |
| **RBAC2** | **제약** — 상호 배타 역할(SoD), cardinality(예: 프로젝트당 매니저 1명), prerequisite |
| **RBAC3** | RBAC1 + RBAC2 (계층 + 제약) |

- **SoD = RBAC 제약** : Static(두 역할을 아예 배정 안 함) / Dynamic(한 세션에서 동시 활성화 금지).

### 10. DAC vs MAC vs RBAC 비교 (p.40) ★★

| 측면 | DAC | MAC | RBAC |
|---|---|---|---|
| 결정 기준 | 주체 신원 + 소유자 허가 | 보안 레이블(clearance vs 민감도) | 사용자에게 배정된 역할 |
| 정책 설정자 | **자원 소유자** | **시스템/중앙 권한** | **관리자**(역할 설계) |
| 유연성 | 높음(실수 잦음) | 낮음(경직·강력) | 중간(조직 확장) |
| 정보 흐름 통제 | ✗ (트로이 목마 취약) | ✓ (격자) | 간접(역할 설계로) |
| 대표 사용처 | UNIX/Windows 파일 | 군·Trusted OS·SELinux | 기업 앱·클라우드 IAM |

- **상호 배타가 아님** — 실제 시스템은 **계층으로 함께** 씀 (리눅스 = DAC rwx + MAC SELinux).

### 11. 전체 종합: 공격 ↔ 접근제어 방어 (p.41) ★★★

| 장 / 공격 | 악용되는 것 | 접근제어 관점의 방어 |
|---|---|---|
| **5장 Set-UID** | EUID 권한 상승 | 최소 권한, 권한 **조기 포기(drop)**, Set-UID 최소화 |
| **10장 Race / TOCTTOU** | RUID vs EUID 검사-사용 틈 | 원자적 연산(`O_CREAT\|O_EXCL`), sticky-bit 심볼릭 링크 보호, 최소 권한 |
| **11장 Dirty COW** | 커널 COW race가 파일 권한 우회 | **커널 패치(근본)**, MAC/SELinux로 피해 억제(수정 아님), 네임스페이스/컨테이너 격리 |
| **12장 접근제어 모델** | 과도한 권한 | DAC(소유자 권한) · MAC(전파 제한) · RBAC(SoD, 역할 최소화) |

> **하나의 흐름** : 권한(5장) → race(10장) → 커널 버그(11장) → 접근제어 모델(12장).

## 핵심 정리

| 질문 | 답 |
|---|---|
| 접근 제어의 3요소 | **주체(Subject) · 객체(Object) · 접근권한(Access right)** |
| 인증 vs 인가 | 인증=신원 확인, 인가=무엇을 해도 되는가 (접근제어 ⊃ 인가) |
| closed policy | **whitelisting**, 기본 deny (더 안전) |
| 최소 권한 | 작업에 필요한 권한만, need-to-know |
| SoD vs Dual Control | SoD=단계를 여러 명에 쪼갬 / Dual=한 동작을 여러 명이 함께 |
| ACL vs Capability | ACL=열(객체 기준), Capability=행(주체 기준·주체가 보관) |
| Capability의 약점 | **회수(revoke)가 어려움** (복사 여부 모름) |
| DAC | 소유자 재량, 신원 기반 → **트로이 목마**에 취약 |
| MAC | 시스템이 **레이블**로 강제, 소유자 override 불가 |
| BLP / Biba 암기 | BLP(기밀)=읽기 아래·쓰기 위 / Biba(무결)=읽기 위·쓰기 아래 |
| SELinux의 기반 | **Type Enforcement** (도메인×타입) |
| AppArmor | **경로 기반** LSM, 앱별 프로파일, enforce/complain |
| RBAC 구조 | User→Role(UA)→Permission(PA), Session, RBAC0~3 |
| 세 모델 관계 | 상호 배타 아님 — **계층으로 함께** 사용 |
