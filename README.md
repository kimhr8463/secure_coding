# Tiny Second-hand Shopping Platform

WHS 시큐어 코딩 과제를 위해 개발한 Flask + SQLite 기반 중고거래 플랫폼입니다.

회원가입 및 로그인, 상품 등록·검색·수정·삭제, 전체 채팅 및 1:1 채팅, 사용자 간 송금, 사용자 및 상품 신고, 관리자 기능 등을 구현하였으며, SQL Injection, XSS, CSRF, 권한 검증, 비밀번호 해시 저장 등 다양한 시큐어 코딩 기법을 적용하였습니다.

---

# 주요 기능

- 회원가입 및 로그인
- 마이페이지
- 공개 프로필 및 비밀번호 변경
- 상품 등록 / 수정 / 삭제
- 상품 목록 및 상세 조회
- 상품 검색
- 전체 채팅
- 1:1 채팅
- 사용자 간 송금
- 사용자 신고
- 상품 신고
- 관리자 페이지
- 사용자 및 상품 차단
- 신고 처리

---

# 개발 환경

- OS
  - Windows 11
  - WSL2 Ubuntu
- Language
  - Python 3.11 이상
- Framework
  - Flask
- Database
  - SQLite
- Template Engine
  - Jinja2
- Test
  - pytest
- Version Control
  - Git
  - GitHub

---

# 설치 및 실행

## Windows (PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python app.py
```

---

## WSL / Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
python app.py
```

---

브라우저에서 아래 주소로 접속합니다.

```
http://127.0.0.1:5000
```

최초 실행 시 SQLite 데이터베이스(`market.db`)가 자동 생성됩니다.

개발 확인용 기본 관리자 계정은 다음과 같습니다.

```
ID : admin
PW : Admin1234!
```

실제 운영 환경에서는 반드시 관리자 비밀번호를 변경하고, SECRET_KEY 및 ADMIN_PASSWORD를 환경 변수로 설정하여 사용해야 합니다.

---

# 테스트

자동 테스트는 다음 명령어로 실행합니다.

```bash
python -m pytest -v
```

정상적으로 실행되면 모든 테스트가 통과합니다.

```
========================
6 passed
========================
```

---

# 기능 사용 방법

1. 회원가입 후 로그인합니다.
2. 신규 사용자는 실습용 잔액 10,000원을 지급받습니다.
3. 상품을 등록하거나 검색할 수 있습니다.
4. 상품 상세 페이지에서 판매자와 채팅할 수 있습니다.
5. 사용자 간 송금 기능을 사용할 수 있습니다.
6. 사용자 또는 상품을 신고할 수 있습니다.
7. 관리자 계정은 `/admin` 페이지에서 사용자 및 상품 차단, 신고 처리를 수행할 수 있습니다.

---

# 적용한 시큐어 코딩

| 보안 항목 | 적용 내용 |
|------------|-----------|
| SQL Injection | SQLAlchemy 바인딩 매개변수를 사용하여 사용자 입력과 SQL을 분리 |
| XSS | Jinja2 자동 이스케이프 및 CSP(Content Security Policy) 적용 |
| CSRF | 모든 POST 요청에 CSRF Token 검증 적용 |
| 비밀번호 보호 | 평문 저장 대신 Salt가 포함된 비밀번호 해시(password_hash) 저장 |
| 인증 및 세션 | HttpOnly, SameSite Cookie 적용 및 세션 기반 인증 |
| 권한 검증 | 관리자 페이지 접근 시 서버에서 is_admin 권한 재검사 |
| 입력값 검증 | 아이디 형식, 가격, 송금 금액, 신고 대상 등을 서버에서 검증 |
| 파일 업로드 | 이미지 파일 형식 및 크기 제한, 무작위 파일명 저장 |
| 중복 신고 방지 | 신고자와 대상의 UNIQUE 제약조건 적용 |
| 송금 처리 | BEGIN IMMEDIATE와 조건부 UPDATE를 이용한 원자적 처리 |
| 보안 헤더 | CSP, X-Frame-Options, X-Content-Type-Options 적용 |
| Debug 방지 | 운영 환경에서 debug=False 적용 |

---

# 프로젝트 구조

```text
app.py                 메인 애플리케이션
schema.sql             데이터베이스 스키마
requirements.txt       Python 패키지 목록
market.db              SQLite 데이터베이스
templates/             Jinja2 HTML 템플릿
static/                CSS 및 정적 파일
photo/                 업로드 이미지
tests/                 자동 테스트 코드
README.md              프로젝트 설명
REPORT.md              개발 보고서
```

---

# GitHub Repository

GitHub Public Repository

```
https://github.com/kimhr8463/secure_coding
```

실행 방법과 프로젝트 설명은 본 README에서 확인할 수 있습니다.

---

# 운영 시 추가 권고

본 프로젝트는 교육용 시큐어 코딩 실습을 목적으로 개발되었습니다.

실제 운영 환경에서는 다음과 같은 기능을 추가하는 것이 바람직합니다.

- HTTPS 적용
- 운영용 데이터베이스(MySQL, PostgreSQL 등)
- SESSION_COOKIE_SECURE 활성화
- 서버 측 세션 관리(Redis 등)
- 로그인 시도 횟수 제한
- 감사 로그(Audit Log)
- 데이터베이스 백업
- 비밀키 관리 도구 사용
- Gunicorn, uWSGI 등의 운영용 WSGI 서버 적용

---

# 라이선스

본 프로젝트는 WHS 시큐어 코딩 과제를 위한 교육용 프로젝트입니다.