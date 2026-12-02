# SecureBox — Streamlit + PyCryptodome 통합 보안 웹 애플리케이션

한신대학교 소프트웨어융합학부 **보안프로그래밍** 중간고사 대체 과제로 만든 암호 실습 웹 애플리케이션입니다.
대칭키·해시·공개키·전자서명·키 교환을 브라우저에서 직접 실행하고, 데이터를 변조했을 때 검증이 실패하는 과정을 확인할 수 있습니다.

## 주요 기능

| 탭 | 기능 | 사용 기술 |
| --- | --- | --- |
| 1. AES 대칭키 | 비밀번호 기반 AES-256-GCM 암·복호화 / AES-256-OFB + SHA-512 무결성 검증 | scrypt KDF, AES-GCM, AES-OFB |
| 2. SHA-512 & HMAC | SHA-512 해시 계산, HMAC 생성·검증(변조 테스트) | SHA-512, HMAC-SHA256 |
| 3. RSA 공개키 | RSA-2048 키 쌍 생성, OAEP 암·복호화(최대 214바이트) | RSA, PKCS#1 OAEP |
| 4. 전자서명 | 서명 생성·검증, 문서 수정 시 검증 실패 확인 | RSA PKCS#1 v1.5 + SHA-512 |
| 5. 하이브리드 메시지 | 서명 + AES 세션키 + RSA 키 암호화(전자봉투) 송수신 시뮬레이션 | RSA, AES-OFB, PKCS#1 v1.5 |
| 6. Diffie-Hellman | 소수 p와 생성자 g 생성, 공유 비밀키 도출 시뮬레이션 | 모듈러 거듭제곱 |
| 7. 파일 암복호화 | 임의 파일을 AES-256-GCM으로 암호화해 JSON 패키지로 다운로드·복원 | scrypt, AES-GCM |

## 구조

```
securebox/
├── app.py            # Streamlit UI (탭 구성, 입력 처리, 세션 상태 관리)
├── crypto_utils.py   # 암호 로직 (AES, SHA-512, HMAC, RSA, 서명, 하이브리드, DH, 파일 암호화)
└── requirements.txt
```

UI(`app.py`)와 암호 로직(`crypto_utils.py`)을 분리해, 암호 함수는 화면 없이도 따로 테스트할 수 있습니다.

## 실행 방법

```bash
pip install -r requirements.txt
streamlit run app.py
```

브라우저에서 `http://localhost:8501` 이 열립니다.

## 보안 설계 포인트

- 비밀번호를 그대로 키로 쓰지 않고, 무작위 salt와 **scrypt**로 AES 키를 유도
- 기본 모드로 **AES-GCM**을 사용해 기밀성과 무결성(인증 태그)을 함께 보장
- 하이브리드 메시지와 OFB 모드에서는 **검증을 먼저 하고, 통과한 경우에만 평문을 디코딩**
- RSA 암호화에 무작위 패딩인 **OAEP** 적용
- HMAC 검증에 라이브러리의 `hexverify()`를 사용해 안전하게 비교

## 한계와 개선 방향

- 이 프로젝트는 학습용 데모입니다. 키가 화면과 세션에 그대로 표시되므로 실제 서비스에 쓰면 안 됩니다.
- Diffie-Hellman은 원리 확인용으로 200~300 사이의 작은 소수를 사용합니다.
- 전자서명을 확률적 패딩인 RSA-PSS로, 하이브리드 메시지의 AES 모드를 인증 암호(GCM)로 바꾸는 것을 다음 개선 과제로 두었습니다.

## AI 활용

과제 공지에 따라 AI 도구(Claude)의 도움을 받은 부분은 코드 안에 `[AI 활용]` 주석으로 표시했습니다.
