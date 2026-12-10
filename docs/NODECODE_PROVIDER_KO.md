# Nodecode (Cyber v1) 프로필

`Nodecode (Cyber v1)`는 AegisLoop의 **일반 제공자(named provider)** 입니다. 별도의
사용자 지정 엔드포인트 설정 없이 형식 목록·DB 스키마·모델 카탈로그·문서에
`nodecode` 형식으로 등록됩니다. 허가된 범위에서 방어 검증·침해 조사·자율헌팅을
수행하는 보안 팀이 Zero Data Retention(ZDR) 기반의
[Nodecode Cyber v1](https://nodecode.ai/docs/cyber) API로 추론 요청을 라우팅할 때
사용합니다.

## 연결 정보

| 항목 | 값 |
| --- | --- |
| 형식(provider id) | `nodecode` |
| 표시 이름 | `Nodecode (Cyber v1)` |
| API 기준 주소 | `https://api.nodecode.ai/v1` |
| 문서 주소 | `https://nodecode.ai/docs/cyber` |
| API 키 발급 주소 | `https://nodecode.ai/account/keys` |
| API 키 환경 변수 | `NODECODE_API_KEY` |
| 키 형식 | `sk-nc-...` |
| 기본 모델 | `nodecode-cyber-v1` |
| 와이어 형식 | OpenAI Chat Completions (기존 OpenAI 어댑터 재사용) |

## 기본 모델과 카탈로그 조회

- 기본 모델: `nodecode-cyber-v1` (보안 추론 전용, `1,048,576` 컨텍스트 / `131,072` 최대 출력 토큰)
- 모델 목록은 `/v1/models` 엔드포인트에서 실시간으로 조회하며 `kind: "chat"` 항목만
  선택 목록에 포함합니다(`nodecode-image-v1` 등 비채팅 모델은 자동 제외).

```text
GET https://api.nodecode.ai/v1/models
Authorization: Bearer sk-nc-...
```

백엔드 관리 API(`POST /api/llm/models`)가 이 카탈로그를 서버 측에서 조회해 반환하므로
브라우저에 저장된 API 키가 노출되지 않습니다.

## 환경 변수 설정 예시

```bash
export ARTEX_LLM_PROVIDER=nodecode
export NODECODE_API_KEY=sk-nc-...
# 선택 사항 (미지정 시 기본값 사용)
export ARTEX_LLM_BASE_URL=https://api.nodecode.ai/v1
export ARTEX_LLM_MODEL=nodecode-cyber-v1
```

## API 키 보안

- API 키는 [Nodecode 계정 키 페이지](https://nodecode.ai/account/keys)에서 발급할 수 있습니다.
- 저장된 키는 화면에서 마스킹되어 표시되며 전체 값은 다시 노출하지 않습니다.
- 개행 문자가 포함된 잘못된 키는 요청 헤더로 전달하지 않습니다.
- 키는 URL·로그·증적·Git 기록에 남기지 마세요.

## UI 설정 확인 방법

1. **시스템 -> LLM -> 새 프로필**에서 형식을 `Nodecode (Cyber v1)`로 선택합니다.
2. 연결 주소(`https://api.nodecode.ai/v1`)와 기본 모델(`nodecode-cyber-v1`)이 자동으로 채워집니다.
3. 필요 시 모델 입력칸 옆 새로고침 버튼으로 `/v1/models` 카탈로그를 조회합니다.
4. 발급받은 `sk-nc-...` 키를 입력한 뒤 **연결 테스트**로 실제 응답을 확인하고 저장합니다.

허가되지 않은 대상에 대한 실행은 하지 마세요. 이 프로필은 승인된 범위의 보안 검증 및
침해 조사 작업을 위한 추론 연결입니다.
