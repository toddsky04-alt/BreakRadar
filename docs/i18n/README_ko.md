<div align="center">

# 📡 BreakRadar

**내 코드베이스를 이해하는 업스트림 브레이킹 체인지 · 모델/런타임 종료(EOL) · 라이선스 변경 · 보안 레이더**

업스트림 패키지의 새 릴리스, AI 모델 종료 일정, CVE 취약점, 또는 라이선스 변경(러그풀)이 **내 코드의 정확히 어떤 `파일:라인` 호출부에 영향을 주는지** 업그레이드 전에 먼저 알려줍니다.

[English](../../README.md) · **한국어**

</div>

---

## 왜 BreakRadar인가요?

Dependabot이나 Renovate는 매주 수십 개의 버전 업데이트 PR을 쏟아내지만, **그 업데이트가 내 코드의 어떤 호출을 깨뜨리는지** 전혀 알려주지 않습니다. 반대로 코드 곳곳에 하드코딩된 AI 모델 ID(`gpt-4o`, `claude-opus-4-5`, `gemini-2.5-flash`), Docker 베이스 이미지, GitHub Actions 러너, 오픈소스 라이선스(`MIT` → `BSL`/`SSPL`)는 조용히 종료 시점이 다가오다가 어느 날 갑자기 프로덕션이나 CI를 멈추게 만듭니다.

**BreakRadar**는 저장소의 실제 **AST 호출부(심볼 · 메서드 · 키워드 인자)** 를 정적 분석하고, 업스트림 릴리스 노트 · OSV 취약점 · `endoflife.date` · AI 모델 종료 레지스트리 · SPDX 라이선스를 교차 검증하여 **호출부가 검증된(Callsite-Verified) 일간/주간 브리핑**으로 전달합니다.

### 핵심 기능

- **★ 코드 호출부 직접 검증 (`VERIFIED CALLSITE HIT`)**: 현재 버전과 최신 버전 사이의 *모든* 릴리스 노트를 파싱해 제거된 API·파라미터를 추출하고, 내 코드 AST 호출부(예: `src/fetcher.py:8`의 `httpx.Client(proxies=...)`)와 직접 매칭합니다.
- **🔇 안전한 업그레이드 자동 분리**: 브레이킹 체인지나 CVE가 없는 안전한 업데이트는 별도의 "Safe No-Op Upgrades"로 분리해 노이즈를 없앱니다.
- **⏳ AI 모델 · 런타임 · CI 종료 카운트다운 + `.ics` 캘린더**: OpenAI · Anthropic · Google Gemini 모델 종료일, Python/Node/Go/Rust/Docker EOL, GitHub Actions 러너 종료 일정을 감지하고 **30일 전/7일 전 알림이 포함된 `.ics` 캘린더**를 자동 생성합니다.
- **⚖️ SPDX 라이선스 러그풀 탐지**: 로컬 SQLite(`state.db`)에 의존성 라이선스 기준선을 저장해, 업스트림이 `MIT`/`Apache-2.0`에서 `BSL`/`SSPL`/`AGPL` 등으로 전환되면 즉시 경보를 띄웁니다.
- **🛡️ 호출부 도달성 기반 OSV 보안 권고**: `api.osv.dev` 배치 조회 결과와 실제 `import`/호출 위치를 연결해 우선순위를 계산합니다.
- **🧩 마크다운 기반 맞춤형 프로필**: `profiles/` 폴더의 Markdown 규칙(`production-strict`, `indie-shipper`, `security-first`, `ai-app`, `oss-maintainer`)을 복사해 Python 코드 수정 없이 평가 기준을 바꿀 수 있습니다.
- **⚡ 외부 런타임 의존성 0개 · API 키 없이 즉시 실행**: Python 3.11+ 표준 라이브러리만으로 동작하며, 3단계 GitHub 수집 폴백(`GITHUB_TOKEN` → 로컬 `gh` CLI → 무료 무제한 `releases.atom` 피드)으로 레이트 리밋에도 안정적입니다.

---

## 빠른 시작 (3단계)

### 1. 설치

```bash
git clone https://github.com/toddsky04-alt/BreakRadar.git
cd BreakRadar
uv sync          # 또는: pip install -e .
```

### 2. 즉시 스캔 실행 (API 키 불필요)

현재 프로젝트 스캔:

```bash
uv run breakradar scan . --lang ko
```

로컬에 클론하지 않고 원격 GitHub 저장소 바로 스캔:

```bash
uv run breakradar scan Thysrael/Horizon --profile ai-app --lang ko
```

실행하면 `data/briefings/`에 다음 산출물이 자동 생성됩니다:
- `YYYY-MM-DD.md` / `latest.md` — 마크다운 브리핑
- `YYYY-MM-DD.html` / `latest.html` — 다크/라이트 모드 · 검색 · 필터를 지원하는 단일 파일 인터랙티브 HTML 대시보드
- `sunsets.ics` — Google 캘린더 / Apple 캘린더에 바로 가져올 수 있는 종료 일정 캘린더
- `feed.xml` — RSS 2.0 피드
- `latest.json` — 머신 리더블 리포트

### 3. 대화형 마법사 & AI 어시스턴트(MCP / Agent Skill) 연동

```bash
# 대화형 설정 마법사
uv run breakradar wizard

# CI/CD 품질 게이트 + GitHub Security 탭용 SARIF 출력
uv run breakradar scan . --format sarif --output breakradar.sarif --fail-on-score 8.0

# Claude Code / Cursor / Codex용 MCP 서버 실행
uv run breakradar mcp
```

MCP 설정 예시:

```json
{
  "mcpServers": {
    "breakradar": {
      "command": "breakradar",
      "args": ["mcp"]
    }
  }
}
```

---

## 라이선스

MIT License
