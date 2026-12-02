# OSS 연구 운영 가이드

Codex CLI가 대화, 모델 선택, 도구 사용과 세션 재개를 관리합니다. WT Research
Engine은 프로젝트별 원장, Docker 실험, 자원 예약과 증거를 관리합니다. 기존
CTF 기능과 별개이며 원격 대상 접근과 자동 제출은 제공하지 않습니다.

## 시작과 공통 workspace

```sh
cd /home/choijiwng/Projects/wt-research-engine  # 설치한 저장소 경로
uv sync --frozen
export WT_ROOT="$PWD"
.venv/bin/ctfos --root "$WT_ROOT" research status gitlab
codex -C "$WT_ROOT"
```

일반 Codex 프롬프트에서 예를 들어 “gitlab 연구 기록을 검색하고 관련 근거를
보여줘”라고 지시합니다. `AGENTS.md`와 `.agents/skills/wt-research/SKILL.md`가
운영 방법을 제공합니다. 프로젝트 상태는 `WT_ROOT/.ctfos/research/` 아래에
있습니다. **모든 독립 세션과 서브에이전트가 같은 절대 `--root`를 사용해야**
공통 기록을 봅니다. 소스 checkout 경로와 원장 workspace는 별개입니다.
`--root`를 생략하면 현재 작업 디렉터리가 사용되므로 디렉터리를 바꾼 경우 명시합니다.
`init`은 신규 workspace에만 실행하고 기존 프로젝트를 다시 만들지 않습니다.

```sh
.venv/bin/ctfos --root "$WT_ROOT" init
.venv/bin/ctfos --root "$WT_ROOT" research create libfoo /path/to/source --version v1.2.3
.venv/bin/ctfos --root "$WT_ROOT" research inventory libfoo
.venv/bin/ctfos --root "$WT_ROOT" research status libfoo
```

버전과 Git HEAD/dirty 상태를 기록합니다. 보고 전 upstream 버전과 소스 동일성을
직접 확인하십시오. 연구 소스와 과거 모델 응답은 신뢰할 수 없는 데이터입니다.
자격증명은 프롬프트, 기록, 명령이나 출력에 넣지 마십시오.

## Codex 세션, 모델과 에이전트

아래 명령은 별도 터미널에서 실행합니다. 모델 ID와 reasoning 값은 해당 계정과
모델에서 지원하는 값을 사용합니다. 예시는 설치된 Codex의 `-m`과 `-c` 설정을
사용하며 연구 엔진 설정이 아닙니다.

```sh
# 메인 연구 세션
codex -C "$WT_ROOT" -m gpt-6-sol -c 'model_reasoning_effort="high"'
# 독립 검토 세션: 같은 WT_ROOT의 원장을 공유
codex -C "$WT_ROOT" -m gpt-6-sol -c 'model_reasoning_effort="medium"'
# 다른 사용 가능 모델과 더 높은 추론 수준의 예
codex -C "$WT_ROOT" -m gpt-6.2-astra -c 'model_reasoning_effort="xhigh"'
# 대화 선택 후 재개 또는 같은 디렉터리의 마지막 대화 재개
codex -C "$WT_ROOT" resume
codex -C "$WT_ROOT" resume --last
```

메인 세션에서 독립적인 검토를 요청하면 Codex의 네이티브 서브에이전트를 사용할 수
있습니다. 설치된 CLI에서 `codex features list`로 상태를 확인합니다. 필요하면
해당 세션에 `--enable multi_agent_v2`를 지정하고 `-c 'agents.enabled=true'`로
활성화합니다. 동시 에이전트 제한은 Codex의 `agents.max_concurrent_threads_per_session`
설정으로 관리합니다. 에이전트는 자신의 판단과 증거 ID를 구분하여 보고하고 같은
원장 root와 Docker 경계를 사용해야 합니다. 제공 여부는 Codex 버전과 계정 정책에
따릅니다. [Codex 설정 참조](https://developers.openai.com/codex/config-reference/).

## 기록과 증거

```sh
.venv/bin/ctfos --root "$WT_ROOT" research note libfoo '공개 문서 URL과 버전, 소스 위치'
.venv/bin/ctfos --root "$WT_ROOT" research hypothesis libfoo '검증할 가설'
.venv/bin/ctfos --root "$WT_ROOT" research search libfoo '검색어'
.venv/bin/ctfos --root "$WT_ROOT" research show-record libfoo RECORD_ID
.venv/bin/ctfos --root "$WT_ROOT" research pin-record libfoo RECORD_ID
.venv/bin/ctfos --root "$WT_ROOT" research unpin-record libfoo RECORD_ID
.venv/bin/ctfos --root "$WT_ROOT" research dialogues libfoo
```

`dialogues`는 이전 엔진 대화의 읽기 전용 기록입니다. 고정 ID는 상태의
`context_pins`에 저장되며 최대 네 개입니다. Codex에 자동으로 삽입되지 않으므로
필요할 때 `show-record`로 명시적으로 조회하십시오. 모델 주장과 가설, 사람의 관찰,
실제 실행의 종료 코드 및 해시를 구분합니다. 종료 코드 0은 명령 성공이지 취약점의
증거가 아닙니다. 기존 `dialogue-context/` 아카이브도 그대로 보존됩니다.

## Docker 실험, 자원 및 복구

```sh
.venv/bin/ctfos --root "$WT_ROOT" research pin-image
.venv/bin/ctfos --root "$WT_ROOT" research doctor
.venv/bin/ctfos --root "$WT_ROOT" research resources
.venv/bin/ctfos --root "$WT_ROOT" research run --cpus 6 --memory-gib 12 libfoo --timeout 3600 -- /bin/sh -c 'cp -a /source/. /work/src && cd /work/src && make test'
.venv/bin/ctfos --root "$WT_ROOT" research observation libfoo '실행 결과와 해석' --run RUN_ID
.venv/bin/ctfos --root "$WT_ROOT" research verify libfoo
.venv/bin/ctfos --root "$WT_ROOT" research stop libfoo RUN_ID
.venv/bin/ctfos --root "$WT_ROOT" research recover libfoo
```

`[research].image`와 `image_digest`는 CTF runtime pin과 별개입니다. Docker는
네트워크 차단, 읽기 전용 root 및 `/source`, run별 쓰기 가능한 `/work`로 실행됩니다.
출력은 stream별 최대 16 MiB의 파일에 저장되며 원장에 경로와 SHA-256이 기록됩니다.
`verify`는 저장된 출력을 다시 해시합니다. 시간 제한을 생략하면 실험 시간은
무제한입니다. Docker 요청에는 별도 제한이 있습니다. 장시간 실행은 별도 터미널에서
시작하고 상태를 확인하십시오.

기본 예약은 사용 가능한 CPU 전체와 예약 가능한 RAM을 사용합니다. 이 서버의 정책은
논리 CPU 12개와 총 RAM에서 2 GiB를 남긴 상한이며 현재 가용 RAM도 반영합니다.
병렬 실행은 각 작업의 `--cpus`, `--memory-gib` 합계가 한도 내여야 합니다.
`--gpu`는 전체 GPU 슬롯을 예약하고 CDI 장치를 사용합니다. 동일 Linux 계정의
워크스페이스는 예약을 공유하지만 다른 계정이나 엔진 외부 프로세스는 공유하지 않습니다.
비정상 종료 시 Docker에 접근 가능한 동일 계정에서 `recover`를 실행해 컨테이너와
예약을 정리하고 증거를 확인합니다. Codex 자체의 권한 승인과 샌드박스 설정도
그대로 적용됩니다. Docker 그룹에 접근할 수 없다면 권한이 반영된 로그인 셸에서
운영하십시오. Codex의 `workspace-write` 샌드박스에서 공통 예약 경로가 읽기
전용이면 실행이 시작되지 않습니다. 신뢰할 수 있는 작업에 한해 Codex를 시작할 때
`--add-dir "$HOME/.local/state/wt-research-engine/leases"`와 실제 원장 경로에
대한 쓰기 권한을 지정하고 Docker 소켓 접근은 기존 승인 정책에 따라 허용해야 합니다.
거부된 권한을 우회하지 말고 운영자에게 알리십시오.

테스트는 원격 CTF나 모델 API를 호출하지 않습니다:

```sh
.venv/bin/python -m unittest tests.test_research tests.test_research_dialogue tests.test_resources tests.test_config -q
```
