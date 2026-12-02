# OSS research mode (local)

This branch adds `ctfos research` as a separate local ledger. It does not use CTF flag candidates, accepted submissions, solve transitions, or automatic disclosure. The researcher chooses one source tree and records an exact release tag or commit as `--version`. The ledger also records Git HEAD and dirty status when available. A dirty source is identifiable, but the version string alone does not prove source identity; use a clean checkout and verify its upstream release before reporting.

## Start and organize

```sh
ctfos --root /path/to/workspace init
ctfos --root /path/to/workspace pin-image
ctfos --root /path/to/workspace research create libfoo /path/to/clean/libfoo --version v1.2.3
ctfos --root /path/to/workspace research inventory libfoo
ctfos --root /path/to/workspace research note libfoo 'src/parser.c: parser entry and call graph; see docs/format.md'
ctfos --root /path/to/workspace research hypothesis libfoo 'A length check may be bypassed by a short header'
ctfos --root /path/to/workspace research status libfoo
```

`inventory` stores a bounded source directory and local documentation index in the ledger. Review official upstream documentation separately and record its exact URL/version as a note.

Keep source under a local, approved path. Record official documentation URLs and exact document versions as notes; copy or cite relevant local document locations. The source is mounted read only at `/source`. It is never copied into `incoming/` or modified by the engine. Do not put credentials in notes, commands, source files, or output.

## Build and test

The runtime image must be pinned in `.ctfos/engine.toml`. Commands run in Docker with `--network none`, a read only container root, a read only source mount, a writable per-run `/work`, and the configured CPU and memory limits. Use an image that has the project's build tools. Runs are synchronous; use a separate terminal for `status` during a long run.

```sh
ctfos --root /path/to/workspace research run libfoo --timeout 3600 -- sh -c 'cp -a /source/. /work/src && cd /work/src && make && make test'
ctfos --root /path/to/workspace research status libfoo
ctfos --root /path/to/workspace research observation libfoo 'Regression test passed on v1.2.3' --run RUN_ID
ctfos --root /path/to/workspace research verify libfoo
```

Run the same regression on a separately registered fixed version or on a local fixture, then compare the two run IDs. An exit code of zero is a **command pass**, not proof of a vulnerability. `state.json` records command, image, exit code, output file paths, byte counts, and SHA-256 hashes. Raw stdout and stderr live under `.ctfos/research/ID/runs/RUN_ID/`; each stream is capped at 16 MiB. `verify` rehashes them. If a process dies mid-run, `recover` marks its partial run interrupted after checking the recorded Linux process identity; rerun the command to obtain a complete record.

Close after human review, including when no valid finding exists:

```sh
ctfos --root /path/to/workspace research close libfoo --review 'No valid finding; reviewed source and regression results'
```

A finding and responsible disclosure remain human decisions. Review affected versions, reproduction steps, impact, evidence hashes, and a fixed-version regression before contacting maintainers. The CLI does not send reports.

## Reused implementation and boundaries

`ctfos` CLI, TOML configuration, pinned Docker image setting, atomic JSON writer, file lock, and resource settings are reused. Existing challenge state, context pack/archive, Fact/Hypothesis/Experiment records, run receipts, background supervisor, and CTF proof paths remain available for CTF work but are not wired into the new ledger. The research ledger is a small separate `state.json` owned by `ctf_os.engine.research`. Model-driven research orchestration and context packing are not implemented for this mode. Configure models via `[models]` in `.ctfos/engine.toml`; the research commands themselves make no model calls. Docker daemon and host kernel are trusted. There is no KVM integration, remote target access, disclosure workflow, or performance claim in this mode.

## 모델과 추론 레벨 설정

연구 질의의 공통 모델은 `.ctfos/engine.toml`의 다음 항목에서 지정합니다.

```toml
[research]
model = "gpt-6-sol"
```

`research ask`는 표준 입력으로 받은 질문을 Codex에 한 번 전달합니다.
각 터미널에서 `--effort`를 독립적으로 지정할 수 있으며, 생략하면 모델 기본값을 사용합니다.
승인된 공개 자료만 입력하십시오. 이 명령의 응답은 터미널로 반환되며
프로젝트 기록이나 재개 가능한 Live 세션으로 저장되지 않습니다.

```sh
printf '%s\n' '공개 프로젝트의 빌드 절차를 검토해 주세요.' | ctfos research ask libfoo --effort high
```

## Phase 2 연구 대화

`dialogue`는 사용자가 입력할 때마다 도구를 비활성화한 Codex 호출을 한 번 실행합니다.
프로젝트와 대화 ID로 모델, 추론 레벨, 역할 및 지난 답변을 보존합니다.
같은 ID로 다시 열면 최근 대화와 현재 프로젝트 기록을 가져옵니다.
`--share-context`는 질문과 프로젝트 기록의 발췌를 모델에 전송하는 데 동의한다는 뜻입니다.
공개 자료를 담은 프로젝트에서 사용하십시오.

```sh
ctfos research dialogue libfoo main --share-context --role captain --effort high
# /exit를 입력하면 종료
ctfos research dialogue libfoo main --share-context
ctfos research dialogue libfoo independent --share-context --role review --effort medium
ctfos research dialogues libfoo
ctfos research status libfoo
```

`--role source`는 소스 설명에, `--role test`는 일반 빌드와 회귀 결과 검토에 사용합니다.
모델을 바꾸려면 새 대화 ID에 `--model`을 지정합니다.
Herdr에서는 프로젝트나 대화별로 터미널을 열고 같은 `--root`를 사용합니다.
기존 Herdr 서버 프로세스가 Docker 그룹 변경 전에 시작됐다면 새 로그인에서 서버를 시작하고
새 터미널에서 `id -nG`와 `docker info`로 확인합니다.

프로젝트 JSON의 모델 답변은 `model_claimed`로 기록합니다. 로컬 명령의 종료 코드와
증거 해시는 실행 기록에서 확인합니다. 컨텍스트의 항목별 생략 수와 입력 원문 해시는
`dialogue-context/` 및 대화 기록에 보존합니다. 전체 CTF context pack은 flag, 목표,
CTF 상태 모델에 결합되어 있어 연구 기록에는 동일한 JSONL 형식과 기존 archive 저장소를
사용합니다. CTF Batch와 동일한 워크스페이스 내 provider limiter를 공유하며, 사용자가
입력하는 동안에는 모델 호출 슬롯을 점유하지 않습니다.

### 검증 현황

| 항목 | 결과 |
|---|---|
| Python 환경 | uv 0.13.12, Python 3.13.18, `uv sync --frozen` 완료 |
| 실제 모델 대화 | Codex 0.173.0, GPT-6 Sol에서 프로젝트 표식 참조, 종료 후 같은 ID 재개, 독립 검토 대화 확인 |
| 상태 충돌 | 같은 대화 ID 잠금 테스트 및 병렬 노트 12건 보존 확인 |
| Docker | 임시 Docker 그룹 셸과 로컬 Ubuntu 이미지 pin으로 네트워크 차단 fixture, 타임아웃, 증거 해시 확인 |
| Doctor | Docker 및 pin은 확인. Ubuntu 이미지에 `ctf-capabilities`가 없어 CTF managed readiness 실패 |
| 하드웨어 | 호스트 12 논리 CPU, RAM 30.96 GiB, RTX 4060 Ti 8188 MiB 인식, KVM 사용 가능. 컨테이너 GPU, 혼합 부하, 장시간 부하 미검증 |

Codex 네이티브 Live 스레드 재개, 자동으로 계속되는 작업, Docker GPU 할당,
durable background supervisor 연결, 강제 종료 뒤 컨테이너 복구는 미완료입니다.
